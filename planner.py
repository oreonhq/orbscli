# Copyright (C) 2026 Oreon HQ
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fast dependency planner for the Oreon spec tree.

Static BuildRequires come from rpmspec and are cached per spec hash.
Repo state comes from primary.xml and is cached per repomd checksum.
Only generated BuildRequires (pyproject, cargo, go, R) look at source archives.
"""
from __future__ import annotations

import fnmatch
import functools
import gzip
import hashlib
import inspect
import lzma
import os
import pickle
import re
import sys
import shlex
import types
import subprocess
import tempfile
import threading
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path

try:
    import rpm
except ImportError:
    rpm = None

try:
    from . import cabal as _cabal
    from . import specengine as _engine
except ImportError:
    import cabal as _cabal
    import specengine as _engine

BOOT = "#boot"
ARCH_SENSITIVE = re.compile(
    r"%ifn?arch|%\{_arch\}|%\{\??_isa\}|ExclusiveArch|ExcludeArch|%\{ix86\}|%\{arm\}|%\{power64\}|"
    r"%\{java_arches\}|%\{rust_arches\}|%\{ocaml_native_compiler\}|%\{golang_arches\}|%\{_target_cpu\}|"
    r"%\{mono_arches\}|%\{nodejs_arches\}|%\{valgrind_arches\}|%\{ghc_arches\}|%\{!?\??_with")


class PlanError(RuntimeError):
    pass


class HardStop(RuntimeError):
    """A spec or a build history the planner cannot classify. Never caught, never guessed past."""


def evr_tuple(text):
    text = (text or "").strip()
    epoch = "0"
    if ":" in text:
        head, rest = text.split(":", 1)
        if head.isdigit():
            epoch, text = head, rest
    version, _, release = text.partition("-")
    return (epoch, version, release)


def evr_compare(have, want):
    if rpm is None:
        raise PlanError("the rpm python module is required")
    if have is None or want is None:
        if have is None and want is None:
            return 0
        return -1 if have is None else 1
    release_a = have[2] if have[2] and want[2] else "0"
    release_b = want[2] if have[2] and want[2] else "0"
    return rpm.labelCompare((str(have[0]), have[1], release_a), (str(want[0]), want[1], release_b))


def op_holds(order, op):
    if op in ("=", "=="):
        return order == 0
    if op == ">=":
        return order >= 0
    if op == ">":
        return order > 0
    if op == "<=":
        return order <= 0
    if op == "<":
        return order < 0
    return True


def provide_holds(entry, op, want):
    have_op, have = entry[0], entry[1]
    if not op or not have_op or have is None or have[1] == "\x00":
        return True
    if have_op in ("=", "=="):
        return op_holds(evr_compare(have, want), op)
    return True


_ATOM = re.compile(r"^(\S+?)(?:\s*(<=|>=|==|=|<|>)\s*(\S+))?$")
_ISA = re.compile(r"\((?:x86-64|aarch-64|x86-32|ppc-64|s390-64|riscv-64)\)$")
_ISA_SUFFIXES = ("(x86-64)", "(aarch-64)", "(x86-32)", "(ppc-64)", "(s390-64)", "(riscv-64)")


def provide_keys(name):
    if not name:
        return (name,)
    bare = _ISA.sub("", name)
    if bare != name:
        return (name, bare)
    return (name,)


def names_provide(provided, required):
    if provided == required:
        return True
    return provided == _ISA.sub("", required) and provided != required


def repo_entries(repo, name, op=None, want=None):
    out = []
    for key in provide_keys(name):
        for entry in repo.provides.get(key, ()):
            if op is None and want is None:
                out.append(entry)
            elif provide_holds(entry, op, want):
                out.append(entry)
    return out


def split_atom(text):
    found = _ATOM.match(text.strip())
    if not found:
        return text.strip(), None, None
    name, op, version = found.groups()
    return name, op, (evr_tuple(version) if version else None)


def tokenize_rich(text):
    tokens, index, size = [], 0, len(text)
    while index < size:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char == "(":
            tokens.append("(")
            index += 1
            continue
        if char == ")":
            tokens.append(")")
            index += 1
            continue
        start, depth = index, 0
        while index < size:
            char = text[index]
            if char.isspace() and depth == 0:
                break
            if char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    break
                depth -= 1
            index += 1
        tokens.append(text[start:index])
    return tokens


def parse_rich(text):
    tokens = tokenize_rich(text)
    position = 0

    def group():
        nonlocal position
        items, ops, current = [], [], []
        while position < len(tokens):
            token = tokens[position]
            position += 1
            if token == "(":
                current.append(group())
            elif token == ")":
                break
            elif token in ("and", "or", "if", "unless", "with", "without", "else"):
                items.append(current)
                ops.append(token)
                current = []
            else:
                current.append(token)
        items.append(current)
        return ("group", items, ops)

    if not tokens or tokens[0] != "(":
        return ("atom", text.strip())
    position = 1
    return group()


def _flatten(item):
    if len(item) == 1 and isinstance(item[0], tuple):
        return item[0]
    parts = []
    for part in item:
        parts.append(part if isinstance(part, str) else "")
    return ("atom", " ".join(parts))


@dataclass
class Resolution:
    repo_ok: bool = True
    owners: set = field(default_factory=set)
    unresolved: set = field(default_factory=set)
    gap_reqs: dict = field(default_factory=dict)

    def merge(self, other):
        self.repo_ok = self.repo_ok and other.repo_ok
        self.owners |= other.owners
        self.unresolved |= other.unresolved
        for owner, reqs in other.gap_reqs.items():
            self.gap_reqs.setdefault(owner, set()).update(reqs)


def _conjunction_clauses(node):
    kind = node[0]
    if kind == "atom":
        name, op, want = split_atom(node[1])
        if not name or name.startswith("%"):
            return None
        return [(name, op, want)]
    _, items, ops = node
    if not ops or any(op not in ("with", "and") for op in ops):
        return None
    clauses = []
    for item in items:
        if not item:
            return None
        part = _conjunction_clauses(_flatten(item))
        if part is None:
            return None
        clauses.extend(part)
    if len({name for name, _op, _want in clauses}) != 1:
        return None
    return clauses


def eval_rich(node, atom_fn, text):
    kind = node[0]
    if kind == "atom":
        return atom_fn(node[1])
    _, items, ops = node
    children = [eval_rich(_flatten(item), atom_fn, text) if item else Resolution() for item in items]
    if not ops:
        return children[0]
    if "or" in ops:
        for child in children:
            if child.repo_ok and not child.unresolved:
                return Resolution()
        for child in children:
            if child.owners and not child.unresolved:
                return Resolution(False, set(child.owners), set())
        return Resolution(False, set(), {text})
    if "if" in ops or "unless" in ops or "with" in ops or "without" in ops or "else" in ops:
        return children[0]
    merged = Resolution()
    for child in children:
        merged.merge(child)
    return merged


class Repo:
    def __init__(self):
        self.provides = {}
        self.requires = {}
        self.requires_evr = {}
        self.evrs = {}
        self.sources = {}
        self.binaries = {}
        self.obsoletes = {}
        self.obsoletes_evr = {}
        self.python = {}
        self.build_times = {}
        self.base = False
        self.base_bins = set()
        self.builds = {}
        self.linked = []
        self.owners = {}
        self.recommends = {}
        self.supplements = {}
        self.base_builds = set()

    def satisfies(self, name, op, want):
        entries = self.provides.get(name)
        if not entries:
            return False
        if not op:
            return True
        return any(provide_holds(entry, op, want) for entry in entries)

    def satisfies_ok(self, name, op, want):
        entries = self.provides.get(name)
        if not entries:
            return False
        return any(provide_holds(entry, op, want) for entry in entries)


_NS = {"c": "http://linux.duke.edu/metadata/common", "r": "http://linux.duke.edu/metadata/rpm",
       "m": "http://linux.duke.edu/metadata/repo"}
_SRC = re.compile(r"^(.+)-([^-]+)-([^-]+)\.src\.rpm$")
_FLAGS = {"EQ": "=", "GE": ">=", "LE": "<=", "GT": ">", "LT": "<"}


SONAME = re.compile(r"^([^/\s()*]+?)\.so\.([0-9][0-9A-Za-z.~_+-]*)\(\)(\(64bit\))?(?:\([^()]+\))?$")


EMBEDDED_SONAME = re.compile(r"^(lib[^/\s()*]*?[A-Za-z_+-])(\d+(?:\.\d+)+)\.so\(\)(\(64bit\))?(?:\([^()]+\))?$")
_RICH_IF = re.compile(r"^\((\S+) if \S+\)$")


def is_soname(cap):
    return bool(cap) and ".so." in cap and ".debug(" not in cap and SONAME.match(cap) is not None


def soname_base(cap):
    m = SONAME.match(cap)
    return "%s.so.%s()%s" % (m[1], m[2], m[3] or "")


def linked_soname(cap):
    if is_soname(cap):
        return soname_base(cap)
    if cap and ".so()" in cap:
        m = EMBEDDED_SONAME.match(cap)
        if m:
            return "%s%s.so()%s" % (m[1], m[2], m[3] or "")
    return None


def _fetch(url, timeout=120):
    request = urllib.request.Request(url, headers={"User-Agent": "orbscli-planner"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _open_primary(blob, name, directory):
    if name.endswith(".zst"):
        path = Path(directory) / "primary.zst"
        path.write_bytes(blob)
        process = subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE)
        return process.stdout, process
    if name.endswith(".gz"):
        path = Path(directory) / "primary.gz"
        path.write_bytes(blob)
        return gzip.open(path, "rb"), None
    if name.endswith(".xz"):
        path = Path(directory) / "primary.xz"
        path.write_bytes(blob)
        return lzma.open(path, "rb"), None
    path = Path(directory) / "primary.xml"
    path.write_bytes(blob)
    return open(path, "rb"), None


def _entries(fmt, kind, keep):
    container = fmt.find("{%s}%s" % (_NS["r"], kind))
    out = []
    for entry in (container if container is not None else ()):
        name = entry.get("name")
        if not name:
            continue
        flag = _FLAGS.get(entry.get("flags") or "")
        have = (entry.get("epoch") or "0", entry.get("ver") or "", entry.get("rel") or "") if flag else None
        out.append((keep(name), flag, have))
    return tuple(dict.fromkeys(out))


def _record(element, fmt, name, evr, build, keep):
    c = "{%s}" % _NS["c"]
    r = "{%s}" % _NS["r"]
    location = element.find(c + "location")
    span = fmt.find(r + "header-range")
    return {
        "name": name, "arch": element.findtext(c + "arch") or "", "evr": evr, "build": build,
        "id": element.findtext(c + "checksum") or "",
        "href": location.get("href") if location is not None else "",
        "span": (int(span.get("start") or 0), int(span.get("end") or 0)) if span is not None else (0, 0),
        "provides": _entries(fmt, "provides", keep), "requires": _entries(fmt, "requires", keep),
        "conflicts": _entries(fmt, "conflicts", keep), "obsoletes": _entries(fmt, "obsoletes", keep),
        "files": tuple((path.text, path.get("type") or "") for path in fmt.findall(c + "file") if path.text),
    }


def parse_primary(stream, records=False):
    repo = Repo()
    if records:
        repo.records = []
    intern = {}

    def keep(value):
        return intern.setdefault(value, value)

    tag = lambda space, name: "{%s}%s" % (_NS[space], name)
    for _event, element in ET.iterparse(stream, events=("end",)):
        if element.tag != tag("c", "package"):
            continue
        name = element.findtext(tag("c", "name"))
        version = element.find(tag("c", "version"))
        if not name or version is None:
            element.clear()
            continue
        evr = (version.get("epoch") or "0", version.get("ver"), version.get("rel"))
        name = keep(name)
        stamp = element.find(tag("c", "time"))
        built = int(stamp.get("file") or 0) if stamp is not None else 0
        fmt = element.find(tag("c", "format"))
        source = None
        given, used = [], []
        if fmt is not None:
            srpm = fmt.findtext(tag("r", "sourcerpm")) or ""
            found = _SRC.match(srpm)
            source = keep(found.group(1)) if found else name
            build = (source, found.group(2), found.group(3)) if found else (source, evr[1], evr[2])
            exact = build[1:] == evr[1:]
            if records:
                repo.records.append(_record(element, fmt, name, evr, keep(build), keep))
            if exact or build not in repo.builds:
                repo.builds[build] = evr[0]
            repo.sources.setdefault(source, set()).add(evr)
            repo.owners[(name, evr)] = keep(build)
            for kind, table in (("recommends", repo.recommends), ("supplements", repo.supplements)):
                weak = fmt.find(tag("r", kind))
                for entry in (weak.findall(tag("r", "entry")) if weak is not None else ()):
                    wanted = entry.get("name")
                    if not wanted:
                        continue
                    flag = _FLAGS.get(entry.get("flags") or "")
                    have = (entry.get("epoch") or "0", entry.get("ver") or "", entry.get("rel") or "") if flag else None
                    table.setdefault((name, evr), []).append((keep(wanted), flag, have))
            key = (source, evr)
            if built > repo.build_times.get(key, 0):
                repo.build_times[key] = built
            container = fmt.find(tag("r", "provides"))
            if container is not None:
                for entry in container.findall(tag("r", "entry")):
                    provided = keep(entry.get("name"))
                    flag = _FLAGS.get(entry.get("flags") or "")
                    have = (entry.get("epoch") or "0", entry.get("ver") or "", entry.get("rel") or "") if flag else None
                    repo.provides.setdefault(provided, []).append((flag, have, name))
                    linked = linked_soname(provided)
                    if linked:
                        given.append(keep(linked))
            gone = fmt.find(tag("r", "obsoletes"))
            if gone is not None:
                for entry in gone.findall(tag("r", "entry")):
                    if entry.get("name"):
                        repo.obsoletes.setdefault(name, set()).add(keep(entry.get("name")))
                ranged = _entries(fmt, "obsoletes", keep)
                if ranged:
                    repo.obsoletes_evr[(name, evr)] = list(ranged)
            needs = fmt.find(tag("r", "requires"))
            if needs is not None:
                for entry in needs.findall(tag("r", "entry")):
                    wanted = entry.get("name")
                    if not wanted:
                        continue
                    flag = _FLAGS.get(entry.get("flags") or "")
                    have = (entry.get("epoch") or "0", entry.get("ver") or "", entry.get("rel") or "") if flag else None
                    repo.requires.setdefault(name, []).append((keep(wanted), flag, have))
                    linked = linked_soname(wanted)
                    if linked:
                        used.append(keep(linked))
                    elif wanted.startswith("(") and ".so" in wanted:
                        rich = _RICH_IF.match(wanted)
                        linked = linked_soname(rich[1]) if rich else None
                        if linked:
                            used.append(keep(linked))
                    repo.requires_evr.setdefault((name, evr), []).append((keep(wanted), flag, have))
            for path in fmt.findall(tag("c", "file")):
                if path.text:
                    repo.provides.setdefault(keep(path.text), []).append((None, None, name))
            if (given or used) and not name.endswith(("-debuginfo", "-debugsource")):
                repo.linked.append((keep(build), name, evr, tuple(dict.fromkeys(given)), tuple(dict.fromkeys(used))))
        repo.provides.setdefault(name, []).append(("=", evr, name))
        repo.evrs.setdefault(name, set()).add(evr)
        repo.binaries[name] = source or name
        if re.fullmatch(r"python3(?:\.\d+)?", name):
            repo.python[name.removeprefix("python")] = evr[1]
        element.clear()
    for entries in repo.provides.values():
        entries[:] = list(dict.fromkeys(entries))
    for entries in repo.requires.values():
        entries[:] = list(dict.fromkeys(entries))
    return repo


def repo_data(url, kind):
    root = ET.fromstring(_fetch(url.rstrip("/") + "/repodata/repomd.xml"))
    data = next((d for d in root.findall("m:data", _NS) if d.get("type") == kind), None)
    if data is None:
        raise PlanError("no %s metadata in %s" % (kind, url))
    return data.find("m:location", _NS).get("href"), data.find("m:checksum", _NS).text


def read_repo_data(url, href, parse):
    with tempfile.TemporaryDirectory(prefix="orbscli-primary-") as folder:
        stream, process = _open_primary(_fetch(url.rstrip("/") + "/" + href, 600), href, folder)
        try:
            return parse(stream)
        finally:
            stream.close()
            if process is not None and process.wait():
                raise PlanError("cannot decompress %s/%s" % (url.rstrip("/"), href))


def load_repo(url, cache_dir, force=False, records=False):
    base = url.rstrip("/")
    href, checksum = repo_data(base, "primary")
    cache = Path(cache_dir) / ("records" if records else "repo")
    cache.mkdir(parents=True, exist_ok=True)
    urlhash = hashlib.sha256(url.encode()).hexdigest()[:16]
    stored = cache / (("p3-" if records else "r11s-") + urlhash + "-" + checksum[:32] + ".pickle")
    if stored.is_file() and not force:
        try:
            with open(stored, "rb") as handle:
                return pickle.load(handle)
        except Exception:
            stored.unlink(missing_ok=True)
    for old in cache.glob("*-" + urlhash + "-*.pickle"):
        old.unlink(missing_ok=True)
    repo = read_repo_data(base, href, lambda stream: parse_primary(stream, records))
    temp = stored.with_suffix(".tmp")
    with open(temp, "wb") as handle:
        pickle.dump(repo, handle, protocol=5)
    temp.replace(stored)
    return repo


def parse_groups(stream):
    """Package names each comps group installs: its mandatory and default packagereqs."""
    groups = {}
    for _event, element in ET.iterparse(stream, events=("end",)):
        if element.tag != "group":
            continue
        ident = element.findtext("id")
        if ident:
            names = groups.setdefault(ident, [])
            for req in element.iter("packagereq"):
                if (req.get("type") or "mandatory") in ("mandatory", "default") and req.text:
                    names.append(req.text.strip())
        element.clear()
    return groups


def load_groups(url, cache_dir, force=False):
    """Comps groups of a repo, from its repomd group data; empty when it has none."""
    base = url.rstrip("/")
    root = ET.fromstring(_fetch(base + "/repodata/repomd.xml"))
    data = [d for d in root.findall("m:data", _NS) if (d.get("type") or "").startswith("group")]
    if not data:
        return {}
    data.sort(key=lambda d: d.get("type") != "group")
    href = data[0].find("m:location", _NS).get("href")
    cache = Path(cache_dir) / "groups"
    cache.mkdir(parents=True, exist_ok=True)
    stored = cache / (hashlib.sha256((url + href).encode()).hexdigest()[:24] + ".pickle")
    if stored.is_file() and not force:
        try:
            with open(stored, "rb") as handle:
                return pickle.load(handle)
        except Exception:
            stored.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="orbscli-groups-") as folder:
        stream, process = _open_primary(_fetch(base + "/" + href, 600), href, folder)
        try:
            groups = parse_groups(stream)
        finally:
            stream.close()
            if process is not None:
                process.wait()
    with open(stored, "wb") as handle:
        pickle.dump(groups, handle, protocol=5)
    return groups


def _pick_owner(repo, wanted, op, want, seen):
    owners = {entry[2] for entry in repo.provides.get(wanted, ()) if provide_holds(entry, op, want)}
    if not owners or owners & seen:
        return None
    return wanted if wanted in owners else sorted(owners)[0]


def install_closure(repo, names, depths=None):
    """Binary packages installing names pulls in, resolved from the repo's requires and provides.

    A requirement an already picked package provides adds nothing; otherwise the
    provider named like the requirement is taken, else the first by name. When
    depths is a dict it gets each picked package's requires distance from names.
    """
    seen, queue = set(), deque()
    depths = {} if depths is None else depths
    for name in names:
        picked = name if name in repo.binaries else _pick_owner(repo, name, None, None, seen)
        if picked and picked not in seen:
            seen.add(picked)
            depths[picked] = 0
            queue.append(picked)
    while queue:
        name = queue.popleft()
        for wanted, op, want in repo.requires.get(name, ()):
            if wanted.startswith(("rpmlib(", "(")):
                continue
            picked = _pick_owner(repo, wanted, op, want, seen)
            if picked and picked not in seen:
                seen.add(picked)
                depths[picked] = depths[name] + 1
                queue.append(picked)
    return seen


_PYDIST = re.compile(r"^python\d+\.\d+dist\(")


def merge_repos(repos):
    if len(repos) == 1:
        return repos[0]
    merged = Repo()
    for repo in repos:
        for key, entries in repo.provides.items():
            merged.provides.setdefault(key, []).extend(entries)
        if getattr(repo, "mock", False):
            continue
        for key, entries in repo.requires.items():
            merged.requires.setdefault(key, []).extend(entries)
        for key, entries in getattr(repo, "requires_evr", {}).items():
            merged.requires_evr.setdefault(key, []).extend(entries)
        for key, values in getattr(repo, "evrs", {}).items():
            merged.evrs.setdefault(key, set()).update(values)
        for key, values in repo.sources.items():
            merged.sources.setdefault(key, set()).update(values)
        merged.binaries.update(repo.binaries)
        merged.builds.update(getattr(repo, "builds", {}))
        merged.linked.extend(getattr(repo, "linked", []))
        merged.owners.update(getattr(repo, "owners", {}))
        merged.obsoletes_evr.update(getattr(repo, "obsoletes_evr", {}))
        merged.recommends.update(getattr(repo, "recommends", {}))
        merged.supplements.update(getattr(repo, "supplements", {}))
        if repo.base:
            merged.base_builds.update(getattr(repo, "builds", {}))
        else:
            merged.base_builds.update(getattr(repo, "base_builds", ()))
        merged.python.update(repo.python)
        for key, values in repo.obsoletes.items():
            merged.obsoletes.setdefault(key, set()).update(values)
        for key, built in repo.build_times.items():
            if built > merged.build_times.get(key, 0):
                merged.build_times[key] = built
        if repo.base:
            merged.base_bins.update(repo.binaries)
        else:
            merged.base_bins.update(repo.base_bins)
    side = set()
    for repo in repos:
        if not repo.base:
            side.update(set(repo.binaries) - repo.base_bins)
    merged.base_bins -= side
    return merged


_RE_SECTION = re.compile(
    r"(?ms)^%files\b([^\n]*)\n(.*?)(?=^%(?:files|changelog|package|description|prep|build|install|check|pre|post|"
    r"preun|postun|pretrans|posttrans|triggerin|triggerun|triggerpostun|verifyscript|generate_buildrequires|conf)\b|\Z)")
_RE_DIRECTIVE = re.compile(r"^%(?:attr|config|verify|lang|defattr|caps|dir|doc|license|ghost|artifact)\b(?:\([^)]*\))?\s*")


def binary_name(arguments, source):
    try:
        words = shlex.split(arguments)
    except ValueError:
        return source
    position, subname = 0, None
    while position < len(words):
        word = words[position]
        if word == "-n" and position + 1 < len(words):
            return words[position + 1]
        if word in ("-f", "-s"):
            position += 2
            continue
        if not word.startswith("-") and subname is None:
            subname = word
        position += 1
    return source + "-" + subname if subname else source


def _add_cmake(found, name, module):
    if not module:
        return
    key = "cmake(%s)" % module
    found[name].add(key)
    lower = "cmake(%s)" % module.lower()
    if lower != key:
        found[name].add(lower)


def _expand_file_macros(line, arch, source=None):
    lib = "/usr/lib64" if arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else "/usr/lib"
    extras = (("%{name}", source), ("%{NAME}", source)) if source else ()
    for macro, value in extras + (
        ("%{buildroot}", ""),
        ("%{_libdir}", lib),
        ("%{_bindir}", "/usr/bin"),
        ("%{_sbindir}", "/usr/sbin"),
        ("%{_libexecdir}", "/usr/libexec"),
        ("%{_datadir}", "/usr/share"),
        ("%{_includedir}", "/usr/include"),
        ("%{_mandir}", "/usr/share/man"),
        ("%{_infodir}", "/usr/share/info"),
        ("%{_sysconfdir}", "/etc"),
        ("%{_prefix}", "/usr"),
        ("%{_exec_prefix}", "/usr"),
        ("%{_sharedstatedir}", "/var/lib"),
        ("%{_localstatedir}", "/var"),
        ("%{_texmf_main}", "/usr/share/texlive/texmf-dist"),
        ("%{_texmf_dist}", "/usr/share/texlive/texmf-dist"),
        ("%{_qt6_libdir}", lib),
        ("%{_qt6_archdatadir}", lib + "/qt6"),
        ("%{_qt6_bindir}", lib + "/qt6/bin"),
        ("%{_qt6_plugindir}", lib + "/qt6/plugins"),
        ("%{_qt6_qmldir}", lib + "/qt6/qml"),
        ("%{_qt6_headerdir}", "/usr/include/qt6"),
        ("%{_qt6_includedir}", "/usr/include/qt6"),
        ("%{_qt6_datadir}", "/usr/share/qt6"),
    ):
        if macro in line:
            line = line.replace(macro, value)
    return line


def _filelist_flag(arguments):
    try:
        words = shlex.split(arguments)
    except ValueError:
        words = arguments.split()
    if "-f" in words:
        pos = words.index("-f")
        if pos + 1 < len(words):
            return words[pos + 1]
    return ""


def _filelist_role(path, source, has_devel):
    if not path:
        return ""
    base = path.rsplit("/", 1)[-1]
    if "%{" in base:
        base = base.replace("%{name}", source).replace("%{NAME}", source)
    if base == source + "-devel.files":
        return "devel"
    if base == source + ".files":
        return "runtime" if has_devel else "all"
    return ""


def files_provides(expanded, source, arch):
    found = defaultdict(set)
    wide = "(64bit)" if arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else ""
    sections = list(_RE_SECTION.finditer(expanded))
    flags = [_filelist_flag(section[1]) for section in sections]
    has_devel = any(_filelist_role(flag, source, True) == "devel" for flag in flags)
    lib = "/usr/lib64" if arch in ("x86_64", "aarch64", "ppc64le", "s390x", "riscv64") else "/usr/lib"
    for section, flag in zip(sections, flags):
        name = binary_name(section[1], source)
        for raw in section[2].splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("%exclude"):
                continue
            line = _expand_file_macros(line, arch, source)
            while True:
                stripped = _RE_DIRECTIVE.sub("", line, count=1)
                if stripped == line:
                    break
                line = stripped
            first = next((token for token in line.split() if token.startswith("/")), None)
            for path in brace_expand(first) if first else ():
                _file_provides(found, name, path, wide)
        role = _filelist_role(flag, source, has_devel)
        if role in ("devel", "all"):
            _file_provides(found, name, lib + "/pkgconfig/*.pc", wide)
            found[name].add("glob:cmake(*)@%s" % name)
    return found


def packaged_binaries(expanded, source):
    """Binaries whose %files section lists files itself. rpm builds no package for an empty one, and a
    section that only names a generated file list cannot be checked before the build."""
    found = set()
    for section in _RE_SECTION.finditer(expanded):
        lines = [raw.strip() for raw in section[2].splitlines()]
        listed = [line for line in lines if line and not line.startswith(("#", "%exclude", "%defattr"))]
        if listed:
            found.add(binary_name(section[1], source))
    return found


def brace_expand(path):
    match = re.search(r"\{([^{}%]*,[^{}%]*)\}", path)
    if not match:
        return [path]
    out = []
    for option in match[1].split(","):
        out += brace_expand(path[:match.start()] + option + path[match.end():])
    return out


def _file_provides(found, name, path, wide):
    if True:
        if True:
            if any(char in path for char in "%{}"):
                return
            literal = not any(char in path for char in "*?[]")
            if literal and not path.endswith("/"):
                found[name].add(path)
            pc = re.search(r"/pkgconfig/([^/*?\[\]]+)\.pc$", path)
            if pc:
                found[name].add("pkgconfig(%s)" % pc[1])
            cmake_glob = re.search(r"/cmake/([A-Za-z0-9_+.-]+)\*/?$", path)
            if cmake_glob:
                found[name].add("glob:cmake(%s*)@%s" % (cmake_glob[1], name))
            pc_glob = re.search(r"/pkgconfig/([A-Za-z0-9_.+-]*)\*(?:\.pc)?$", path)
            if pc_glob:
                found[name].add("glob:pkgconfig(%s*)@%s" % (pc_glob[1], name))
            pc_wild = re.search(r"/pkgconfig/([^/]*[?*][^/]*)\.pc$", path)
            if pc_wild:
                found[name].add("glob:pkgconfig(%s)@%s" % (pc_wild[1], name))
            perl_mod = re.search(r"/perl5/(?:vendor_perl/)?([A-Za-z][A-Za-z0-9_]*(?:/[A-Za-z0-9_]+)*)\.pm$", path)
            if perl_mod and literal:
                found[name].add("perl(%s)" % perl_mod[1].replace("/", "::"))
            perl_dir = re.search(r"/perl5/(?:vendor_perl/)?([A-Z][A-Za-z0-9_]*)\*?/?$", path)
            if perl_dir:
                found[name].add("perldir(%s)" % perl_dir[1])
            tex_dir = re.search(r"/tex/[A-Za-z0-9_-]+/([A-Za-z0-9_.+-]+)/$", path)
            if tex_dir:
                found[name].add("texdir(%s)" % tex_dir[1])
            cmake = re.search(r"/([A-Za-z0-9_+.-]+?)(?:-c|C)onfig\.cmake$", path)
            if cmake:
                _add_cmake(found, name, cmake[1])
            directory = re.search(r"/cmake/([A-Za-z0-9_+.-]+)/?$", path)
            if directory and literal:
                _add_cmake(found, name, directory[1])
                bare = re.sub(r"-\d[\d.]*$", "", directory[1])
                if bare != directory[1]:
                    _add_cmake(found, name, bare)
            versioned = re.search(r"/cmake/([A-Za-z0-9_+.-]+?)-\*/?$", path)
            if versioned:
                _add_cmake(found, name, versioned[1])
            globbed = re.search(r"/cmake/([A-Za-z0-9_+.-]+)/(?:\*|[^/]*\*[^/]*\.cmake|[^/]*[Cc]onfig[^/]*\.cmake)$", path)
            if globbed:
                _add_cmake(found, name, globbed[1])
            soname = re.search(r"/(lib[A-Za-z0-9_+.-]*\.so\.\d+)$", path)
            if soname and literal:
                found[name].add(soname[1] + "()" + wide)
            soname_glob = re.search(r"/(lib[A-Za-z0-9_+.-]*\.so\.\d+)\*$", path)
            if soname_glob:
                found[name].add(soname_glob[1] + "()" + wide)
            so_star = re.search(r"/(lib[A-Za-z0-9_+.-]+)\.so\.\*$", path)
            if so_star:
                found[name].add("glob:soname(%s)@%s" % (so_star[1], name))

    return found


_RE_LINES = {
    "source": re.compile(r"(?im)^(Source\d*)\s*:\s*(\S+)"),
    "patch": re.compile(r"(?im)^(Patch\d*)\s*:\s*(\S+)"),
}


def arch_applies(expanded, arch):
    exclusive = re.findall(r"(?im)^ExclusiveArch\s*:\s*(.+)$", expanded)
    exclude = re.findall(r"(?im)^ExcludeArch\s*:\s*(.+)$", expanded)
    if exclusive:
        allowed = {token for line in exclusive for token in line.split()}
        if arch not in allowed:
            return False
    if exclude:
        blocked = {token for line in exclude for token in line.split()}
        if arch in blocked:
            return False
    return True


@dataclass
class Spec:
    name: str
    path: str = ""
    hash: str = ""
    evr: tuple | None = None
    arches: list = field(default_factory=list)
    brs: dict = field(default_factory=dict)
    binaries: list = field(default_factory=list)
    files: dict = field(default_factory=dict)
    dynamic: bool = False
    flags: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    patches: list = field(default_factory=list)
    hashes: dict = field(default_factory=dict)
    error: str = ""
    rpm_name: str = ""
    chain_deps: list = field(default_factory=list)
    runtime: list = field(default_factory=list)
    obsoletes: list = field(default_factory=list)
    loaded: bool = False

    def to_json(self):
        data = dict(self.__dict__)
        data["evr"] = list(self.evr) if self.evr else None
        return data

    @staticmethod
    def from_json(data):
        spec = Spec(data["name"])
        spec.__dict__.update(data)
        spec.evr = tuple(data["evr"]) if data.get("evr") else None
        return spec


class Tooling:
    """rpmspec access shared by index building and bcond retries."""

    def __init__(self, cli, root, loads, cache_dir, lua_dir=None):
        self.cli = cli
        self.root = Path(root)
        self.loads = list(loads)
        self.macro_index = {}
        self.brs_of = None
        self.cache_dir = Path(cache_dir)
        self.lua_dir = Path(lua_dir) if lua_dir else None
        self._lua_cache = {}
        self._lua_lock = threading.Lock()
        self.tmp = tempfile.gettempdir()
        self.engine = _engine.Engine(_engine.default_workers())

    def lua_fixed(self, path):
        """Rewrite a macro file copy so lua requires resolve from the lua dir."""
        if not self.lua_dir:
            return path
        with self._lua_lock:
            hit = self._lua_cache.get(path)
            if hit is not None:
                return hit
            src = Path(path)
            try:
                text = src.read_text(encoding="utf-8", errors="replace")
            except OSError:
                result = path
            else:
                result = path
                if "require" in text:
                    rewritten = text
                    for name in ("oreon.srpm.python", "oreon.srpm.fonts", "oreon.srpm.forge",
                                 "oreon.srpm._forge_util", "oreon.common", "oreon.rpm.pyproject_getopt"):
                        module = self.lua_dir / (name.replace(".", "/") + ".lua")
                        if not module.is_file():
                            continue
                        loader = ('(package.loaded["%s"] or (function() package.loaded["%s"] = dofile("%s") '
                                  'return package.loaded["%s"] end)())' % (name, name, module, name))
                        rewritten = re.sub(r"require\s*(\(\s*)?(['\"])%s\2(\s*\))?" % re.escape(name),
                                           lambda _m, loader=loader: loader, rewritten)
                    if rewritten != text:
                        out = self.lua_dir / "macros"
                        out.mkdir(parents=True, exist_ok=True)
                        dest = out / src.name
                        tmp = dest.parent / (dest.name + ".%d.tmp" % threading.get_ident())
                        tmp.write_text(rewritten, encoding="utf-8")
                        os.replace(tmp, dest)
                        result = str(dest)
            self._lua_cache[path] = result
            return result

    def arguments(self, arch, spec, extra=()):
        command = [*self.cli._rpmspec_distro_args(), *self.cli._rpmspec_target_args(arch),
                   "--define", "dist .or11", "--define", "_tmppath " + self.tmp,
                   "--define", "_sourcedir " + str(Path(spec).parent),
                   "--define", "oreon_bootstrap %{nil}",
                   "--define", "oreon_bootstrap_probe 1"]
        for load in self.loads:
            command += ["--load", self.lua_fixed(load)]
        command += list(extra)
        if self.brs_of is not None:
            seen = set(self.loads)
            for item in self.brs_of(Path(spec).parent.name):
                for path in self.macro_index.get(item, ()):
                    if path not in seen:
                        seen.add(path)
                        command += ["--load", self.lua_fixed(path)]
        try:
            wants_extras = "%pyproject_extras_subpkg" in Path(spec).read_text(encoding="utf-8", errors="replace")
        except OSError:
            wants_extras = False
        if wants_extras:
            seen = set(self.loads)
            for path in self.macro_index.get("pyproject-rpm-macros", ()):
                fixed = self.lua_fixed(path)
                if fixed not in command:
                    command += ["--load", fixed]
        command += ["--undefine", "fedora", "--undefine", "eln", "--undefine", "rhel",
                    "--define", "oreon 11"]
        return command

    def query(self, arch, spec, kind, fmt=None, extra=()):
        target, ops = _engine.operations(self.arguments(arch, spec, extra))
        try:
            return self.engine.query(target, ops, spec, kind, fmt)
        except _engine.EngineError as exc:
            raise PlanError(str(exc)) from exc

    def expanded(self, arch, spec, extra=()):
        return self.query(arch, spec, "expand", extra=extra)


_FMT = ("%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\x1f[%{PROVIDENAME} %{PROVIDEFLAGS:depflags} "
        "%{PROVIDEVERSION}\x1d]\x1f[%{REQUIRENAME}\x1c%{REQUIREFLAGS:depflags}\x1c%{REQUIREVERSION}\x1d]\x1e")


_BOOTSTRAP_DECLARATION = re.compile(
    r"(?m)^(?:%bcond(?:_with|_without)?\s+bootstrap\b.*|%oreon_bootstrap\s*|%\{!\?oreon_bootstrap:.*\})$")
_BOOTSTRAP_USE = re.compile(r"(?<!%%\{\?)(?<!%%\{!\?)(?:with|without)_bootstrap\b|\b(?:with|without) bootstrap\b")


def spec_flags(raw):
    flags = []
    if _BOOTSTRAP_USE.search(_BOOTSTRAP_DECLARATION.sub("", raw)):
        flags.append("bootstrap")
    if re.search(r"(?m)^%bcond(?:_with|_without)?\s+check\b|%\{(?:with|without) check\}", raw):
        flags.append("check")
    if "bootstrap" not in flags and re.search(r"%\{\??bootstrap\}|%\{!\?bootstrap\}|%if\s+.*%\{?\??bootstrap", raw):
        flags.append("macro_bootstrap")
    if "perl_bootstrap" in raw:
        flags.append("perl_bootstrap")
    for found in re.finditer(r"(?m)^%global\s+goipath\s+(\S+)", raw):
        flags.append("goipath:" + found[1])
    for found in re.finditer(r"(?m)^%bcond(?:_with|_without)?\s+((?:tests?|testsuite|check_tests|docs?|doc_build|manual|man|sphinx|typecheck|lint)\b)", raw):
        flag = "bcond:" + found[1]
        if flag not in flags:
            flags.append(flag)
    for found in re.finditer(r"(?m)^%bcond(?:_with|_without)?\s+(perl_\w+_enables_\w+)", raw):
        flag = "bcond:" + found[1]
        if flag not in flags:
            flags.append(flag)
    return flags


_HEAD_FMT = ("%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{NAME}\t[%{EXCLUSIVEARCH} ]\t[%{EXCLUDEARCH} ]\x1f"
             "[%{REQUIRENAME}\x1c%{REQUIREFLAGS:depflags}\x1c%{REQUIREVERSION}\x1d]")


def read_head(tool, path, arch="x86_64"):
    out = tool.query(arch, path, "srpm", _HEAD_FMT)
    head, _, tail = out.partition("\x1f")
    fields = head.split("\t")
    if len(fields) != 6:
        raise PlanError("unexpected srpm header")
    brs = []
    for item in tail.split("\x1d"):
        parts = item.strip("\n").split("\x1c")
        if len(parts) != 3 or not parts[0] or parts[0].startswith("rpmlib("):
            continue
        name, flags, version = parts[0], parts[1].strip(), parts[2].strip()
        brs.append(" ".join([name, flags, version]) if version else name)
    return (fields[0], fields[1], fields[2]), fields[3], fields[4], fields[5], brs


def arch_ok(arch, exclusive, exclude):
    if exclusive.split() and arch not in exclusive.split():
        return False
    return arch not in exclude.split()


def runtime_names(raw):
    names = []
    for match in re.finditer(r"(?m)^Requires(?:\([^)]*\))?:\s*(.+)$", raw):
        for item in re.split(r"[\s,]+(?=[A-Za-z_/])", match[1].strip()):
            bits = item.split()
            name = bits[0] if bits else ""
            if not name or "%" in name or name.startswith(("/", "(")):
                continue
            if len(bits) >= 3 and bits[1] in ("=", ">=", "<=", ">", "<") and "%" not in bits[2]:
                name = " ".join(bits[:3])
            if name not in names:
                names.append(name)
    return names


def obsoleted_names(raw):
    names = []
    for match in re.finditer(r"(?m)^Obsoletes(?:\([^)]*\))?:\s*(.+)$", raw):
        for item in re.split(r"[\s,]+(?=[A-Za-z_])", match[1].strip()):
            bits = item.split()
            name = bits[0] if bits else ""
            if name and "%" not in name and not name.startswith(("/", "(")) and name not in names:
                names.append(name)
    return names


def read_spec(tool, name, arches, head=None, light=None):
    path = tool.root / name / (name + ".spec")
    spec = Spec(name, str(path))
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        spec.error = "cannot read spec: " + str(exc)
        return spec
    spec.flags = spec_flags(raw)
    try:
        if head is None:
            head = read_head(tool, path)
        spec.evr, spec.rpm_name = head[0], head[1]
        wide = [arch for arch in arches if arch_ok(arch, head[2], head[3])] or list(arches)
        spec.arches = wide
        sensitive = bool(ARCH_SENSITIVE.search(raw))
        binaries = {}
        for position, arch in enumerate(wide):
            if position and not sensitive:
                spec.brs[arch] = spec.brs[wide[0]]
                continue
            spec.brs[arch] = head[4] if arch == "x86_64" else read_head(tool, path, arch)[4]
            for record in tool.query(arch, path, "binaries", _FMT).split("\x1e"):
                if not record.strip():
                    continue
                entry_head, _, rest = record.partition("\x1f")
                prov_tail, _, req_tail = rest.partition("\x1f")
                bname, epoch, version, release = entry_head.strip().split("\t")
                item = binaries.setdefault(bname, {"name": bname, "evr": [epoch, version, release],
                                                   "provides": [], "files": [], "requires": []})
                for line in prov_tail.split("\x1d"):
                    parts = line.split()
                    if not parts:
                        continue
                    entry = [parts[0], parts[1] if len(parts) > 2 else "", parts[2] if len(parts) > 2 else ""]
                    if entry not in item["provides"]:
                        item["provides"].append(entry)
                for item_req in req_tail.split("\x1d"):
                    parts = item_req.strip("\n").split("\x1c")
                    if len(parts) != 3 or not parts[0] or parts[0].startswith(("rpmlib(", "/")):
                        continue
                    entry = [parts[0], parts[1].strip(), parts[2].strip()]
                    if entry not in item["requires"]:
                        item["requires"].append(entry)
        if light is not None:
            spec.chain_deps = list(light.chain_deps)
            for item in light.binaries:
                if item["name"] in binaries:
                    target = binaries[item["name"]]
                    target["files"] = sorted(set(target["files"]) | set(item["files"]))
                    for entry in item["provides"]:
                        if entry not in target["provides"]:
                            target["provides"].append(entry)
        spec.binaries = list(binaries.values())
        spec.dynamic = bool(re.search(r"(?m)^%generate_buildrequires\b", raw))
        spec.runtime = runtime_names(raw)
        spec.obsoletes = obsoleted_names(raw)
        spec.hashes = {m[1]: m[2] for m in re.finditer(r"(?m)^%global\s+source(\d+)_hash\s+([0-9a-f]{64})\s*$", raw)}
    except (PlanError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
        spec.error = str(exc) or exc.__class__.__name__
        return spec
    spec.loaded = True
    return spec


def deepen(tool, spec):
    expanded = tool.expanded("x86_64", Path(spec.path))
    spec.sources = [[m[1], m[2]] for m in _RE_LINES["source"].finditer(expanded)]
    spec.patches = [[m[1], m[2]] for m in _RE_LINES["patch"].finditer(expanded)]


def list_spec_names(root):
    root = Path(root)
    return sorted(child.name for child in root.iterdir() if child.is_dir() and (child / (child.name + ".spec")).is_file())


def build_index(tool, names, arches, jobs=8):
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return dict(zip(names, pool.map(lambda item: read_spec(tool, item, arches), names)))


def alt_args(spec):
    args = []
    if "perl_bootstrap" in spec.flags:
        args += ["--define", "perl_bootstrap 1"]
    if "check" in spec.flags:
        args += ["--without", "check"]
    if "bootstrap" in spec.flags:
        args += ["--with", "bootstrap"]
    if "macro_bootstrap" in spec.flags:
        args += ["--define", "bootstrap 1"]
    for flag in spec.flags:
        if flag.startswith("bcond:"):
            args += ["--without", flag[6:]]
    return args


def _fuzzy_key(key):
    match = re.fullmatch(r"(cmake|pkgconfig)\((.+)\)", key)
    if not match:
        return ""
    return match[1] + ":" + re.sub(r"\d+$", "", match[2].lower())


def _norm(value):
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def _stems(base):
    trimmed = re.sub(r"^(qt\d)-qt", r"\1", re.sub(r"-(devel|libs|static)$", "", base or ""))
    stems = {_norm(trimmed), _norm(trimmed.removeprefix("lib"))}
    stems.update(stem[:-1] for stem in list(stems) if len(stem) >= 4 and stem.endswith("d"))
    return tuple(stem for stem in stems if len(stem) >= 3)


def _stem_match(stems, target):
    return any(stem in target or target in stem for stem in stems)


class Resolver:
    def __init__(self, specs, repos, arches):
        self.specs = specs
        self.repos = repos
        self.arches = arches
        self._unserved_lock = threading.Lock()
        self.glob_stems = {}
        self.table = defaultdict(list)
        self.rust = defaultdict(list)
        self.binary_owner = {}
        self.weak = defaultdict(set)
        self.owned = defaultdict(list)
        self.fuzzy = defaultdict(list)
        self.gopaths = defaultdict(set)
        self.globs = defaultdict(list)
        self.chain = set()
        self._runtime_memo = {}
        self._closure_memo = {}
        self._closure_chain = None
        self.file_gap_cache = {}
        for spec in specs.values():
            if spec.error:
                continue
            for binary in spec.binaries:
                self._add_binary(spec, binary)

    def _add(self, key, source, op, evr):
        if key.startswith("glob:"):
            body, _, base = key[5:].partition("@")
            self.globs[source].append((body, base, op or None, evr))
            if base not in self.glob_stems:
                self.glob_stems[base] = _stems(base)
            return
        entry = (source, op or None, evr)
        if entry not in self.table[key]:
            self.table[key].append(entry)
        self.owned[source].append(("t", key))
        fuzzy = _fuzzy_key(key)
        if fuzzy:
            self.fuzzy[fuzzy].append(entry)
            self.owned[source].append(("f", fuzzy))

    def _add_binary(self, spec, binary):
        bname = binary["name"]
        evr = tuple(binary["evr"]) if binary.get("evr") else None
        exact = "=" if evr else None
        self.binary_owner[bname] = spec.name
        self.owned[spec.name].append(("b", bname))
        self._add(bname, spec.name, exact, evr)
        for name, op, version in binary["provides"]:
            self._add(name, spec.name, op, evr_tuple(version) if op else None)
            bare = _ISA.sub("", name)
            if bare != name:
                evr = evr_tuple(version) if op else None
                for suffix in _ISA_SUFFIXES:
                    other = bare + suffix
                    if other != name:
                        self._add(other, spec.name, op, evr)
        for item in binary.get("files", ()):
            if evr and item.startswith(("cmake(", "pkgconfig(", "glob:cmake(", "glob:pkgconfig(")):
                self._add(item, spec.name, "=", evr)
            else:
                self._add(item, spec.name, None, None)
        python_names = [bname] + [item[0] for item in binary.get("provides", ())
                                  if item and item[0].startswith("python3-") and item[0] != bname and "(" not in item[0]]
        for python_name in python_names:
            python = re.fullmatch(r"python3(?:\.\d+)?-(.+)", python_name)
            if not python:
                continue
            dist, _, extra = python[1].partition("+")
            dist = re.sub(r"[-_.]+", "-", dist).lower()
            key = dist + ("[%s]" % extra.lower() if extra else "")
            for prefix in ("python3dist", "python3.14dist", "python3.15dist"):
                self._add("%s(%s)" % (prefix, key), spec.name, exact, evr)
                if not key.startswith("python-") and not extra:
                    self._add("%s(python-%s)" % (prefix, key), spec.name, exact, evr)
        crate = re.fullmatch(r"rust-(.+)-devel", bname)
        if crate:
            body = crate[1]
            stem, _, feature = body.partition("+")
            self.rust[stem].append((spec.name, bname, evr, feature))
            self.owned[spec.name].append(("r", stem))
            compats = set()
            compat = re.fullmatch(r"(.+?)(\d+(?:\.\d+)*)", stem)
            if compat:
                compats.add(compat[1])
            compat = re.fullmatch(r"(.+?)_([0-9]+(?:\.[0-9]+)+)", stem)
            if compat:
                compats.add(compat[1])
            for index in range(1, len(stem)):
                if re.fullmatch(r"\d+(?:\.\d+)+", stem[index:]) and not stem[index - 1] == "_":
                    compats.add(stem[:index])
            for base in compats:
                self.rust[base].append((spec.name, bname, evr, feature))
                self.owned[spec.name].append(("r", base))
        perl = re.fullmatch(r"perl-([A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*)", bname)
        if perl:
            self.weak["perl:" + perl[1]].add(spec.name)
            self.owned[spec.name].append(("w", "perl:" + perl[1]))
            self._add("perl(%s)" % perl[1].replace("-", "::"), spec.name, None, None)
        gem = re.fullmatch(r"rubygem-(.+)", bname)
        if gem:
            self._add("rubygem(%s)" % gem[1], spec.name, exact, evr)
        for stem in {re.sub(r"-devel$", "", bname)} if bname.endswith("-devel") else ():
            key = "dev:" + _norm(stem.removeprefix("lib"))
            self.weak[key].add(spec.name)
            self.owned[spec.name].append(("w", key))

    def refresh(self, spec):
        name = spec.name
        self.globs.pop(name, None)
        for kind, key in self.owned.pop(name, ()):
            if kind == "t":
                self.table[key] = [item for item in self.table[key] if item[0] != name]
            elif kind == "r":
                self.rust[key] = [item for item in self.rust[key] if item[0] != name]
            elif kind == "w":
                self.weak[key].discard(name)
            elif kind == "f":
                self.fuzzy[key] = [item for item in self.fuzzy[key] if item[0] != name]
            elif kind == "g":
                self.gopaths[key].discard(name)
            else:
                self.binary_owner.pop(key, None)
        if not spec.error:
            for binary in spec.binaries:
                self._add_binary(spec, binary)
            for flag in spec.flags:
                if flag.startswith("goipath:") and "%" not in flag:
                    self.gopaths[flag[8:]].add(name)
                    self.owned[name].append(("g", flag[8:]))

    def spec_providers(self, name, op, want):
        found = set()
        for key in provide_keys(name):
            for source, have_op, have in self.table.get(key, ()):
                if provide_holds((have_op, have), op, want):
                    found.add(source)
        crate = re.fullmatch(r"crate\(([^/)]+)(?:/([^)]+))?\)", name)
        if crate:
            stem, feature = crate.groups()
            options = [item for item in self.rust.get(stem, [])
                       if not op or item[2] is None or op_holds(evr_compare(item[2], want), op)]
            if feature:
                chosen = [item for item in options if item[3] == feature]
                if not chosen and feature == "default":
                    chosen = [item for item in options if not item[3] and not any(
                        other[0] == item[0] and other[3] == "default" for other in self.rust.get(stem, []))]
            else:
                chosen = [item for item in options if not item[3]]
            for source, _bname, _evr, _feature in chosen:
                found.add(source)
        golang = re.fullmatch(r"golang\((.+)\)", name)
        if golang and not found:
            best = max((path for path in self.gopaths if self.gopaths[path] and (golang[1] == path or golang[1].startswith(path + "/"))),
                       key=len, default=None)
            if best:
                found |= self.gopaths[best]
        mvn = re.fullmatch(r"mvn\(([^()]+)\)", name)
        if mvn and not found:
            parts = mvn[1].split(":")
            if len(parts) >= 2:
                for source, _mop, _mevr in self.table.get("mvn-artifact(" + parts[1] + ")", ()):
                    found.add(source)
            if not found:
                for arch in self.arches:
                    repo = self.repos[arch]
                    for entry in repo.provides.get(name, ()):
                        source = repo.binaries.get(entry[2] if len(entry) > 2 else None)
                        if source and source in self.specs:
                            found.add(source)
        tex = re.fullmatch(r"tex\(([A-Za-z0-9_.+-]+?)\.(?:sty|cls|def|clo|cfg|tex|fd|bst|bbx|cbx|lbx)\)", name)
        if tex and not found:
            for source, _op, _evr in self.table.get("texdir(%s)" % tex[1], ()):
                found.add(source)
        if not found and name.startswith(("cmake(", "pkgconfig(")):
            key = _fuzzy_key(name)
            for source, have_op, have in self.fuzzy.get(key, ()):
                if provide_holds((have_op, have), op, want):
                    found.add(source)
            inner = name[name.index("(") + 1:-1]
            kind = name[:name.index("(") + 1]
            other = "pkgconfig(" if kind == "cmake(" else "cmake("
            target = _norm(inner)
            claimed = set()
            for prefix in (kind, other):
                for module_key in (prefix + inner + ")", prefix + inner.lower() + ")"):
                    for source, _have_op, _have in self.table.get(module_key, ()):
                        claimed.add(source)
            near = set(found)
            for source, patterns in self.globs.items():
                if claimed and source not in claimed:
                    continue
                for pattern, base, have_op, have in patterns:
                    wild = pattern[len(kind):-1]
                    if not wild or not pattern.startswith(kind):
                        continue
                    if not fnmatch.fnmatchcase(inner.lower(), wild.lower()) and not fnmatch.fnmatchcase(inner, wild):
                        continue
                    if wild == "*" and not _stem_match(self.glob_stems[base], target):
                        continue
                    if provide_holds((have_op, have), op, want):
                        found.add(source)
            if len(found - near) > 1:
                owners = {repo.binaries.get(entry[2]) for repo in self.repos.values() if repo is not None
                          for entry in repo.provides.get(name, ()) if len(entry) > 2}
                known = (found - near) & owners
                if known:
                    found = near | known
            if not found:
                for module_key in (other + inner + ")", other + inner.lower() + ")"):
                    for source, have_op, have in self.table.get(module_key, ()):
                        if provide_holds((have_op, have), op, want):
                            found.add(source)
        so_need = re.fullmatch(r"(lib[A-Za-z0-9_+.-]+)\.so\.\d+\(\)(?:\(64bit\))?", name)
        if so_need and not found:
            want_lib = so_need[1]
            for source, patterns in self.globs.items():
                for pattern, _base, _have_op, _have in patterns:
                    if pattern == "soname(%s)" % want_lib:
                        found.add(source)
        perl = re.fullmatch(r"perl\(([A-Za-z0-9_:]+)\)", name)
        if perl and not found and not perl[1].startswith(":"):
            parts = perl[1].split("::")
            if not found:
                for length in range(len(parts), 0, -1):
                    owners = self.weak.get("perl:" + "-".join(parts[:length]))
                    if owners:
                        found |= owners
                        break
        if perl and not found:
            owners = sorted({source for source, _op, _evr in self.table.get("perldir(%s)" % perl[1].split("::")[0], ())}, key=lambda item: (len(item), item))
            if owners:
                found.add(owners[0])
        if len(found) > 1 and not name.startswith("mingw"):
            native = {source for source in found if not source.startswith("mingw-")}
            found = native or found
        return {source for source in found if source in self.specs}

    def atom(self, text, arch):
        name, op, want = split_atom(text)
        if not name:
            return Resolution(False, set(), {text.strip()}) if text.strip() else Resolution()
        if name.startswith("%"):
            return Resolution(False, set(), {text.strip()})
        repo = self.repos[arch]
        owners = self.spec_providers(name, op, want)
        mine = owners & self.chain
        if self.served(repo, name, op, want) and not (mine and self.base_only(repo, name, op, want)):
            gaps, missing, gap_reqs = self.repo_br_gaps(name, op, want, arch)
            if missing and owners:
                return Resolution(False, gaps | owners, set(), gap_reqs)
            if gaps or missing:
                return Resolution(False, gaps, set(missing), gap_reqs)
            pending = self._unreleased_spec(name)
            if pending:
                return Resolution(False, pending, set())
            later, later_reqs, lost = set(), {}, set()
            if mine:
                later, later_reqs, lost = self.spec_runtime_closure(mine, arch, name)
            for entry in repo_entries(repo, name, op, want):
                bname = entry[2] if len(entry) > 2 and entry[2] else None
                source = self.binary_owner.get(bname) if bname else None
                if source and source in self.chain:
                    more, more_reqs, more_lost = self.spec_runtime_closure({source}, arch, bname)
                    later = later | more
                    lost = lost | more_lost
                    for dep, found in more_reqs.items():
                        later_reqs.setdefault(dep, set()).update(found)
            if later or lost:
                return Resolution(False, later, set(lost), later_reqs)
            return Resolution()
        if mine:
            return Resolution(False, mine | self.spec_runtime(mine, arch, name), set())
        if owners:
            return Resolution(False, owners, set())
        return Resolution(False, set(), {text.strip()})

    def _published_anywhere(self, source):
        """True when any build of this source spec is in the repos.

        A published build carries the files its spec ships, so file requires
        owned by it resolve at depsolve time even when the spec itself is
        queued for a newer build. Only a source that has never built anywhere
        leaves its file requires missing.
        """
        key = source
        cached = self.base_check.get(key)
        if cached is None:
            spec = self.specs.get(source)
            rpm_name = (getattr(spec, "rpm_name", None) or source) if spec is not None else source
            cached = any(self.repos[a].sources.get(rpm_name) or self.repos[a].sources.get(source)
                         for a in self.repos)
            self.base_check[key] = cached
        return cached

    def _source_bins(self, repo):
        index = getattr(repo, "_source_bins", None)
        if index is None:
            index = defaultdict(set)
            for binary, source in repo.binaries.items():
                index[source].add(binary)
            repo._source_bins = index
        return index

    def file_gaps(self, repo, arch, binary, trail):
        """Unserved file requires reachable from a published binary.

        The depsolve of a later buildroot pulls the requires of every package
        it installs, and a file require whose owner has never built anywhere
        cannot be satisfied by any repo. Walk the requires of the published
        binaries (repo metadata carries them in full, including file paths)
        and report the file requires owned by specs that have never built.
        """
        key = (arch, binary)
        cached = self.file_gap_cache.get(key)
        if cached is not None:
            return cached
        self.file_gap_cache[key] = {}
        found = {}
        inner = trail | {binary}
        for wanted, rop, rwant in repo.requires.get(binary, ()):
            if not wanted or wanted.startswith(("rpmlib(", "%", "(")):
                continue
            if wanted.startswith("/"):
                owners = self.spec_providers(wanted, None, None)
                open_owners = {o for o in owners if not self._published_anywhere(o)}
                if open_owners:
                    found.setdefault(wanted, set()).update(open_owners)
                continue
            entries = repo_entries(repo, wanted, rop, rwant)
            if not entries:
                continue
            for pentry in entries:
                pbin = pentry[2] if len(pentry) > 2 and pentry[2] else None
                if not pbin or pbin == binary or pbin in inner:
                    continue
                for req, rowners in self.file_gaps(repo, arch, pbin, inner).items():
                    found.setdefault(req, set()).update(rowners)
        self.file_gap_cache[key] = found
        return found

    def newest_abi(self, repo):
        if hasattr(repo, "_newest_abi"):
            return repo._newest_abi
        with self._unserved_lock:
            if not hasattr(repo, "_newest_abi"):
                abis = [entry[1] for entry in repo.provides.get("python(abi)", ()) if entry[1]]
                repo._newest_abi = (max(abis, key=lambda evr: tuple(int(part) for part in re.findall(r"\d+", evr[1])))[1]
                                    if abis else None)
            return repo._newest_abi

    def unserved_index(self, repo):
        with self._unserved_lock:
            index = getattr(repo, "_unserved", None)
            if index is None:
                index = {}
                provides = repo.provides
                for binary, requires in repo.requires.items():
                    found = []
                    for wanted, rop, rwant in requires:
                        if not wanted or wanted.startswith(("rpmlib(", "/", "(")):
                            continue
                        keys = provide_keys(wanted)
                        if not rop:
                            if any(len(e) <= 2 or e[2] == binary for e in provides.get(wanted, ())):
                                continue
                            if any((e[2] if len(e) > 2 and e[2] else wanted) != binary
                                   for key in keys for e in provides.get(key, ())):
                                continue
                        else:
                            if any((len(e) <= 2 or e[2] == binary) and provide_holds(e, rop, rwant)
                                   for e in provides.get(wanted, ())):
                                continue
                            if any((e[2] if len(e) > 2 and e[2] else wanted) != binary
                                   for key in keys for e in provides.get(key, ())
                                   if provide_holds(e, rop, rwant)):
                                continue
                        found.append((wanted, rop, rwant))
                    if found:
                        index[binary] = found
                repo._unserved = index
            return index

    def repo_br_gaps(self, name, op, want, arch):
        repo = self.repos[arch]
        entries = repo_entries(repo, name, op, want)
        owners, missing, seen = set(), set(), set()
        gap_reqs = {}

        def require_text(wanted, rop, rwant):
            if rop and rwant is not None and rwant[1]:
                version = rwant[1] if not rwant[2] else "%s-%s" % (rwant[1], rwant[2])
                return "%s %s %s" % (wanted, rop, version)
            return wanted

        def provided_at_all(wanted):
            return bool(repo_entries(repo, wanted, None, None))

        def hard_note(wanted, rop, rwant, label=None, into=None):
            """A hole dnf cannot fill at all, whatever versions it picks."""
            owners_t, missing_t, gaps_t = into if into is not None else (owners, missing, gap_reqs)
            if provided_at_all(wanted):
                return True
            found = self.spec_providers(wanted, rop, rwant)
            if found:
                owners_t.update(found)
                for source in found:
                    gaps_t.setdefault(source, set()).add(label or require_text(wanted, rop, rwant))
                return False
            if rop and rwant is not None and rwant[1]:
                missing_t.add("%s %s %s" % (wanted, rop, rwant[1]))
            else:
                missing_t.add(wanted)
            return False

        def note(wanted, rop, rwant, label=None, into=None):
            owners_t, missing_t, gaps_t = into if into is not None else (owners, missing, gap_reqs)
            if self.served(repo, wanted, rop, rwant):
                return True
            if provided_at_all(wanted):
                return True
            found = self.spec_providers(wanted, rop, rwant)
            if found:
                owners_t.update(found)
                for source in found:
                    gaps_t.setdefault(source, set()).add(label or require_text(wanted, rop, rwant))
                return False
            if rop and rwant is not None and rwant[1]:
                missing_t.add("%s %s %s" % (wanted, rop, rwant[1]))
            else:
                missing_t.add(wanted)
            return False

        def provider_bins(wanted, rop, rwant):
            found = []
            seen_bins = set()
            for pe in repo_entries(repo, wanted, rop, rwant):
                pbin = pe[2] if len(pe) > 2 and pe[2] else wanted
                if pbin not in seen_bins:
                    seen_bins.add(pbin)
                    found.append(pbin)
            return found

        memo = getattr(repo, "_br_gap_walk", None)
        if memo is None:
            memo = {}
            repo._br_gap_walk = memo

        def atom_sat(name, op, want):
            if not name or name.startswith("%"):
                return True
            return (bool(repo_entries(repo, name, op, want))
                    or bool(self.spec_providers(name, op, want)))

        def rich_sat(node):
            """Whether an install transaction can satisfy this rich expression."""
            kind = node[0]
            if kind == "atom":
                name, op, want = split_atom(node[1])
                return atom_sat(name, op, want)
            _, items, ops = node
            parts = [_flatten(item) if item else ("atom", "") for item in items]
            if not ops:
                return all(rich_sat(part) for part in parts)
            if "or" in ops:
                return any(rich_sat(part) for part in parts)
            return all(rich_sat(part) for part in parts)

        def atom_present(name, op, want, have):
            if not name or name.startswith("%"):
                return True
            return any(binary in have for binary in provider_bins(name, op, want))

        def rich_present(node, have):
            """Whether an expression holds for the packages already in the install set."""
            kind = node[0]
            if kind == "atom":
                name, op, want = split_atom(node[1])
                return atom_present(name, op, want, have)
            _, items, ops = node
            parts = [_flatten(item) if item else ("atom", "") for item in items]
            if "or" in ops:
                return any(rich_present(part, have) for part in parts)
            return all(rich_present(part, have) for part in parts)

        def rich_needed(node, top, have):
            """The atoms an install transaction has to satisfy for a rich dep."""
            kind = node[0]
            if kind == "atom":
                return [node[1]]
            _, items, ops = node
            parts = [_flatten(item) if item else ("atom", "") for item in items]
            if "if" in ops or "unless" in ops:
                word = "if" if "if" in ops else "unless"
                index = ops.index(word)
                tail = ops[index + 1:]
                held = rich_present(parts[index + 1], have) if len(parts) > index + 1 else True
                if word == "unless":
                    held = not held
                if "else" in tail:
                    branch = parts[:index + 1] if held else parts[index + 2 + tail.index("else") - 1:]
                    if not held:
                        branch = parts[index + 2 + tail.index("else"):]
                    if not held and not branch:
                        return []
                elif held:
                    branch = parts[:index + 1]
                else:
                    return []
                out = []
                for part in branch:
                    got = rich_needed(part, False, have)
                    if got is None:
                        return [top]
                    out.extend(got)
                return out
            if "or" in ops:
                for part in parts:
                    if rich_sat(part):
                        got = rich_needed(part, False, have)
                        if got is None:
                            return [top]
                        return got
                return [top]
            out = []
            for part in parts:
                got = rich_needed(part, False, have)
                if got is None:
                    return [top]
                out.extend(got)
            return out

        def walk(binary):
            state = memo.get(binary)
            if state is not None:
                if state is not True:
                    owners.update(state[0])
                    missing.update(state[1])
                    for source, texts in state[2].items():
                        gap_reqs.setdefault(source, set()).update(texts)
                return
            owners_b, missing_b, gaps_b = set(), set(), {}
            visited = set()
            queue = [binary]
            while queue:
                current = queue.pop()
                if current in visited:
                    continue
                visited.add(current)
                for wanted, rop, rwant in repo.requires.get(current, ()):
                    if not wanted or wanted.startswith(("rpmlib(", "/")):
                        continue
                    if wanted.startswith("("):
                        atoms = rich_needed(parse_rich(wanted), wanted, visited)
                    else:
                        atoms = [wanted]
                    for atom_text in atoms:
                        atom_name, atom_op, atom_want = split_atom(atom_text)
                        if wanted.startswith("(") and not atom_op:
                            atom_op, atom_want = None, None
                        if not atom_name or atom_name.startswith("%"):
                            continue
                        if not hard_note(atom_name, atom_op, atom_want, into=(owners_b, missing_b, gaps_b)):
                            continue
                        queue.extend(provider_bins(atom_name, atom_op, atom_want))
            if not owners_b and not missing_b and not gaps_b:
                memo[binary] = True
                return
            memo[binary] = (owners_b, missing_b, gaps_b)
            owners.update(owners_b)
            missing.update(missing_b)
            for source, texts in gaps_b.items():
                gap_reqs.setdefault(source, set()).update(texts)

        roots = {entry[2] if len(entry) > 2 and entry[2] else name for entry in entries}
        for entry in entries:
            binary = entry[2] if len(entry) > 2 and entry[2] else name
            for wanted, rop, rwant in repo.requires.get(binary, ()):
                if not wanted or wanted.startswith(("rpmlib(", "/")):
                    continue
                key = (wanted, rop, rwant)
                if key in seen:
                    continue
                seen.add(key)
                if wanted.startswith("("):
                    atoms = rich_needed(parse_rich(wanted), wanted, roots)
                else:
                    atoms = [wanted]
                for atom_text in atoms:
                    atom_name, atom_op, atom_want = split_atom(atom_text)
                    if not wanted.startswith("("):
                        atom_name, atom_op, atom_want = wanted, rop, rwant
                    if not atom_name or atom_name.startswith("%"):
                        continue
                    if not note(atom_name, atom_op, atom_want):
                        continue
                    for pbin in provider_bins(atom_name, atom_op, atom_want):
                        walk(pbin)
        walked = set()
        queue = [entry[2] if len(entry) > 2 and entry[2] else name for entry in entries]
        while queue:
            binary = queue.pop()
            if binary in walked:
                continue
            walked.add(binary)
            for req, found in self.file_gaps(repo, arch, binary, frozenset({name})).items():
                owners.update(found)
                for owner in found:
                    gap_reqs.setdefault(owner, set()).add(req)
        return owners, missing, gap_reqs

    def base_only(self, repo, name, op, want):
        """A Python module provided only by the base branch, which a side-tag buildroot does not see."""
        bins = getattr(repo, "base_bins", set())
        if not bins:
            return False
        if getattr(repo, "_base_modules", None) is None:
            interp_bins = {entry[2] for entry in repo.provides.get("python(abi)", ()) if len(entry) > 2}
            interp_sources = {repo.binaries.get(binary) for binary in interp_bins} - {None}
            interp = {"python(abi)"} | interp_bins
            modules = {entry[2] for key, entries in repo.provides.items()
                       if _PYDIST.match(key) for entry in entries if len(entry) > 2}
            modules |= {binary for binary in bins
                        if any(item[0] in interp for item in repo.requires.get(binary, ()))}
            modules = {binary for binary in modules if repo.binaries.get(binary) not in interp_sources}
            repo._base_modules = modules & bins
        bins = repo._base_modules
        entries = repo_entries(repo, name, op, want)
        return bool(entries) and all(len(entry) > 2 and entry[2] in bins for entry in entries)

    def _unreleased_spec(self, name):
        store = self.specs
        if not hasattr(store, "done") or name not in store:
            return set()
        if store.done(name, self.repos):
            return set()
        return {name}

    def _tree_sources(self):
        names = getattr(self, "_tree_source_names", None)
        if names is None:
            names = set()
            for key in self.specs:
                names.add(key)
                spec = self.specs.get(key)
                rpm_name = getattr(spec, "rpm_name", "") if spec is not None else ""
                if rpm_name:
                    names.add(rpm_name)
            self._tree_source_names = names
        return names

    def retired_only(self, repo, name, op, want):
        """True when every repo provider is a binary whose source package has no spec in the tree
        while an in-tree spec provides the same capability, so the spec must build it instead."""
        entries = repo_entries(repo, name, op, want)
        if not entries:
            return False
        tree = self._tree_sources()
        for entry in entries:
            binary = entry[2] if len(entry) > 2 else None
            if not binary:
                return False
            source = repo.binaries.get(binary)
            if source is None or source in tree:
                return False
        return bool(self.spec_providers(name, op, want))

    def served(self, repo, name, op, want):
        entries = repo_entries(repo, name, op, want)
        if not entries:
            return False
        if self.retired_only(repo, name, op, want):
            return False
        newest = self.newest_abi(repo)
        if newest is None:
            return True
        for entry in entries:
            binary = entry[2] if len(entry) > 2 else None
            needs = [have for wanted, _flag, have in repo.requires.get(binary, ()) if wanted == "python(abi)" and have]
            if all(have[1] == newest for have in needs):
                return True
        return False

    def _binary_provides(self, binary, name):
        if names_provide(binary.get("name") or "", name):
            return True
        for entry in binary.get("provides") or ():
            if entry and names_provide(entry[0], name):
                return True
        return False

    def _runtime_reqs(self, spec, needed):
        if spec is None:
            return ()
        reqs, seen = [], set()
        for binary in getattr(spec, "binaries", None) or ():
            if needed and not self._binary_provides(binary, needed):
                continue
            for entry in binary.get("requires") or ():
                if isinstance(entry, str):
                    text = entry
                else:
                    text = " ".join(part for part in entry if part)
                if text and text not in seen:
                    seen.add(text)
                    reqs.append(text)
        if reqs or needed:
            return reqs
        if not getattr(spec, "runtime", None) and spec.path and Path(spec.path).is_file():
            spec.runtime = runtime_names(Path(spec.path).read_text(encoding="utf-8", errors="replace"))
        return getattr(spec, "runtime", ()) or ()

    def spec_runtime(self, owners, arch, needed=None):
        return self.spec_runtime_closure(owners, arch, needed)[0]

    def spec_runtime_closure(self, owners, arch, needed=None):
        """What installing the new builds of owners drags in, from the specs' runtime Requires.

        Every package in the chain will be published again, and its new binaries carry the
        Requires of its spec. A buildroot that installs one of them also installs whatever
        those Requires name, so the walk goes through every binary of a chain source, also
        when an older published build already serves the name. A Require that no published
        package serves is only satisfiable by a chain source, which must build first: those
        come back as the second result with the requirements they have to provide. A Require
        that neither the repos nor any spec provides comes back as the third result.
        """
        if self._closure_chain is not self.chain:
            self._closure_memo = {}
            self._closure_chain = self.chain
        key = (tuple(sorted(owners)), arch, needed or None)
        cached = self._closure_memo.get(key)
        if cached is not None:
            return cached
        repo = self.repos[arch]
        out, reqs, lost = set(), {}, set()
        queue = [(source, needed or None, source) for source in sorted(owners)]
        seen = {(source, atom) for source, atom, _origin in queue}
        while queue:
            source, atom, origin = queue.pop()
            spec = self.specs.load(source) if hasattr(self.specs, "load") and source in self.specs else None
            for req in self._runtime_reqs(spec, atom):
                rname, rop, rver = split_atom(req)
                if not rname or rname.startswith(("rpmlib(", "%", "/", "(")):
                    continue
                served = self.served(repo, rname, rop, rver)
                found = self.spec_providers(rname, rop, rver)
                if not served and not found and not repo_entries(repo, rname, rop, rver):
                    lost.add("%s (required by %s)" % (rname, source))
                for dep in sorted(found & self.chain):
                    if not served and dep not in owners:
                        out.add(dep)
                        reqs.setdefault(dep, set()).add(rname)
                    step = (dep, rname)
                    if step not in seen:
                        seen.add(step)
                        queue.append((dep, rname, origin))
        result = (out, reqs, lost)
        self._closure_memo[key] = result
        return result

    def _bins(self, name, owners):
        found = []
        for source in owners:
            spec = self.specs.get(source) if hasattr(self.specs, "get") else None
            for binary in getattr(spec, "binaries", ()) or ():
                bname = binary["name"]
                if names_provide(bname, name) or any(names_provide(item[0], name) for item in binary["provides"]):
                    found.append(bname)
        return found

    def requirement(self, text, arch):
        text = text.strip()
        if text.startswith("("):
            tree = parse_rich(text)
            if tree[0] == "group" and any(op in ("if", "unless") for op in tree[2]):
                branch, cond = _flatten(tree[1][0]), _flatten(tree[1][1] if len(tree[1]) > 1 else None)
                alt = None
                if "else" in tree[2] and len(tree[1]) > 2:
                    alt = _flatten(tree[1][2])
                cname, cop, cwant = split_atom(cond[1])
                repo = self.repos[arch]
                entries = [entry for entry in repo.provides.get(cname, ()) if entry[2] is not None]
                cond_true = False
                versioned = [entry for entry in entries if entry[1] is not None]
                if versioned:
                    best = max(versioned, key=functools.cmp_to_key(
                        lambda a, b: evr_compare(a[1], b[1])))
                    if best[0]:
                        cond_true = op_holds(evr_compare(best[1], cwant), cop)
                if cop == "=" and not cwant:
                    cond_true = bool(entries)
                if "unless" in tree[2]:
                    cond_true = not cond_true
                if not cond_true:
                    if alt is not None and alt[0] == "atom":
                        return self.requirement(alt[1], arch)
                    return Resolution()
                return self.requirement(branch[1], arch)
            clauses = _conjunction_clauses(tree)
            if clauses is not None:
                name = clauses[0][0]
                if self._repo_satisfies_all(name, clauses, arch) and not self.retired_only(self.repos[arch], name, None, None):
                    return Resolution()
                owners = self._conjunction_providers(name, clauses)
                if owners & self.chain:
                    return Resolution(False, owners & self.chain, set())
                if owners:
                    return Resolution(False, owners, set())
                return Resolution(False, set(), {text})
            return eval_rich(tree, lambda value: self.atom(value, arch), text)
        return self.atom(text, arch)

    def _repo_satisfies_all(self, name, clauses, arch):
        repo = self.repos[arch]
        for entry in repo_entries(repo, name):
            if all(provide_holds(entry, op, want) for _n, op, want in clauses):
                return True
        return False

    def _conjunction_providers(self, name, clauses):
        crate = re.fullmatch(r"crate\(([^/()]+)(?:/([^)]+))?\)", name)
        if crate:
            stem, feature = crate.groups()
            options = [item for item in self.rust.get(stem, []) if self._evr_holds_all(item[2], clauses)]
            if feature:
                chosen = [item for item in options if item[3] == feature]
            else:
                chosen = [item for item in options if not item[3]]
            if not chosen and feature == "default":
                chosen = [item for item in options if not item[3] and not any(
                    other[0] == item[0] and other[3] == "default" for other in self.rust.get(stem, []))]
            return {item[0] for item in chosen}
        owners = set()
        for key in provide_keys(name):
            for source, have_op, have in self.table.get(key, ()):
                if self._provide_holds_all((have_op, have), clauses):
                    owners.add(source)
        return owners

    def _evr_holds_all(self, evr, clauses):
        for _n, op, want in clauses:
            if op and evr is not None and not op_holds(evr_compare(evr, want), op):
                return False
        return True

    def _provide_holds_all(self, entry, clauses):
        for _n, op, want in clauses:
            if not provide_holds(entry, op, want):
                return False
        return True

    def suggest(self, text):
        name, _op, _want = split_atom(text)
        out = set()
        found = re.fullmatch(r"(?:pkgconfig|cmake)\(([^)]+)\)", name)
        if found:
            out |= self.weak.get("dev:" + _norm(found[1].removeprefix("lib")), set())
        found = re.fullmatch(r"python3(?:\.\d+)?dist\(([^)\[]+)", name)
        if found:
            candidate = "python-" + re.sub(r"[-_.]+", "-", found[1]).lower()
            if candidate in self.specs:
                out.add(candidate)
        found = re.fullmatch(r"rubygem\(([^)]+)\)", name)
        if found and "rubygem-" + found[1] in self.specs:
            out.add("rubygem-" + found[1])
        if name in self.specs:
            out.add(name)
        return sorted(out)


def nvr_is_published(planner, name):
    """True when the spec's current NVR is already in the merged repos on every arch."""
    name = show(name)
    store = getattr(planner, "specs", None)
    repos = getattr(planner, "repos", None)
    if store is None or repos is None:
        return False
    if hasattr(store, "done") and name in store:
        return bool(store.done(name, repos))
    spec = store.get(name) if hasattr(store, "get") else None
    if spec is None or getattr(spec, "evr", None) is None or not hasattr(spec, "error"):
        return False
    return published(spec, repos)


def source_evrs(repo, rpm_name, binaries=()):
    have = set(repo.sources.get(rpm_name, ()))
    if have:
        return have
    found = set()
    for binary in binaries:
        source = repo.binaries.get(binary)
        if source and source == binary:
            found.update(repo.sources.get(source, ()))
    return found


def published(spec, repos):
    if spec.error or spec.evr is None:
        return False
    binaries = [item.get("name") for item in spec.binaries or ()]
    for arch in spec.arches:
        if tuple(spec.evr) not in source_evrs(repos[arch], spec.rpm_name or spec.name, binaries):
            return False
    return True


def boot_options(candidates):
    names = list(candidates)
    if not names:
        return
    limit = 8 if len(names) <= 16 else 3
    for count in range(1, min(len(names), limit) + 1):
        for option in combinations(names, count):
            yield list(option)


def tarjan(graph):
    index, low, on_stack, stack, result = {}, {}, set(), [], []
    counter = [0]
    for start in sorted(graph):
        if start in index:
            continue
        work = [(start, iter(sorted(graph.get(start, ()))))]
        index[start] = low[start] = counter[0]
        counter[0] += 1
        stack.append(start)
        on_stack.add(start)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in graph:
                    continue
                if child not in index:
                    index[child] = low[child] = counter[0]
                    counter[0] += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph.get(child, ())))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                result.append(sorted(component))
    return result


@dataclass
class Plan:
    layers: list = field(default_factory=list)
    blocked: dict = field(default_factory=dict)
    graph: dict = field(default_factory=dict)
    notes: dict = field(default_factory=dict)
    done: set = field(default_factory=set)
    unresolved: dict = field(default_factory=dict)
    warnings: dict = field(default_factory=dict)
    bootstrap: dict = field(default_factory=dict)

    @property
    def chain(self):
        return chain_text(self.layers, self.bootstrap)

    def names(self):
        return {show(name) for layer in self.layers for name in layer}


def show(name):
    return name.removesuffix(BOOT)


_CHAIN_PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]*$")


def parse_manual_chain(chain):
    """Parse a chain the way the build service does in rpmbuild_order._parse_manual_chain.

    name#boot is a bootstrap build plus an immediate full build in the next
    inserted layer. Listing the same name again after that is invalid.
    A repeated plain name still marks every earlier copy as bootstrap.
    """
    raw_groups = chain.split(":")
    if any(not group.strip() for group in raw_groups):
        raise ValueError("Chain contains an empty group")
    layers = []
    boots = {}
    counts = {}
    boot_used = set()
    for raw_group in raw_groups:
        group = []
        seen = set()
        group_boots = set()
        follow = []
        for token in raw_group.replace(",", " ").split():
            boot = token.endswith(BOOT)
            name = token[:-len(BOOT)] if boot else token
            if not name or not _CHAIN_PACKAGE_RE.fullmatch(name):
                raise ValueError("Invalid package name in chain: %s" % token)
            if name in seen:
                raise ValueError("Package appears more than once in the same group: %s" % name)
            seen.add(name)
            group.append(name)
            counts[name] = counts.get(name, 0) + 1
            if boot:
                group_boots.add(name)
                boot_used.add(name)
                follow.append(name)
                counts[name] += 1
        if group_boots:
            boots[len(layers)] = group_boots
        layers.append(group)
        if follow:
            layers.append(follow)
        for name, count in counts.items():
            if name in boot_used and count > 2:
                raise ValueError("%s#boot already includes the full build" % name)
    return layers, boots


def chain_bootstrap_self_check(planner, text):
    """Errors for #boot marks or repeats that the build service would reject."""
    errors = []
    try:
        layers, _boots = parse_manual_chain(text)
    except ValueError as exc:
        return [str(exc)]
    marks = chain_bootstrap_names(layers)
    checked = set()
    for index, group in enumerate(layers):
        for name in group:
            if name not in marks[index] or name in checked:
                continue
            checked.add(name)
            spec = planner.specs.get(name) if planner is not None else None
            if spec is None:
                errors.append("%s L%d: no in-tree spec" % (name, index))
                continue
            if planner is not None and not planner.bootstrap_changes(spec):
                errors.append("%s L%d: bootstrap build does not change BuildRequires or output" % (name, index))
    return errors


def chain_bootstrap_names(layers):
    """Names in each expanded layer that the build service treats as bootstrap."""
    last = {}
    for index, group in enumerate(layers):
        for name in group:
            last[show(name)] = index
    flags = []
    for index, group in enumerate(layers):
        flags.append({show(name) for name in group if last.get(show(name)) != index})
    return flags


def chain_text(layers, bootstrap=None):
    """Write a chain the build service will accept.

    #boot is only valid when a later full build exists and can be the
    immediately following layer, because the service inserts that full
    build itself. Delayed rebuilds use a repeated plain name.
    """
    bootstrap = bootstrap or {}
    bases = [[show(name) for name in layer] for layer in layers]
    first = {}
    last = {}
    marked = set()
    for index, layer in enumerate(layers):
        for name in layer:
            base = show(name)
            if base not in first:
                first[base] = index
            last[base] = index
            if name.endswith(BOOT) or (base in bootstrap and first[base] != last.get(base)):
                marked.add(base)
    for base, start in first.items():
        if last.get(base, start) != start and base in bootstrap:
            marked.add(base)
    parts = []
    index = 0
    while index < len(bases):
        layer = bases[index]
        candidates = [name for name in layer if name in marked and first.get(name) == index and last.get(name, index) > index]
        use_mark = False
        skip_next = set()
        if candidates and index + 1 < len(bases):
            nxt = bases[index + 1]
            follow = [name for name in nxt if name in candidates and last.get(name) == index + 1]
            if follow and set(nxt) == set(follow):
                use_mark = True
                skip_next = set(follow)
        names = []
        for name in layer:
            if use_mark and name in skip_next:
                names.append(name + BOOT)
            else:
                names.append(name)
        parts.append(" ".join(names))
        if use_mark:
            index += 1
        index += 1
    return " : ".join(part for part in parts if part)



def worker_bootstrap_args():
    return ["--with", "bootstrap"]


def _layer_item_ok(planner, item, arch, built, current=None):
    text = (item or "").strip()
    if not text or text.startswith("rpmlib("):
        return True
    result = planner.resolver.requirement(text, arch)
    if result.unresolved:
        return False
    owners = {show(owner) for owner in result.owners} - {current}
    if not owners:
        return True
    return all(owner in built for owner in owners)


def _require_label(wanted, op, want):
    if op and want is not None and want[1]:
        version = want[1] if not want[2] else "%s-%s" % (want[1], want[2])
        if want[0] and want[0] != "0":
            version = "%s:%s" % (want[0], version)
        return "%s %s %s" % (wanted, op, version)
    return wanted


_OBSOLETE_FMT = "%{NAME}\x1f[%{OBSOLETENAME}\x1c%{OBSOLETEFLAGS:depflags}\x1c%{OBSOLETEVERSION}\x1d]\x1e"


def _newest(evrs):
    evrs = list(evrs)
    if len(evrs) < 2:
        return evrs[0] if evrs else None
    return max(evrs, key=functools.cmp_to_key(evr_compare))


def obsoletes_holds(evr, op, want):
    if not op or want is None:
        return True
    return evr is not None and op_holds(evr_compare(evr, want), op)


def spec_obsoletes(tool, spec, arch):
    path = getattr(spec, "path", "")
    if tool is None or not path:
        return []
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
        if not re.search(r"(?m)^\s*Obsoletes\s*(?:\([^)]*\))?\s*:", raw):
            return []
        text = tool.query(arch, Path(path), "binaries", _OBSOLETE_FMT)
    except (PlanError, OSError, AttributeError, subprocess.TimeoutExpired):
        return []
    out = []
    for row in text.split("\x1e"):
        binary, _, rest = row.strip("\n").partition("\x1f")
        for item in rest.split("\x1d"):
            parts = item.strip("\n").split("\x1c")
            if len(parts) == 3 and parts[0] and parts[0] != binary:
                op = parts[1].strip() or None
                out.append((binary, parts[0], op, evr_tuple(parts[2]) if op and parts[2].strip() else None))
    return out


class Obsoleted:
    def __init__(self, repo):
        self.repo = repo
        self.gone = {}
        table = getattr(repo, "obsoletes_evr", None) or {}
        if not table:
            return
        evrs = getattr(repo, "evrs", {})
        owners = getattr(repo, "owners", {})
        builds = getattr(repo, "builds", {})
        base = getattr(repo, "base_builds", None) or set()
        times = getattr(repo, "build_times", {})
        by_source = defaultdict(list)
        for build, epoch in builds.items():
            by_source[build[0]].append(((str(epoch), build[1], build[2]), build))
        latest = {}

        def current(key):
            build = owners.get(key)
            if build is None:
                return True
            source = build[0]
            if source not in latest:
                rows = by_source.get(source, ())
                top = _newest(e for e, _b in rows)
                latest[source] = {b for e, b in rows if e == top}
            return not latest[source] or build in latest[source]

        def rank(key):
            build = owners.get(key)
            source = build[0] if build else repo.binaries.get(key[0], key[0])
            return (1 if base and build is not None and build not in base else 0,
                    functools.cmp_to_key(evr_compare)(tuple(key[1])), times.get((source, key[1]), 0), key[0])

        edges = defaultdict(set)
        for key, items in table.items():
            binary, evr = key
            if not current(key) or _newest(evrs.get(binary) or (evr,)) != evr:
                continue
            for name, op, want in items:
                if name == binary:
                    continue
                for have in evrs.get(name, ()):
                    if obsoletes_holds(have, op, want):
                        edges[(name, have)].add(key)
        for target, by in edges.items():
            for key in by:
                if target in edges.get(key, ()) and rank(target) > rank(key):
                    continue
                self.gone.setdefault(target, set()).add(key)

    def __contains__(self, key):
        return key in self.gone


def _closure_evr(repo, entries, pick):
    known = getattr(repo, "evrs", {}).get(pick) or set()
    exact = {tuple(entry[1]) for entry in entries
             if len(entry) > 2 and entry[2] == pick and entry[0] in ("=", "==") and entry[1] is not None}
    candidates = (exact & known) or exact or known
    return _newest(candidates)


def _closure_pick(repo, entries, wanted, gone=(), replaced=None):
    names = {entry[2] for entry in entries if len(entry) > 2 and entry[2]}
    if not names:
        return None
    bare = _ISA.sub("", wanted)
    if len(names) == 1 and replaced is None:
        pick = next(iter(names))
        return pick, _closure_evr(repo, entries, pick)
    picks = [(name, _closure_evr(repo, entries, name)) for name in sorted(names)]
    live = [item for item in picks if item not in gone and not (replaced and replaced(item))]
    if not live:
        if replaced and replaced(None):
            return None
        live = picks
    for item in live:
        if item[0] in (wanted, bare):
            return item
    best = live[0]
    for item in live[1:]:
        if evr_compare(item[1], best[1]) > 0:
            best = item
    return best


def _closure_requires(repo, binary, evr):
    table = getattr(repo, "requires_evr", None)
    if table is None or evr is None:
        return repo.requires.get(binary, ())
    return table.get((binary, evr), ())


def published_closure_failures(planner, layers, jobs=8):
    text = " : ".join(" ".join(layer) for layer in layers if layer)
    try:
        layers, _boots = parse_manual_chain(text)
    except ValueError:
        pass
    chain = {show(name) for layer in layers for name in layer}
    first = {}
    for index, layer in enumerate(layers):
        for name in layer:
            first.setdefault(show(name), index)
    specs = [planner.specs.get(name) for name in first]
    specs = [spec for spec in specs if spec is not None]

    def evaluate(spec):
        try:
            return spec.name, planner.own_requirements(spec)
        except Exception:
            return spec.name, {}

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        reqs_by = dict(pool.map(evaluate, specs))
    memo = {}
    tool = getattr(planner, "tool", None)
    obsoleted, planned = {}, {}
    for arch, repo in planner.repos.items():
        if repo is None:
            continue
        obsoleted[arch] = Obsoleted(repo)
        planned[arch] = defaultdict(list)
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            found = list(pool.map(lambda spec: (spec.name, spec_obsoletes(tool, spec, arch)), specs))
        for name, items in found:
            for _binary, target, op, want in items:
                if target in getattr(repo, "evrs", {}):
                    planned[arch][target].append((first[name], name, op, want))
    picks = {}

    def choose(arch, repo, wanted, op, want, entries, index):
        key = (arch, wanted, op, want, index)
        if key in picks:
            return picks[key]
        table = planned[arch]

        def replaced(item):
            if item is None:
                return bool(planner.resolver.spec_providers(wanted, op, want) & {n for n, at in first.items() if at < index})
            return any(at < index and obsoletes_holds(item[1], o, w) for at, _n, o, w in table.get(item[0], ()))

        hit = any(len(e) > 2 and e[2] in table for e in entries)
        picks[key] = _closure_pick(repo, entries, wanted, obsoleted[arch], replaced if hit else None)
        return picks[key]

    def holes(arch, binary, index):
        key = (arch, binary, index)
        if key in memo:
            return memo[key]
        before = {name for name, at in first.items() if at < index}
        memo[key] = []
        repo = planner.repos[arch]
        found = []
        visited = {binary}
        queue = [binary]
        while queue:
            current, evr = queue.pop()
            source = repo.binaries.get(current, current)
            if source in before:
                continue
            for wanted, op, want in _closure_requires(repo, current, evr):
                if not wanted or wanted.startswith(("rpmlib(", "(", "/", "%")):
                    continue
                entries = repo_entries(repo, wanted, op, want)
                if not entries:
                    if planner.resolver.spec_providers(wanted, op, want) & before:
                        continue
                    found.append((current, source, _require_label(wanted, op, want)))
                    continue
                pick = choose(arch, repo, wanted, op, want, entries, index)
                if pick and pick not in visited:
                    visited.add(pick)
                    queue.append(pick)
        memo[key] = found
        return found

    failures = []
    reported = set()
    for name, index in sorted(first.items(), key=lambda item: (item[1], item[0])):
        for arch, items in sorted(reqs_by.get(name, {}).items()):
            repo = planner.repos.get(arch)
            if repo is None:
                continue
            for item in items:
                text = (item or "").strip()
                if not text or text.startswith(("rpmlib(", "(")):
                    continue
                wanted, op, want = split_atom(text)
                pick = choose(arch, repo, wanted, op, want, repo_entries(repo, wanted, op, want), index)
                if not pick or first.get(repo.binaries.get(pick[0], pick[0]), index) < index:
                    continue
                for current, source, label in holes(arch, pick, index):
                    key = (name, arch, current, label)
                    if key in reported:
                        continue
                    reported.add(key)
                    failures.append((index, name, arch, "%s pulls in %s (source %s), which requires %s and nothing "
                                     "published or built in the chain provides it" % (text, current, source, label)))
    return failures


def layer_builddep_failures(planner, layers, jobs=8):
    """Unsatisfied BuildRequires for each chain job, as the worker will expand them.

    A bootstrap job is checked with --with bootstrap, which is what a marked
    bootstrap job on the build service gets. A normal job is checked with no
    extra flags. Providers may come from the published repos, the side tag, or
    earlier layers. Written #boot tokens are expanded the way the build service
    expands them, and earlier copies of a repeated name are bootstrap jobs.
    """
    text = " : ".join(" ".join(layer) for layer in layers if layer)
    try:
        layers, _boots = parse_manual_chain(text)
    except ValueError:
        pass
    boot_layers = chain_bootstrap_names(layers)
    failures = []
    boot_specs = []
    seen_boot = set()
    for index, layer in enumerate(layers):
        marks = boot_layers[index] if index < len(boot_layers) else set()
        for name in layer:
            base = show(name)
            if base in marks and base not in seen_boot:
                seen_boot.add(base)
                spec = planner.specs.get(base)
                if spec:
                    boot_specs.append(spec)
    boot_reqs = {}
    if boot_specs:
        extra = worker_bootstrap_args()
        def one(spec):
            try:
                return spec.name, planner.own_requirements(spec, extra=extra), None
            except Exception as exc:
                return spec.name, {}, str(exc) or exc.__class__.__name__
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for name, reqs, err in pool.map(one, boot_specs):
                boot_reqs[name] = (reqs, err)
    plain = {}
    for index, layer in enumerate(layers):
        marks = boot_layers[index] if index < len(boot_layers) else ()
        for name in layer:
            base = show(name)
            spec = planner.specs.get(base)
            if spec is not None and base not in marks:
                plain[base] = spec

    def evaluate(spec):
        try:
            return spec.name, planner.own_requirements(spec), None
        except Exception as exc:
            return spec.name, {}, str(exc) or exc.__class__.__name__

    plain_reqs = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for name, reqs, err in pool.map(evaluate, plain.values()):
            plain_reqs[name] = (reqs, err)
    built = set()
    for index, layer in enumerate(layers):
        for name in layer:
            base = show(name)
            spec = planner.specs.get(base)
            if spec is None:
                failures.append((index, base, "-", "no in-tree spec"))
                continue
            if base in (boot_layers[index] if index < len(boot_layers) else ()):
                reqs, err = boot_reqs.get(base, ({}, "bootstrap BuildRequires were not evaluated"))
                if err:
                    failures.append((index, base, "-", err))
                    continue
            else:
                reqs, err = plain_reqs[base]
                if err:
                    failures.append((index, base, "-", err))
                    continue
            for arch, items in reqs.items():
                for item in items:
                    if not _layer_item_ok(planner, item, arch, built, current=base):
                        failures.append((index, base, arch, item))
        for name in layer:
            built.add(show(name))
    return failures


SWITCH = "%oreon_bootstrap"


def _bootstrap_file(spec):
    if getattr(spec, "path", None):
        candidate = Path(spec.path).resolve().parent.parent / "oreon-rpm-macros" / "oreon-bootstrap"
        if candidate.is_file():
            return candidate
    root = Path(__file__).resolve().parents[1] / "rpm-specfiles"
    found = sorted(root.glob("*/oreon-rpm-macros/oreon-bootstrap"))
    if len(found) != 1:
        raise RuntimeError("oreon-bootstrap was not found once in the spec repo")
    return found[0]


def _handler(spec):
    path = _bootstrap_file(spec)
    mods = getattr(_handler, "mods", None)
    if mods is None:
        mods = {}
        _handler.mods = mods
    if path in mods:
        return mods[path]
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("oreon_bootstrap", str(path))
    spec = importlib.util.spec_from_loader("oreon_bootstrap", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    mods[path] = mod
    return mod


def has_switch(spec):
    try:
        text = Path(spec.path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return re.search(r"(?m)^" + SWITCH + r"\s*$", text) is not None


def write_switch(spec):
    path = Path(spec.path)
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"(?ms)^%if %\{oreon_missing [^\n]*\n(?:%global [^\n]*\n)*%endif\n", "", text)
    if re.search(r"(?m)^" + SWITCH + r"\s*$", text):
        path.write_text(text, encoding="utf-8")
        return
    lines = text.split("\n")
    at = 0
    while at < len(lines) and re.match(r"%global\s+source\d+_hash\s", lines[at]):
        at += 1
    lines.insert(at, SWITCH)
    path.write_text("\n".join(lines), encoding="utf-8")


class Planner:
    def __init__(self, tool, specs, repos, arches, dynamic=True, jobs=8, progress=None, buildroot=None):
        self.tool = tool
        self.buildroot = buildroot or {}
        self.specs = specs
        self.repos = repos
        self.arches = arches
        self.dynamic = dynamic
        self.jobs = jobs
        self.resolver = Resolver(specs, repos, arches)
        self.resolver.buildroot = self.buildroot
        self.resolver.base_check = {}
        self.progress = progress or (lambda message: None)
        self.dynamic_cache = {}
        self.futures = {}
        self.dyn_pool = None
        self.escalated = False
        self.edge_arches = defaultdict(set)
        self.edge_reqs = defaultdict(set)
        self._environment_ts = None
        self.warnings = {}
        self.bootstrap = {}
        self.self_needs = set()
        self.alt_cache = {}
        self.fresh_notes = {}
        self.force = set()
        self.finishing = set()
        self.stale_first = set()
        self.boot_cache = {}
        self.boot_brs = {}
        self._commit_times = None
        self.history = None
        self._convergence = {}
        self._missing = {}
        self._incomplete = {}
        self._commit_lock = threading.Lock()
        threading.Thread(target=self.commit_index, daemon=True).start()
        self.gir_delta_cache = {}
        self.sonames = None

    def _repo_serves_edge(self, name, owner):
        reqs = self.edge_reqs.get((name, owner))
        if not reqs:
            return False
        arches = self.edge_arches.get((name, owner)) or set(self.arches)
        for arch in arches:
            repo = self.repos.get(arch)
            if repo is None:
                return False
            for item in reqs:
                text = item.strip()
                if not text or text.startswith(("rpmlib(", "%")):
                    continue
                if text.startswith("("):
                    result = self.resolver.requirement(text, arch)
                    if result.unresolved or result.owners:
                        return False
                    continue
                atom, op, want = split_atom(text)
                if atom and not self.resolver.served(repo, atom, op, want):
                    return False
        return True

    def boot_capability_gap(self, name, owner):
        """True when a bootstrap-capable owner must be rebuilt in its full form for a consumer.

        The consumer asks for pkgconfig() or cmake() capabilities that the spec provides
        in its full form and the published build lacks. Those capabilities come from files
        the bootstrap form leaves out, so the planner pulls the full build in itself.
        """
        light = getattr(self.specs, "light", {}).get(owner)
        if light is None or "bootstrap" not in (getattr(light, "flags", None) or ()):
            return False
        reqs = self.edge_reqs.get((name, owner), ())
        names = [split_atom(text)[0] for text in reqs if not text.startswith("(")]
        return bool(reqs) and len(names) == len(reqs) and all(item.startswith(("pkgconfig(", "cmake(")) for item in names)

    def _spec_would_satisfy(self, name, owner):
        texts = self.edge_reqs.get((name, owner), ())
        if not texts:
            return False
        for text in texts:
            if text.startswith("("):
                parsed = parse_rich(text)
                clauses = _conjunction_clauses(parsed)
                if clauses is None:
                    return False
                cname = clauses[0][0]
                if owner not in self.resolver._conjunction_providers(cname, clauses):
                    return False
            else:
                cname, op, want = split_atom(text)
                if owner not in self.resolver.spec_providers(cname, op, want):
                    return False
        return True

    def commit_index(self):
        with self._commit_lock:
            if self._commit_times is None:
                times = {}
                try:
                    result = subprocess.run(
                        ["git", "-C", str(self.tool.root), "log", "--no-merges", "--relative", "--name-only",
                         "--format=@%ct"],
                        capture_output=True, text=True, timeout=300)
                except (OSError, subprocess.SubprocessError):
                    result = None
                if result is not None and result.returncode == 0:
                    stamp = None
                    for line in result.stdout.splitlines():
                        if line.startswith("@") and line[1:].isdigit():
                            stamp = int(line[1:])
                        elif line and stamp is not None:
                            times.setdefault(line.split("/", 1)[0], stamp)
                self._commit_times = times
            return self._commit_times

    def commit_ts(self, name):
        return self.commit_index().get(name)

    def environment_ts(self):
        """Newest commit to a spec that builds a buildroot base binary.

        Those packages decide how every build runs (macros, toolchain, build helpers), so a
        build that ran before such a change says nothing about what the same spec builds now.
        """
        if self._environment_ts is None:
            latest = 0
            owners = set()
            for base in self.buildroot.values():
                if isinstance(base, dict):
                    owners |= {self.resolver.binary_owner.get(binary) for binary in base}
            for owner in sorted(item for item in owners if item):
                ts = self.commit_ts(owner)
                if ts is not None and ts > latest:
                    latest = ts
            self._environment_ts = latest
        return self._environment_ts or None

    def stale(self, name):
        ts = self.commit_ts(name)
        if ts is None:
            return False
        evr, rpm_name, error = self.specs.evr(name)
        if error or evr is None:
            return False
        key = (rpm_name or name, evr)
        for arch in self.arches:
            built = self.repos[arch].build_times.get(key)
            if built is not None and built < ts:
                return True
        return False

    def dynamic_buildrequires(self, spec, arch, extra=()):
        extra = tuple(extra)
        key = (spec.name, arch) + ((extra,) if extra else ())
        if key in self.dynamic_cache:
            return self.dynamic_cache[key]
        try:
            from . import chain_metadata as metadata
        except ImportError:
            import chain_metadata as metadata
        cli = self.tool.cli
        path = Path(spec.path)
        expanded = self.tool.expanded(arch, path, list(extra))
        if "echo 'pyproject-rpm-macros'" in expanded:
            loads = list(extra)
            for macro_file in self.tool.macro_index.get("pyproject-rpm-macros", ()):
                loads += ["--load", self.tool.lua_fixed(macro_file)]
            if loads:
                expanded = self.tool.expanded(arch, path, loads)
        binaries = [{"name": item["name"], "version": item["evr"][1], "provides": [], "requires": []}
                    for item in spec.binaries
                    if not (item["name"].startswith("rust-") and item["name"].endswith("-devel"))]
        cache = self.tool.cache_dir / "sources"
        value = metadata.evaluate(cli, path, arch, expanded, binaries, dict(self.repos[arch].python),
                                  cache / "any", cache / "verified")
        own = set()
        for item in [spec.name] + [binary["name"] for binary in spec.binaries]:
            item = re.sub(r"^(?:python3?(?:\.\d+)?-)", "", item)
            own.add(re.sub(r"[-_.]+", "-", item.split("+", 1)[0]).lower())

        def selfref(requirement):
            found = re.match(r"\(?\s*python3(?:\.\d+)?dist\(([^)\[]+)", requirement)
            return bool(found) and re.sub(r"[-_.]+", "-", found[1]).lower() in own and "(" not in requirement[:1]

        self.dynamic_cache[key] = [item for item in dict.fromkeys(value) if not selfref(item)]
        return self.dynamic_cache[key]

    def with_dynamic(self, spec, full, boot):
        full = {arch: list(items) for arch, items in full.items()}
        boot = {arch: list(items) for arch, items in boot.items()}
        for arch in spec.arches:
            dfull, dboot = self.gated_dynamic(spec, arch)
            full.setdefault(arch, []).extend(dfull)
            boot.setdefault(arch, []).extend(dboot)
        return full, boot

    def gated_dynamic(self, spec, arch):
        if not (self.dynamic and spec.dynamic and not spec.error):
            return [], []
        try:
            full = self.dynamic_buildrequires(spec, arch)
            boot = self.dynamic_buildrequires(spec, arch, worker_bootstrap_args())
        except Exception:
            return [], []
        return full, boot

    def dynamic_all(self, spec):
        found, errors, warnings = {}, [], []
        for arch in spec.arches:
            for attempt in (0, 1):
                try:
                    found[arch] = self.dynamic_buildrequires(spec, arch)
                    break
                except OSError:
                    if attempt:
                        errors.append(arch + ": file error while reading sources")
                except Exception as exc:
                    message = (str(exc) or exc.__class__.__name__).strip().splitlines()[0][:300]
                    if message.startswith(("Unrecognized dependency generator", "Unsupported", "Multiple dependency")):
                        warnings.append("generated BuildRequires not evaluated, static ones only: " + message)
                    else:
                        errors.append(message)
                    break
        return found, list(dict.fromkeys(errors)), list(dict.fromkeys(warnings))

    def buildrequires_with(self, spec, arch, extra):
        return [line.strip() for line in self.tool.query(
            arch, Path(spec.path), "buildrequires", extra=extra).splitlines() if line.strip()]

    def own_requirements(self, spec, extra=(), dynamic=None):
        out = {}
        for arch in spec.arches:
            if extra:
                if list(extra) == worker_bootstrap_args() and (spec.name, arch) in self.boot_brs:
                    requirements = list(self.boot_brs[(spec.name, arch)])
                else:
                    requirements = self.buildrequires_with(spec, arch, extra)
            else:
                requirements = list(spec.brs.get(arch, ()))
            if dynamic and arch in dynamic:
                requirements += dynamic[arch]
            out[arch] = requirements
        return out

    _dbg=False
    def _future_edge_ok(self, name, owner):
        if self.specs.done(owner, self.repos):
            return False
        evr, _rpm_name, error = self.specs.evr(owner)
        if error or evr is None:
            return False
        stem = owner[5:] if owner.startswith("rust-") else owner
        stem = stem[:-6] if stem.endswith("-devel") else stem
        have = evr
        for item in self.edge_reqs.get((name, owner), ()):
            for clause in item.split(" with "):
                cname, op, want = split_atom(clause.strip())
                found = re.match(r"crate\(([^/()]+)", cname or "")
                if not found or found[1] != stem or not op or want is None:
                    continue
                if not op_holds(evr_compare(have, want), op):
                    return False
        return True


    def pending_python_providers(self, spec, requirements):
        """Include in-tree providers of python BuildRequires that a published package does not serve."""
        found = set()
        for arch, items in requirements.items():
            repo = self.repos[arch]
            flat = []
            for item in items:
                text = item.strip()
                if text.startswith("(") and text.endswith(")"):
                    inner = text[1:-1]
                    if re.search(r"\s(?:if|unless|or)\s", inner):
                        continue
                    flat += [part.strip() for part in re.split(r"\s+(?:with|and)\s+", inner)]
                else:
                    flat.append(item)
            for item in flat:
                atom, op, want = split_atom(item)
                if not atom or atom.startswith("%") or atom.startswith("("):
                    continue
                dist = re.fullmatch(r"python3(?:\.\d+)?dist\(([^)\[]+)\)", atom)
                named = re.fullmatch(r"python3-(.+)", atom)
                if dist:
                    if not self.resolver.served(repo, atom, op, want):
                        found |= self.resolver.spec_providers(atom, op, want)
                    continue
                if not named:
                    continue
                if self.resolver.served(repo, atom, op, want):
                    continue
                virtual = "python3dist(%s)" % re.sub(r"[-_.]+", "-", named[1]).lower()
                owners = self.resolver.spec_providers(atom, op, want) or self.resolver.spec_providers(virtual, None, None)
                for owner in owners:
                    self._edge(spec.name, owner, arch, item, types.SimpleNamespace(gap_reqs={}))
                found |= owners
        found.discard(spec.name)
        return found

    def resolve_spec(self, spec, requirements):
        owners, unresolved = set(), set()
        gir = self.gir_consumer(spec)
        for arch, items in requirements.items():
            for item in items:
                result = self.resolver.requirement(item, arch)
                owners |= result.owners
                unresolved |= result.unresolved
                if not result.owners and not result.unresolved and gir:
                    atom, op, want = split_atom(item)
                    if atom and not atom.startswith(("%", "/")):
                        boot = self.boot_gir_providers(arch, atom, op, want)
                        if boot:
                            owners |= boot
                            for owner in boot:
                                self._edge(spec.name, owner, arch, item, result)
                if result.owners == {spec.name}:
                    self.self_needs.add(spec.name)
                    atom, op, want = split_atom(item)
                    if atom:
                        providers = self.resolver.spec_providers(atom, op, want) - {spec.name}
                        owners |= providers
                        for owner in providers:
                            self._edge(spec.name, owner, arch, item, result)
                for owner in result.owners:
                    self._edge(spec.name, owner, arch, item, result)
        owners.discard(spec.name)
        return owners, unresolved

    def _edge(self, name, owner, arch, item, result):
        self.edge_arches[(name, owner)].add(arch)
        reqs = result.gap_reqs.get(owner)
        if reqs:
            self.edge_reqs[(name, owner)].update(reqs)
        else:
            self.edge_reqs[(name, owner)].add(item)

    def hard_stop(self, name, problem):
        spec = self.specs.get(name)
        raise HardStop("package %s, spec %s: %s" % (name, getattr(spec, "path", None) or name, problem))

    def evaluate_forms(self, name, spec):
        try:
            self._boot_records(spec, ())
            if "bootstrap" in (getattr(spec, "flags", None) or ()):
                self._boot_records(spec, worker_bootstrap_args())
        except Exception as exc:
            self.hard_stop(name, "the spec does not evaluate, so a published build cannot be compared with it: %s" % exc)

    def published_missing(self, name, spec, arch):
        """Binaries the spec packages on this arch that no published build holds at their own EVR or newer.

        A bootstrap switch names the binaries only the full form builds, so those count even when their
        file list is generated at build time."""
        key = (name, arch)
        if key not in self._missing:
            repo = self.repos.get(arch)
            missing = []
            if repo is not None:
                packaged = packaged_binaries(self.tool.expanded(arch, Path(spec.path), ()), spec.name)
                if "bootstrap" in (getattr(spec, "flags", None) or ()):
                    boot = {row["name"] for row in self._boot_records(spec, worker_bootstrap_args(), arch)}
                    packaged |= {row["name"] for row in self._boot_records(spec, (), arch)} - boot
                sources = {spec.name, getattr(spec, "rpm_name", None) or spec.name}
                for row in self._boot_records(spec, (), arch):
                    binary = row["name"]
                    if binary not in packaged:
                        continue
                    evr = tuple(row["evr"])
                    if binary in repo.binaries and repo.binaries[binary] not in sources and not any(
                            entry[1] is not None and (len(entry) < 3 or entry[2] == binary)
                            and evr_compare(tuple(entry[1]), evr) == 0
                            for entry in repo.provides.get(binary, ())):
                        missing.append(binary)
                        continue
                    if not any(entry[1] is not None and (len(entry) < 3 or entry[2] == binary)
                               and evr_compare(tuple(entry[1]), evr) >= 0
                               for entry in repo.provides.get(binary, ())):
                        missing.append(binary)
            self._missing[key] = sorted(set(missing))
        return self._missing[key]

    def published_incomplete(self, name):
        """The missing binaries when a published build of the current NVR lacks some the spec packages."""
        if name not in self._incomplete:
            found = []
            spec = self.specs.load(name)
            if not spec.error and spec.evr is not None:
                self.evaluate_forms(name, spec)
                for arch in spec.arches:
                    missing = self.published_missing(name, spec, arch)
                    if missing:
                        self.require_full_form_reachable(name, spec, arch, missing)
                        found = missing
                        break
            self._incomplete[name] = found
        return self._incomplete[name]

    def published_bootstrap(self, name):
        """True when the published build of the current NVR is the bootstrap form.

        The full build emits packages that --with bootstrap drops, and the
        repos hold the current NVR without some of them.
        """
        store = self.specs
        light = getattr(store, "light", {}).get(name)
        if light is None or "bootstrap" not in (getattr(light, "flags", None) or ()):
            return False
        spec = store.load(name)
        if spec.error or spec.evr is None:
            return False
        self.evaluate_forms(name, spec)
        for arch in spec.arches:
            full = {row["name"] for row in self._boot_records(spec, (), arch)}
            boot = {row["name"] for row in self._boot_records(spec, worker_bootstrap_args(), arch)}
            if full - boot and set(self.published_missing(name, spec, arch)) & (full - boot):
                return True
        return False

    def check_bootstrap_layouts(self):
        """Every spec with a bootstrap switch must have a bootstrap form that removes a static BuildRequires."""
        light = getattr(self.specs, "light", {})
        names = sorted(name for name, entry in light.items()
                       if name in self.specs and "bootstrap" in (getattr(entry, "flags", None) or ()))

        def probe(name):
            spec = self.specs.load(name)
            if spec.error or spec.evr is None:
                return None
            self.evaluate_forms(name, spec)
            removed_any = False
            for arch in spec.arches:
                full = set(self.buildrequires_with(spec, arch, ()))
                boot = set(self.buildrequires_with(spec, arch, worker_bootstrap_args()))
                if full - boot:
                    removed_any = True
                    used = self.bootstrap_removed_tools(spec, arch, full - boot)
                    if used:
                        return "package %s, spec %s: --with bootstrap removes BuildRequires whose programs the "\
                               "bootstrap build still runs on %s (%s). the bootstrap build cannot succeed" % (
                                   name, spec.path, arch, ", ".join(used))
            if removed_any:
                return None
            return "package %s, spec %s: --with bootstrap removes no static BuildRequires on %s. the bootstrap "\
                   "form is chosen from the BuildRequires that cannot be installed, so it can never be chosen "\
                   "and a build of this spec cannot be told apart as bootstrap or full" % (
                       name, spec.path, ", ".join(spec.arches))

        with ThreadPoolExecutor(max_workers=max(self.jobs * 2, 8)) as pool:
            problems = [text for text in pool.map(probe, names) if text]
        if problems:
            raise HardStop("faulty bootstrap layout in %d spec(s)\n  " % len(problems) + "\n  ".join(problems))

    def check_binary_owners(self):
        light = getattr(self.specs, "light", {})
        claims = defaultdict(set)
        for name, entry in light.items():
            if name not in self.specs:
                continue
            for item in getattr(entry, "binaries", None) or ():
                binary = item.get("name") if isinstance(item, dict) else None
                if binary and "%" not in binary:
                    claims[binary].add(name)
        suspects = sorted({name for owners in claims.values() if len(owners) > 1 for name in owners})

        def probe(name):
            spec = self.specs.load(name)
            if spec.error:
                return name, None
            return name, {item.get("name") for item in spec.binaries or () if item.get("name")}

        exact = {}
        with ThreadPoolExecutor(max_workers=max(self.jobs * 2, 8)) as pool:
            for name, names in pool.map(probe, suspects):
                exact[name] = names
        problems = []
        for binary, owners in sorted(claims.items()):
            if len(owners) < 2:
                continue
            real = sorted(owner for owner in owners if exact.get(owner) and binary in exact[owner])
            if len(real) > 1:
                problems.append("binary package %s is built by %s" % (binary, ", ".join(real)))
        if problems:
            raise HardStop("binary packages built by more than one spec in %d case(s). each build of one spec "
                           "replaces the other spec's build of that binary in the side tag, and the provides only "
                           "the replaced build carried stop resolving\n  " % len(problems) + "\n  ".join(problems))

    _SCRIPT_SECTIONS = ("%prep", "%conf", "%build", "%install", "%check")
    _SECTION_START = re.compile(r"^%(?:prep|conf|build|install|check|files|package|description|changelog|pre|post|preun|postun|pretrans|posttrans|trigger\w*|generate_buildrequires|verifyscript)\b")

    def bootstrap_removed_tools(self, spec, arch, removed):
        """Programs from BuildRequires the bootstrap form removes that its own build scripts still run."""
        repo = self.repos.get(arch) if hasattr(self.repos, "get") else None
        if repo is None:
            return []
        if not hasattr(self, "_bin_owners"):
            self._bin_owners = {}
        owners_bins = self._bin_owners.get(arch)
        if owners_bins is None:
            owners_bins = {}
            for key, entries in repo.provides.items():
                if key.startswith(("/usr/bin/", "/usr/sbin/")):
                    base = key.rsplit("/", 1)[1]
                    for entry in entries:
                        owners_bins.setdefault(entry[2], set()).add(base)
            self._bin_owners[arch] = owners_bins
        lines = []
        keep = False
        for line in self.tool.expanded(arch, Path(spec.path), worker_bootstrap_args()).splitlines():
            if self._SECTION_START.match(line):
                keep = line.split()[0] in self._SCRIPT_SECTIONS
                continue
            if keep:
                if lines and lines[-1].endswith("\\"):
                    lines[-1] = lines[-1][:-1] + " " + line
                else:
                    lines.append(line)
        tokens = self.script_commands(lines)
        source = getattr(spec, "rpm_name", None) or spec.name
        own = {item.get("name") for item in spec.binaries or ()}
        own |= {binary for binary, owner in repo.binaries.items() if owner == source}
        own |= set(self.buildroot.get(arch) or ())
        found = []
        for requirement in sorted(removed):
            req = requirement.split()[0]
            bins = set()
            if req.startswith(("/usr/bin/", "/usr/sbin/")):
                bins.add(req.rsplit("/", 1)[1])
            for entry in repo.provides.get(req, ()):
                if entry[2] not in own:
                    bins |= owners_bins.get(entry[2], set())
            hit = sorted(bins & tokens)
            if hit:
                found.append("%s runs %s" % (req, " ".join(hit[:3])))
        return found

    _SHELL_WORDS = frozenset(("if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "in",
                              "case", "esac", "!", "{", "}", "time", "exec", "env", "command", "nice"))
    _SHELL_PUNCT = ";&|()`"

    @staticmethod
    def script_commands(lines):
        """Program names run at command position in shell lines, with oreon-build subcommands."""
        found = set()
        for line in lines:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=Planner._SHELL_PUNCT)
            lexer.whitespace_split = True
            lexer.commenters = "#"
            try:
                words = list(lexer)
            except ValueError:
                continue
            start = True
            previous = None
            for word in words:
                if word and set(word) <= set(Planner._SHELL_PUNCT):
                    start = True
                    previous = None
                    continue
                if start:
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word) or word in Planner._SHELL_WORDS:
                        continue
                    base = word.rsplit("/", 1)[-1]
                    found.add(base)
                    start = False
                    previous = base
                    continue
                if previous == "oreon-build" and not word.startswith("-"):
                    found.add(word)
                    found.add(word.split("-", 1)[0])
                previous = None
        return found

    def require_full_form_reachable(self, name, spec, arch, missing):
        """A build planned as a full build that still left binaries missing must not be planned again."""
        if self.history is None:
            return
        key = (name, arch)
        if key not in self._convergence:
            stamps = [ts for ts in (self.commit_ts(name), self.environment_ts()) if ts is not None]
            since = max(stamps) if stamps else None
            runs = [run for run in self.history(name, arch) if since is None or run["created"] >= since]
            self._convergence[key] = [run for run in runs if not run["bootstrap"]]
        runs = self._convergence[key]
        if not runs:
            return
        self.hard_stop(name, "%d successful full build(s) of this spec on %s since its last commit (jobs %s, chains %s) "
                             "still left the NVR published without %s. planning another build repeats the result"
                       % (len(runs), arch, ", ".join(str(run["job"]) for run in runs),
                          ", ".join(sorted({str(run["plan"]) for run in runs})), ", ".join(missing[:4])))

    def published_boot_form(self, name):
        """True when the current NVR is published on every arch and only in its bootstrap form."""
        if name not in self.boot_cache:
            self.boot_cache[name] = bool(self.specs.done(name, self.repos)) and self.published_bootstrap(name)
        return self.boot_cache[name]

    def boot_gir_gap(self, name):
        """True when the bootstrap form of a published build lacks gir files the full form ships.

        A gir-generating consumer needs those files at build time (g-ir-scanner includes),
        and rpm cannot express that need, so the planner pulls the full build in itself.
        """
        if name not in self.gir_delta_cache:
            found = False
            spec = self.specs.get(name)
            if spec is not None and not spec.error:
                try:
                    boot_girs = set()
                    for row in self._boot_records(spec, worker_bootstrap_args()):
                        for item in row["provides"]:
                            if "gir-1.0" in item[0] or item[0].endswith(".gir"):
                                boot_girs.add(item[0])
                    for row in self._boot_records(spec, ()):
                        for item in row["provides"]:
                            if ("gir-1.0" in item[0] or item[0].endswith(".gir")) and item[0] not in boot_girs:
                                found = True
                                break
                        if found:
                            break
                except Exception:
                    found = False
            self.gir_delta_cache[name] = found
        return self.gir_delta_cache[name]

    def boot_gir_providers(self, arch, atom, op, want):
        """In-tree sources whose published build is the bootstrap form and whose full form is
        what a gir-generating consumer needs. A requirement served only by those pulls the
        source's full build into the chain ahead of the consumer."""
        repo = self.repos.get(arch)
        if repo is None:
            return set()
        sources = set()
        for entry in repo_entries(repo, atom, op, want):
            binary = entry[2] if len(entry) > 2 and entry[2] else None
            source = repo.binaries.get(binary) if binary else None
            if source:
                sources.add(source)
        found = set()
        for source in sources:
            if source not in self.specs:
                continue
            if self.published_boot_form(source) and self.boot_gir_gap(source):
                found.add(source)
        return found

    def warm_published_boot(self):
        if getattr(self, "_boot_warmed", False):
            return
        self._boot_warmed = True
        self.check_bootstrap_layouts()
        self.check_binary_owners()
        names = sorted(name for name in getattr(self.specs, "light", {})
                       if name in self.specs and self.specs.done(name, self.repos))

        def probe(name):
            self.published_incomplete(name)
            if self.published_boot_form(name):
                self.boot_gir_gap(name)

        with ThreadPoolExecutor(max_workers=max(self.jobs * 2, 8)) as pool:
            list(pool.map(probe, names))

    def gir_consumer(self, spec):
        cached = getattr(self, "_gir_consumers", None)
        if cached is None:
            cached = {}
            self._gir_consumers = cached
        if spec.name not in cached:
            cached[spec.name] = any(
                "gobject-introspection-devel" in item or "pkgconfig(gobject-introspection-1.0)" in item
                for items in spec.brs.values() for item in items)
        return cached[spec.name]

    def finish_bootstrap(self, name, reason):
        if self.specs.done(name, self.repos):
            self.force.add(name)
            self.finishing.add(name)
            self.fresh_notes[name] = "only a bootstrap build is published (%s), building the full form" % reason

    def prepare(self, name):
        store = self.specs
        if store.done(name, self.repos) and name not in self.force:
            missing = self.published_incomplete(name)
            if not missing:
                return None
            self.force.add(name)
            self.fresh_notes[name] = "published build of %s lacks %s, rebuilding" % (name, ", ".join(missing[:4]))
        spec = store.load(name)
        self.resolver.refresh(spec)
        if "bootstrap" in (getattr(spec, "flags", None) or ()) and not spec.error:
            for arch in spec.arches:
                try:
                    self.boot_brs[(name, arch)] = self.buildrequires_with(spec, arch, worker_bootstrap_args())
                except PlanError:
                    pass
        if self.dynamic and spec.dynamic and not spec.error:
            self.futures[name] = self.dyn_pool.submit(self.dynamic_all, spec)
        return spec

    def plan(self, seeds):
        seeds = list(dict.fromkeys(seeds))
        self._pin_forced = []
        result = self._plan_once(seeds)
        limit, used = 3, 0
        while used < limit:
            used += 1
            extra = self._pin_forced
            if not extra:
                break
            if self.sonames is not None and getattr(self, "_soname_extra", None):
                limit += 1
            self._pin_forced = []
            seeds = list(dict.fromkeys(seeds + extra))
            result = self._plan_once(seeds)
        return result

    def _plan_once(self, seeds):
        store = self.specs
        base = defaultdict(list)
        needed, seen, checked, done = [], set(), set(), set()
        for name in seeds:
            if name not in store:
                base[name].append("no spec for " + name)
            elif name not in seen:
                seen.add(name)
                needed.append(name)
        pool = ThreadPoolExecutor(max_workers=self.jobs)
        self.dyn_pool = ThreadPoolExecutor(max_workers=max(self.jobs * 4, 32))
        try:
            self.warm_published_boot()
            while True:
                pending = [name for name in needed if name not in checked]
                for name, result in zip(pending, pool.map(self.prepare, pending)):
                    checked.add(name)
                    if result is None:
                        done.add(name)
                graph, unresolved = {}, {}
                reasons = defaultdict(list, {key: list(value) for key, value in base.items()})
                fresh = []
                self.resolver.chain = {name for name in needed if name not in done}
                for name in needed:
                    if name in done:
                        continue
                    spec = store.load(name)
                    if spec.error:
                        graph[name] = set()
                        reasons[name].append("spec error: " + spec.error)
                        continue
                    extra = {}
                    if name in self.futures:
                        extra, errors, warned = self.futures[name].result()
                        for message in errors:
                            reasons[name].append("generated BuildRequires failed: " + message)
                        if warned:
                            self.warnings[name] = warned
                    owners, missing = self.resolve_spec(spec, self.own_requirements(spec, dynamic=extra))
                    owners |= self.pending_python_providers(spec, self.own_requirements(spec, dynamic=extra))
                    for item in sorted(missing):
                        hints = self.resolver.suggest(item)
                        text = "nothing provides " + item
                        if hints:
                            text += " (spec with a matching name: " + ", ".join(hints) + ")"
                        reasons[name].append(text)
                        unresolved.setdefault(name, []).append(item)
                    graph[name] = set()
                    for owner in sorted(owners):
                        if owner not in store:
                            unresolved.setdefault(name, []).append(owner)
                            reasons[name].append("provider " + owner + " is not an in-tree spec")
                            continue
                        if owner in done:
                            if self._future_edge_ok(name, owner):
                                graph[name].add(owner)
                                continue
                            if self.published_incomplete(owner):
                                done.discard(owner)
                                self.force.add(owner)
                                self.fresh_notes[owner] = "published build of %s lacks %s, rebuilding" % (
                                    owner, ", ".join(self.published_incomplete(owner)[:4]))
                            elif self.stale(owner):
                                done.discard(owner)
                                self.force.add(owner)
                                self.fresh_notes[owner] = "spec changed after the last published build of " + owner + ", rebuilding"
                            elif (self._spec_would_satisfy(name, owner) and not self._repo_serves_edge(name, owner)
                                  and self.boot_capability_gap(name, owner)):
                                done.discard(owner)
                                self.force.add(owner)
                                self.fresh_notes[owner] = ("published build of " + owner
                                                           + " is missing capabilities its full form provides, rebuilding")
                            elif self._spec_would_satisfy(name, owner) and not self._repo_serves_edge(name, owner):
                                wanted = ", ".join(sorted(self.edge_reqs[(name, owner)])[:4])
                                reasons[name].append(
                                    "nothing provides " + wanted
                                    + ". published " + owner
                                    + " does not provide it. add the Provide to that spec")
                                continue
                            elif self._spec_would_satisfy(name, owner):
                                reqs = self.edge_reqs.get((name, owner), ())
                                names = [split_atom(text)[0] for text in reqs]
                                if reqs and names and all(item.startswith("cmake(") for item in names):
                                    done.discard(owner)
                                    self.force.add(owner)
                                    self.fresh_notes[owner] = "published build has no cmake() provides, rebuilding"
                                else:
                                    graph[name].add(owner)
                                    continue
                            else:
                                wanted = ", ".join(sorted(self.edge_reqs[(name, owner)])[:4])
                                reasons[name].append("needs " + owner + " but the published build lacks " + wanted + " (spec changed without a Release bump or the spec claims a bogus provide)")
                                continue
                            checked.discard(owner)
                            store.load(owner)
                            graph[name].add(owner)
                            fresh.append(owner)
                            continue
                        else:
                            graph[name].add(owner)
                            if owner not in seen:
                                seen.add(owner)
                                fresh.append(owner)
                    for dep in spec.chain_deps:
                        if dep == name or store.get(dep) is None:
                            continue
                        graph[name].add(dep)
                        if dep not in seen:
                            seen.add(dep)
                            fresh.append(dep)
                needed += fresh
                if not pending and not fresh:
                    if unresolved and hasattr(store, "exactify") and not self.escalated:
                        self.escalated = True
                        self.progress("Reading macro-generated subpackages")
                        for light in store.exactify(self.jobs):
                            self.resolver.refresh(store.peek(light.name))
                        continue
                    break
        finally:
            pool.shutdown(wait=True)
            self.dyn_pool.shutdown(wait=True)
        self.narrow_probe(graph, seeds)
        keep, queue = set(), deque(name for name in seeds if name in graph)
        while queue:
            name = queue.popleft()
            if name in keep:
                continue
            keep.add(name)
            queue.extend(dep for dep in graph.get(name, ()) if dep in graph)
        graph = {name: {dep for dep in deps if dep in keep} for name, deps in graph.items() if name in keep}
        reasons = defaultdict(list, {name: value for name, value in reasons.items() if name in keep or name in base})
        unresolved = {name: value for name, value in unresolved.items() if name in keep}
        self.done = done
        notes = {}
        if self.sonames is not None:
            self.sonames.detect(keep)
            self._soname_extra = self.sonames.additions(done)
            self._pin_forced = list(self._soname_extra)
        self.split_cycles(graph, reasons, notes)
        firm = {name: set(deps) for name, deps in graph.items()}
        self.order_in_chain_requires(graph)
        preferred = {name: set(deps) for name, deps in graph.items()}
        self.split_replacements(graph, reasons, notes)
        if self.sonames is not None:
            soft = {}
            for name, deps in graph.items():
                for dep in deps - firm.get(name, set()):
                    if name in firm and show(dep) != show(name):
                        soft[(name, dep)] = 1 if dep in preferred.get(name, ()) else 0
            self.sonames.order(graph)
            for ch in self.sonames.changes:
                for source in ch.consumers:
                    soft.pop((self.sonames.spec_for(source), ch.provider), None)
        for name, text in self.fresh_notes.items():
            if name in keep:
                notes[name] = text
        blocked = {name: list(dict.fromkeys(reason)) for name, reason in reasons.items() if reason}
        self.cascade(graph, blocked)
        layers = self.layer(graph, blocked)
        if self.sonames is not None and self.sonames.changes:
            layers = self.sonames.order_buildroots(self, graph, blocked, soft)
            for name, text in self.sonames.buildroots.notes().items():
                notes[name] = (notes[name] + ", " + text) if name in notes else text
        pin_notes = self.cabal_preflight(keep)
        for name, text in pin_notes.items():
            notes[name] = (notes[name] + ", " + text) if name in notes else text
        boot = {name: args for name, args in self.bootstrap.items()
                if name in graph or name + BOOT in graph}
        return Plan(layers, blocked, graph, notes, done, unresolved, dict(self.warnings), boot)

    def narrow_probe(self, graph, seeds):
        """Follow %oreon_bootstrap for a package that was only pulled in.

        When the extra BuildRequires are not installable yet, and the bootstrap
        build still provides what the other packages in the chain require, those
        extra packages are not part of this chain. A package that was requested
        directly keeps its full BuildRequires.
        """
        wanted = set(seeds)
        for name in sorted(graph):
            if name in wanted or str(name).endswith(BOOT):
                continue
            spec = self.specs.get(name) if hasattr(self.specs, "get") else None
            if spec is None or getattr(spec, "error", None):
                continue
            if "bootstrap" not in getattr(spec, "flags", ()):
                continue
            extra = ["--with", "bootstrap"]
            try:
                full, boot = self.with_dynamic(spec, self.own_requirements(spec),
                                               self.own_requirements(spec, extra=extra))
            except PlanError:
                continue
            gap_fn = _handler(spec).gated_requires
            gap = []
            for arch in spec.arches:
                for req in gap_fn(full.get(arch, ()), boot.get(arch, ())):
                    if req not in gap:
                        gap.append(req)
            if not gap or not self._probe_fires(spec, gap):
                continue
            reqs = []
            for _user, deps in graph.items():
                if name in deps:
                    reqs.extend(self.edge_reqs.get((show(_user), name), ()))
            if not reqs:
                continue
            try:
                if not self._boot_satisfies(spec, extra, reqs):
                    continue
            except PlanError:
                continue
            owners, keep_owners = set(), set()
            for req in gap:
                atom, op, want = split_atom(req)
                if not atom or atom.startswith(("%", "(")):
                    continue
                owners |= self.resolver.spec_providers(atom, op, want)
            if owners & wanted:
                continue
            for _arch, items in boot.items():
                for req in items:
                    atom, op, want = split_atom(req)
                    if not atom or atom.startswith(("%", "(")):
                        continue
                    keep_owners |= self.resolver.spec_providers(atom, op, want)
            before = set(graph[name])
            graph[name] = {dep for dep in before if dep not in owners or dep in keep_owners}
            try:
                runtime = self._boot_runtime_owners(spec, extra)
            except PlanError:
                runtime = None
            if runtime is not None:
                records = self._boot_records(spec, extra)
                for user in list(graph):
                    for dep in list(graph[user]):
                        if dep == name or dep in runtime or dep in graph[name]:
                            continue
                        dep_reqs = self.edge_reqs.get((show(user), dep), ())
                        if dep_reqs and all(self._text_provided(records, req) for req in dep_reqs):
                            graph[user].discard(dep)
            if graph[name] == before:
                continue
            shown = sorted({split_atom(req)[0] for req in gap if split_atom(req)[0]})
            text = "bootstrap build, not installable yet: " + ", ".join(shown[:8])
            prev = self.fresh_notes.get(name)
            self.fresh_notes[name] = (prev + ", " + text) if prev else text
            self.bootstrap[name] = ["--with", "bootstrap"]

    def _probe_fires(self, spec, gap):
        for req in gap:
            atom, op, want = split_atom(req)
            if not atom or atom.startswith(("%", "(")):
                continue
            for arch in spec.arches:
                repo = self.repos.get(arch)
                if repo is None:
                    continue
                if not self.resolver.served(repo, atom, op, want):
                    return True
                owners, _missing, _gap_reqs = self.resolver.repo_br_gaps(atom, op, want, arch)
                if owners:
                    return True
        return False

    def _boot_records(self, spec, extra, arch=None):
        cached = getattr(self, "_boot_record_cache", None)
        if cached is None:
            cached = {}
            self._boot_record_cache = cached
        arch = arch or (spec.arches[0] if spec.arches else "x86_64")
        key = (spec.name, tuple(extra), arch)
        if key in cached:
            return cached[key]
        records = []
        for record in self.tool.query(arch, Path(spec.path), "binaries", _FMT, extra).split("\x1e"):
            if not record.strip():
                continue
            head, _, rest = record.partition("\x1f")
            prov_tail, _, req_tail = rest.partition("\x1f")
            bname, epoch, version, release = head.strip().split("\t")
            provides = []
            for line in prov_tail.split("\x1d"):
                parts = line.split()
                if not parts:
                    continue
                provides.append((parts[0], parts[1] if len(parts) > 2 else "", parts[2] if len(parts) > 2 else ""))
            requires = []
            for item_req in req_tail.split("\x1d"):
                parts = item_req.strip("\n").split("\x1c")
                if len(parts) != 3 or not parts[0] or parts[0].startswith(("rpmlib(", "/")):
                    continue
                requires.append((parts[0], parts[1].strip(), parts[2].strip()))
            records.append({"name": bname, "evr": (epoch, version, release), "provides": provides, "requires": requires})
        try:
            expanded = self.tool.expanded(arch, Path(spec.path), extra)
            for bin_name, items in files_provides(expanded, spec.name, arch).items():
                rec = next((row for row in records if row["name"] == bin_name), None)
                if rec is None:
                    rec = {"name": bin_name, "evr": (epoch, version, release), "provides": []}
                    records.append(rec)
                have = {row[0] for row in rec["provides"]}
                for item in items:
                    if item.startswith("glob:") or item in have:
                        continue
                    rec["provides"].append((item, "", ""))
                    have.add(item)
        except PlanError:
            pass
        cached[key] = records
        return records

    def _boot_satisfies(self, spec, extra, reqs):
        records = self._boot_records(spec, extra)
        return all(self._text_provided(records, text) for text in reqs)

    def _text_provided(self, records, text):
        if text.startswith("("):
            return False
        name, op, want = split_atom(text)
        if not name or name.startswith("%"):
            return False
        return any(self._record_provides(item, name, op, want) for item in records)

    def _boot_runtime_owners(self, spec, extra):
        cached = getattr(self, "_boot_runtime_cache", None)
        if cached is None:
            cached = {}
            self._boot_runtime_cache = cached
        key = (spec.name, tuple(extra))
        if key in cached:
            return cached[key]
        fmt = "%{NAME}\x1f[%{REQUIRENAME}\x1c%{REQUIREFLAGS:depflags}\x1c%{REQUIREVERSION}\x1d]\x1e"
        arch = spec.arches[0] if spec.arches else "x86_64"
        owners = set()
        for record in self.tool.query(arch, Path(spec.path), "binaries", fmt, extra).split("\x1e"):
            if not record.strip():
                continue
            _head, _, tail = record.partition("\x1f")
            for line in tail.split("\x1d"):
                parts = line.strip("\n").split("\x1c")
                if len(parts) != 3 or not parts[0] or parts[0].startswith(("rpmlib(", "/")):
                    continue
                text = " ".join(part for part in (parts[0], parts[1].strip(), parts[2].strip()) if part)
                atom, op, want = split_atom(text)
                if not atom or atom.startswith(("%", "(")):
                    continue
                owners |= self.resolver.spec_providers(atom, op, want)
        cached[key] = owners
        return owners

    def _record_provides(self, item, name, op, want):
        if names_provide(item["name"], name) and provide_holds(("=", item["evr"]), op, want):
            return True
        for prov, flag, version in item["provides"]:
            if not names_provide(prov, name):
                continue
            have = evr_tuple(version) if version else None
            if provide_holds((flag or None, have), op, want):
                return True
        return False

    def cabal_preflight(self, keep):
        store = self.specs
        checks = []
        for name in sorted(keep):
            spec_name = show(name)
            if not spec_name.startswith("ghc-") or spec_name.startswith("ghc9"):
                continue
            spec = store.get(spec_name)
            evr = spec.evr if spec is not None else None
            if not evr or len(evr) < 2 or not evr[1]:
                evr = store.evr(spec_name)[0]
                if not evr or len(evr) < 2 or not evr[1]:
                    continue
            try:
                text = Path(spec.path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "ghc-rpm-macros" not in text and "haskell_setup" not in text:
                continue
            m = re.search(r"(?m)^%global pkg_name\s+(\S+)", text)
            checks.append((name, spec_name, m.group(1) if m else spec_name[4:], str(evr[1])))
        if not checks:
            return {}
        self.progress("Checking cabal version pins")
        cache_dir = self.tool.cache_dir
        with ThreadPoolExecutor(max_workers=max(self.jobs * 4, 32)) as pool:
            fetched = list(pool.map(lambda c: _cabal.cached_deps(c[2], c[3], cache_dir), checks))
        notes = {}
        planned = {show(name) for name in keep}
        for (name, spec_name, pkg_name, version), deps in zip(checks, fetched):
            if not isinstance(deps, dict):
                continue
            for dep, constraint in sorted(deps.items()):
                if not constraint:
                    continue
                dep_spec = "ghc-" + dep
                is_planned = dep_spec in planned
                if not is_planned and dep_spec not in store:
                    continue
                dep_spec_obj = store.get(dep_spec)
                dep_evr = dep_spec_obj.evr if dep_spec_obj is not None else None
                if not dep_evr or len(dep_evr) < 2 or not dep_evr[1]:
                    dep_evr = store.evr(dep_spec)[0]
                if not dep_evr or len(dep_evr) < 2 or not dep_evr[1]:
                    continue
                if is_planned:
                    got = str(dep_evr[1])
                    source = "the planned build of " + dep_spec
                else:
                    got = None
                    for repo in self.repos.values():
                        for flag, evr, _bin in repo.provides.get(dep_spec + "-devel", ()):
                            if flag == "=":
                                got = evr[1] if isinstance(evr, tuple) and len(evr) > 1 else str(evr).rsplit("-", 1)[0]
                                break
                        if got:
                            break
                    if not got:
                        continue
                    source = dep_spec + " as published"
                want = _cabal._tuple_of(got)
                if want is None or _cabal.constraint_ok(constraint, want):
                    continue
                if not is_planned and dep_spec not in self.force:
                    self.force.add(dep_spec)
                    self.done.discard(dep_spec)
                    self.fresh_notes[dep_spec] = "cabal version pin from another package needs a rebuild, adding it to the chain"
                    self._pin_forced.append(dep_spec)
                    continue
                text = ("cabal of %s-%s pins %s %s but the build gets %s from %s"
                        % (pkg_name, version, dep, constraint, got, source))
                notes[name] = (notes[name] + ", " + text) if name in notes else text
        return notes

    def split_self(self, graph, reasons, notes):
        for name in sorted(self.self_needs):
            if name not in graph or name in self.done or name + BOOT in graph or name in self.bootstrap:
                continue
            if not alt_args(self.specs[name]) or not self.handler_needs_bootstrap(name):
                continue
            owners = self.alt_owners(name)
            if owners is None:
                reasons[name].append("needs its own provides to build and its bootstrap BuildRequires do not resolve")
                continue
            graph[name + BOOT] = {dep for dep in owners if dep in graph}
            graph[name].add(name + BOOT)
            self.bootstrap[name] = alt_args(self.specs[name])
            if not has_switch(self.specs[name]):
                reasons[name].append("spec has no %oreon_bootstrap line, run plan bootstrap --write")
            else:
                notes[name] = "listed twice, the first build bootstraps itself while its BuildRequires do not resolve"

    def warm_bootstrap(self, graph):
        names = sorted(show(node) for node in graph)
        todo = [name for name in names
                if name in self.specs and alt_args(self.specs[name]) and not nvr_is_published(self, name)]
        with ThreadPoolExecutor(max_workers=max(self.jobs * 2, 8)) as pool:
            list(pool.map(lambda name: self.bootstrap_changes(self.specs[name]), todo))

    def split_cycles(self, graph, reasons, notes):
        self.warm_bootstrap(graph)
        self.split_multi(graph, reasons, notes)
        self.split_self(graph, reasons, notes)
        self.split_multi(graph, reasons, notes)
        self.split_unmet(graph, reasons, notes)
        self.split_ahead(graph, reasons, notes)


    def split_ahead(self, graph, reasons, notes):
        for name in sorted(show(node) for node in list(graph)):
            if name not in graph or name + BOOT in graph or name in self.bootstrap:
                continue
            if name not in self.specs or not alt_args(self.specs[name]):
                continue
            if not self.handler_needs_bootstrap(name):
                continue
            if not has_switch(self.specs[name]):
                continue
            gap_owners = self.bootstrap_gap_owners(name) & set(graph)
            if not gap_owners:
                continue
            owners = self.alt_owners(name)
            if owners is None:
                continue
            if gap_owners & set(owners):
                continue
            trial = self.force_bootstrap(graph, set(graph), [name])
            if trial is None:
                continue
            extra = alt_args(self.specs[name])
            for user in list(trial):
                if show(user) == name or name + BOOT not in trial[user]:
                    continue
                reqs = self.edge_reqs.get((show(user), name), ())
                try:
                    ok = (not reqs) or self._boot_satisfies(self.specs[name], extra, reqs)
                except PlanError:
                    ok = False
                if not ok:
                    trial[user].discard(name + BOOT)
                    trial[user].add(name)
            graph.clear()
            graph.update(trial)
            self.bootstrap[name] = extra
            notes[name] = "listed twice, the first build bootstraps itself while its BuildRequires do not resolve"

    def split_unmet(self, graph, reasons, notes):
        for name in sorted(show(node) for node in graph):
            if name not in graph or name + BOOT in graph or name in self.bootstrap:
                continue
            if name not in self.specs or not alt_args(self.specs[name]):
                continue
            if not self.handler_needs_bootstrap(name):
                continue
            gap_owners = self.bootstrap_gap_owners(name) & set(graph)
            if not gap_owners:
                continue
            gap_owners = {owner for owner in gap_owners
                          if self._br_uses_published(owner, name) and self._published_needs(name, owner)}
            if not gap_owners:
                continue
            owners = self.alt_owners(name)
            if owners is None:
                reasons[name].append("bootstrap BuildRequires do not resolve")
                continue
            trial = self.force_bootstrap(graph, set(graph), [name])
            if trial is None:
                reasons[name].append("bootstrap BuildRequires do not resolve")
                continue
            for owner in gap_owners:
                if owner in trial and owner != name and owner != name + BOOT:
                    trial.setdefault(owner, set()).add(name + BOOT)
            graph.clear()
            graph.update(trial)
            self.bootstrap[name] = alt_args(self.specs[name])
            if not has_switch(self.specs[name]):
                reasons[name].append("spec has no %oreon_bootstrap line, run plan bootstrap --write")
            else:
                notes[name] = "listed twice, the first build bootstraps itself while its BuildRequires do not resolve"

    def _br_uses_published(self, owner, name):
        spec = self.specs.get(owner)
        if not spec:
            return False
        for arch, reqs in self.own_requirements(spec).items():
            repo = self.repos[arch]
            for req in reqs:
                atom, op, want = split_atom(req)
                if not atom or atom.startswith(("%", "(")):
                    continue
                if not self.resolver.served(repo, atom, op, want):
                    continue
                for entry in repo_entries(repo, atom, op, want):
                    binary = entry[2] if len(entry) > 2 else None
                    source = repo.binaries.get(binary) if binary else None
                    if source == name or binary == name or atom == name or _ISA.sub("", atom) == name:
                        return True
        return False

    def _published_needs(self, name, owner):
        for arch in self.arches:
            repo = self.repos[arch]
            for binary, source in repo.binaries.items():
                if source != name and binary != name:
                    continue
                for wanted, rop, rwant in repo.requires.get(binary, ()):
                    if not wanted or wanted.startswith(("rpmlib(", "/", "(")):
                        continue
                    if owner in self.resolver.spec_providers(wanted, rop, rwant):
                        return True
        return False

    def bootstrap_gap_owners(self, name):
        spec = self.specs[name]
        full, boot = self.with_dynamic(spec, self.own_requirements(spec),
                                       self.own_requirements(spec, extra=worker_bootstrap_args()))
        gap_fn = _handler(spec).gated_requires
        found = set()
        for arch in spec.arches:
            for req in gap_fn(full.get(arch, ()), boot.get(arch, ())):
                if req.strip().startswith("("):
                    found |= set(self.resolver.requirement(req.strip(), arch).owners)
                    continue
                atom, op, want = split_atom(req)
                if not atom or atom.startswith("%"):
                    continue
                found |= self.resolver.spec_providers(atom, op, want)
        return found

    def split_multi(self, graph, reasons, notes):
        peeled = set()
        while True:
            components = sorted(sorted(part) for part in tarjan(graph) if len(part) > 1)
            if not components:
                return
            component = components[0]
            members = set(component)
            candidates = [name for name in component
                          if not name.endswith(BOOT) and name in self.specs
                          and alt_args(self.specs[name]) and self.handler_needs_bootstrap(name)]
            candidates.sort()
            result = None
            for option in boot_options(candidates):
                result = self.try_split(graph, members, option)
                if result:
                    break
            if not result:
                todo = [name for name in candidates if name not in peeled]
                if todo:
                    trial = self.force_bootstrap(graph, members, todo)
                    if trial is not None:
                        peeled.update(todo)
                        graph.clear()
                        graph.update(trial)
                        for name in todo:
                            self.bootstrap[name] = alt_args(self.specs[name])
                            if not has_switch(self.specs[name]):
                                reasons[name].append("spec has no %oreon_bootstrap line, run plan bootstrap --write")
                            else:
                                notes[name] = ("listed twice, the first build bootstraps itself "
                                               "while its BuildRequires do not resolve")
                        continue
                text = "dependency cycle with no working bootstrap option: " + ", ".join(component)
                for name in component:
                    reasons[name].append(text)
                    if name.endswith(BOOT):
                        reasons[show(name)].append(text)
                    graph[name] = {dep for dep in graph[name] if dep not in members}
                continue
            trial, applied = result
            graph.clear()
            graph.update(trial)
            peeled.update(applied)
            for name in applied:
                self.bootstrap[name] = alt_args(self.specs[name])
                if not has_switch(self.specs[name]):
                    reasons[name].append("spec has no %oreon_bootstrap line, run plan bootstrap --write")
                else:
                    notes[name] = "listed twice, the first build bootstraps itself while its BuildRequires do not resolve"

    def replaced(self, name):
        """Names a chain spec obsoletes that no spec in the tree builds.

        Such a spec is a buildroot-replacement package: until it is published, the
        package it obsoletes stays installable next to the old build of this spec,
        so every other build in the chain can pull both into one buildroot.
        Only the spec's own Obsoletes lines are read.
        """
        spec = self.specs[name]
        names = list(getattr(spec, "obsoletes", ()) or ())
        if not names and spec.path and Path(spec.path).is_file():
            names = obsoleted_names(Path(spec.path).read_text(encoding="utf-8", errors="replace"))
            spec.obsoletes = names
        own = {item.get("name") for item in spec.binaries or ()}
        return sorted(item for item in names
                      if item not in own and not (self.resolver.spec_providers(item, None, None) - {name}))

    def plain_early(self, name, graph, trail):
        """In-chain closure of name when its plain build and those of all its
        in-chain BuildRequires can go first with no bootstrap build, else None."""
        if name in trail:
            return None
        deps = set(graph.get(name, ()))
        if any(dep.endswith(BOOT) for dep in deps):
            return None
        closure = {name}
        for dep in sorted(deps):
            sub = self.plain_early(dep, graph, trail | {name})
            if sub is None:
                return None
            closure |= sub
        return closure

    def stale_replacement(self, name):
        """True when the published build of a replacement package does not carry
        every Obsoletes its spec has.

        Until the new build is published, that old build can be installed next to
        the package it should replace, so it breaks the buildroot of every job.
        Only the spec's Obsoletes and the repo's obsoletes metadata are compared;
        a spec with no published build is not stale.
        """
        published, carried = False, set()
        for repo in self.repos.values():
            for binary, source in repo.binaries.items():
                if source == name:
                    published = True
                    carried |= getattr(repo, "obsoletes", {}).get(binary, set())
        return published and not set(self.replaced(name)) <= carried

    def buildroot_update(self, name):
        """Buildroot base binaries a chain spec builds, when the spec is newer than its published build.

        The buildroot base is the install closure of the group the chain's buildroot
        installs (see install_closure()). Until the new build is published, every job
        installs the published one into its buildroot.
        """
        spec = self.specs[name]
        if not self.buildroot or spec.evr is None:
            return []
        source = getattr(spec, "rpm_name", None) or name
        own = {item.get("name") for item in spec.binaries or ()}
        hits = set()
        for arch, base in self.buildroot.items():
            repo = self.repos.get(arch)
            if repo is None:
                continue
            built = {binary for binary in base if repo.binaries.get(binary) == source} | (set(base) & own)
            if not built:
                continue
            evrs = repo.sources.get(source, ())
            newest = max(evrs, key=functools.cmp_to_key(evr_compare)) if evrs else None
            if newest is None or evr_compare(tuple(spec.evr), tuple(newest)) > 0:
                hits |= built
        return sorted(hits)

    def lead_reason(self, name):
        parts = []
        if self.replaced(name):
            parts.append("replaces " + ", ".join(self.replaced(name)) + " in the buildroot")
        if self.buildroot_update(name):
            parts.append("updates " + ", ".join(self.buildroot_update(name)) + " in the buildroot base")
        return " and ".join(parts)

    def early_deps(self, name, deps, graph, early, trail):
        saved_early = dict(early)
        saved_graph = {key: set(value) for key, value in graph.items()}
        saved_boot = dict(self.bootstrap)
        picked = {}
        for dep in deps:
            if dep == name:
                continue
            chosen = self.early_node(dep, graph, early, trail | {name})
            if chosen is None:
                early.clear()
                early.update(saved_early)
                graph.clear()
                graph.update(saved_graph)
                self.bootstrap.clear()
                self.bootstrap.update(saved_boot)
                return None
            picked[dep] = chosen
        return picked

    def early_node(self, name, graph, early, trail):
        """Pick the node that builds name before the rest of the chain, or None.

        The plain build is used when it and the plain builds of all its in-chain
        BuildRequires can go first; that build is final and is not repeated.
        Otherwise the bootstrap build (%bcond bootstrap) is used when the spec has
        one and its bootstrap BuildRequires can all go first; its full build then
        follows later in the chain. Before that, when the plain build's in-chain
        BuildRequires can all go first themselves, as plain or bootstrap builds,
        the plain build goes first on them and is final, so a package repeats only
        when its bootstrap build is needed to break a cycle.
        """
        if name in early:
            return early[name]
        base = show(name)
        if name in trail:
            return None
        if name.endswith(BOOT):
            picked = self.early_deps(name, sorted(graph.get(name, ())), graph, early, trail)
            if picked is None:
                return None
            early[name] = name
            graph[name] = set(picked.values())
            return name
        if name + BOOT in graph:
            chosen = self.early_node(name + BOOT, graph, early, trail | {name})
            if chosen is None:
                return None
            early[name] = chosen
            return chosen
        closure = self.plain_early(name, graph, set())
        if closure is not None:
            for item in closure:
                early[item] = item
            return name
        plain = self.early_deps(name, sorted(graph.get(name, ())), graph, early, trail)
        if plain is not None:
            early[name] = name
            graph[name] = set(plain.values())
            return name
        if base not in self.specs:
            return None
        if not alt_args(self.specs[base]) or not self.handler_needs_bootstrap(base):
            return None
        owners = self.alt_owners(base)
        if owners is None:
            return None
        picked = self.early_deps(base, sorted(dep for dep in owners if dep in graph), graph, early, trail)
        if picked is None:
            return None
        node = base + BOOT
        early[base] = node
        early[node] = node
        graph[node] = set(picked.values())
        graph.setdefault(base, set()).add(node)
        self.bootstrap[base] = alt_args(self.specs[base])
        return node

    def chain_br_providers(self, name, graph=None):
        spec = self.specs.get(name) if hasattr(self.specs, "get") else None
        if spec is None:
            return set()
        pool = set(graph or ())
        chain = getattr(getattr(self, "resolver", None), "chain", None) or ()
        pool |= set(chain)
        found = set()
        extra = {}
        cache = getattr(self, "dynamic_cache", None) or {}
        for arch in getattr(spec, "arches", ()):
            key = (spec.name, arch)
            if key in cache:
                extra[arch] = cache[key]
        try:
            reqs = self.own_requirements(spec, dynamic=extra or None)
        except Exception:
            return set()
        for items in reqs.values():
            for item in items:
                atom, op, want = split_atom(item)
                if not atom or atom.startswith("%") or atom.startswith("("):
                    continue
                providers = set(self.resolver.spec_providers(atom, op, want))
                forced = getattr(self, "force", None) or ()
                finishing = getattr(self, "finishing", None)
                if finishing:
                    forced = set(forced) - finishing
                if forced:
                    for arch in self.arches:
                        repo = self.repos.get(arch)
                        if repo is None:
                            continue
                        for entry in repo_entries(repo, atom, op, want):
                            source = repo.binaries.get(entry[2] if len(entry) > 2 else None)
                            if source in forced and source in self.specs:
                                providers.add(source)
                for provider in providers & pool:
                    if provider == name or provider == name + BOOT:
                        continue
                    if provider in found:
                        continue
                    if provider not in forced and nvr_is_published(self, provider):
                        repos = [self.repos[arch] for arch in self.arches if arch in self.repos]
                        if repos and all(self.resolver.served(repo, atom, op, want) for repo in repos):
                            continue
                    found.add(provider)
        return found


    def order_in_chain_requires(self, graph):
        """Require in-chain BuildRequires even when a published build still satisfies them.

        Edges that would close a cycle are left out.
        """
        def reaches(src, dst):
            seen = set()
            pending = [src]
            while pending:
                node = pending.pop()
                if node == dst:
                    return True
                if node in seen:
                    continue
                seen.add(node)
                pending.extend(graph.get(node, ()))
            return False

        for name in sorted(key for key in list(graph) if not key.endswith(BOOT)):
            for dep in self.chain_br_providers(name, graph):
                candidates = []
                if dep in graph:
                    candidates.append(dep)
                if dep + BOOT in graph:
                    candidates.append(dep + BOOT)
                for node in candidates:
                    if node != name and not reaches(node, name):
                        graph.setdefault(name, set()).add(node)
                        break

    def split_replacements(self, graph, reasons, notes):
        """Buildroot-replacement packages go before every other build.

        A chain spec with an Obsoletes of a package no spec builds (see replaced())
        is built first, with its in-chain BuildRequires pulled ahead through their
        plain build or, when that is not possible, their bootstrap build (see
        early_node()). In-chain providers of its BuildRequires are required even
        when a published build still satisfies them. When those providers cannot
        all build first, the package waits for them and still precedes the rest
        of the chain. A stale replacement (see stale_replacement()) goes ahead
        of the other replacements too, in its own leading layers. A package
        is listed twice only when its early build is a bootstrap build. Both
        builds publish the same NVR, and the full build replaces the bootstrap
        build's files, so the full build also goes before every build that does
        not lead to it.
        """
        heads, first, stale_heads, stale_first = [], set(), [], set()
        late_heads = []
        full_heads = []
        names = sorted(key for key in graph if not key.endswith(BOOT) and key not in self.done
                       and not reasons.get(key) and key not in (getattr(self, "finishing", None) or ())
                       and (self.replaced(key) or self.buildroot_update(key)))
        stale = {name for name in names if self.stale_replacement(name) or self.buildroot_update(name)}
        def reaches(src, dst):
            seen = set()
            pending = [src]
            while pending:
                node = pending.pop()
                if node == dst:
                    return True
                if node in seen:
                    continue
                seen.add(node)
                pending.extend(graph.get(node, ()))
            return False

        for name in sorted(names):
            for dep in self.chain_br_providers(name, graph):
                if dep != name and not reaches(dep, name):
                    graph.setdefault(name, set()).add(dep)
        for name in sorted(names, key=lambda item: (item not in stale, item)):
            saved = {key: set(value) for key, value in graph.items()}
            saved_boot = dict(self.bootstrap)
            early = {}
            node = self.early_node(name, graph, early, set())
            if node is None:
                graph.clear()
                graph.update(saved)
                self.bootstrap = saved_boot
                late_heads.append(name)
                notes[name] = self.lead_reason(name) + ", built before the rest of the chain after its BuildRequires"
                continue
            if any(reasons.get(item) or reasons.get(show(item)) for item in early.values()):
                graph.clear()
                graph.update(saved)
                self.bootstrap = saved_boot
                late_heads.append(name)
                notes[name] = self.lead_reason(name) + ", built before the rest of the chain after its BuildRequires"
                continue
            heads.append(node)
            if node == name + BOOT and name in graph:
                full_heads.append(name)
            first |= set(early.values())
            if name in stale:
                stale_heads.append(node)
                stale_first |= set(early.values())
            notes[name] = self.lead_reason(name) + ", built before the rest of the chain"
            for dep, chosen in early.items():
                if chosen.endswith(BOOT) and dep != name:
                    notes[dep] = "bootstrap build moved ahead for " + name
        self.stale_first = set(stale_first)
        waiting = set()
        stack = list(late_heads)
        while stack:
            node = stack.pop()
            if node in waiting:
                continue
            waiting.add(node)
            stack.extend(dep for dep in graph.get(node, ()) if dep not in waiting)

        def predecessors(nodes):
            seen = set()
            pending = list(nodes)
            while pending:
                node = pending.pop()
                if node in seen:
                    continue
                seen.add(node)
                pending.extend(graph.get(node, ()))
            return seen

        head_from = {h: predecessors([h]) for h in dict.fromkeys(heads)}
        stale_from = {h: predecessors([h]) for h in dict.fromkeys(stale_heads)}
        late_from = {h: predecessors([h]) for h in dict.fromkeys(late_heads)}
        for key in graph:
            if key not in first:
                graph[key].update(h for h in heads if key not in head_from[h])
            if key not in stale_first:
                graph[key].update(h for h in stale_heads if key not in stale_from[h])
            if key not in first and key not in stale_first and key not in waiting:
                graph[key].update(h for h in late_heads if key not in late_from[h])
        for head in dict.fromkeys(full_heads):
            before = predecessors([head])
            for key in graph:
                if key != head and key not in before:
                    graph[key].add(head)

    def bootstrap_changes(self, spec):
        """True when --with bootstrap changes BuildRequires or output packages."""
        cached = getattr(self, "_bootstrap_changes", None)
        if cached is None:
            cached = {}
            self._bootstrap_changes = cached
        if spec.name in cached:
            return cached[spec.name]
        extra = worker_bootstrap_args()
        changed = False
        try:
            if self.own_requirements(spec) != self.own_requirements(spec, extra=extra):
                changed = True
            else:
                full_bins = {row["name"] for row in self._boot_records(spec, ())}
                boot_bins = {row["name"] for row in self._boot_records(spec, extra)}
                changed = full_bins != boot_bins
        except Exception:
            changed = False
        cached[spec.name] = changed
        return changed

    def nvr_published(self, name):
        """True when the spec's current NVR is already in the merged repos on every arch."""
        return nvr_is_published(self, name)

    def handler_needs_bootstrap(self, name):
        if nvr_is_published(self, name):
            return False
        spec = self.specs[name]
        if not self.bootstrap_changes(spec):
            return False
        full, boot = self.with_dynamic(spec, self.own_requirements(spec),
                                       self.own_requirements(spec, extra=worker_bootstrap_args()))
        gap_fn = _handler(spec).gated_requires
        for arch in spec.arches:
            gap = gap_fn(full.get(arch, ()), boot.get(arch, ()))
            repo = self.repos[arch]
            for req in gap:
                if req.strip().startswith("("):
                    result = self.resolver.requirement(req.strip(), arch)
                    if result.unresolved or result.owners:
                        return True
                    continue
                atom, op, want = split_atom(req)
                if not atom or atom.startswith("%"):
                    continue
                if not self.resolver.served(repo, atom, op, want):
                    return True
                owners, _missing, _gap_reqs = self.resolver.repo_br_gaps(atom, op, want, arch)
                if owners:
                    return True
                providers = self.resolver.spec_providers(atom, op, want)
                chain = getattr(self.resolver, "chain", None) or ()
                if providers & set(chain):
                    return True
        return False

    def alt_owners(self, name):
        if name not in self.alt_cache:
            spec = self.specs[name]
            try:
                owners, _missing = self.resolve_spec(spec, self.own_requirements(spec, extra=worker_bootstrap_args()))
            except PlanError:
                owners = None
            self.alt_cache[name] = owners
        return self.alt_cache[name]

    def _boot_dep_ok(self, dep, graph):
        if dep in graph or dep in self.done:
            return True
        if dep in self.force:
            return False
        store = self.specs
        return hasattr(store, "done") and dep in store and store.done(dep, self.repos)

    def force_bootstrap(self, graph, members, option):
        trial = {key: set(value) for key, value in graph.items()}
        boots = set()
        for name in option:
            if name + BOOT in trial:
                boots.add(name + BOOT)
                continue
            owners = self.alt_owners(name)
            if owners is None:
                return None
            owners = set(owners)
            if any(not self._boot_dep_ok(dep, graph) for dep in owners):
                return None
            trial[name + BOOT] = {dep for dep in owners if dep in graph}
            boots.add(name + BOOT)
        chosen = set(option)
        for node in list(trial):
            for name in chosen:
                if name in trial[node] and node != name:
                    trial[node].discard(name)
                    trial[node].add(name + BOOT)
        for name in option:
            trial.setdefault(name, set()).add(name + BOOT)
        return trial

    def _runtime_fanout(self, name):
        spec = self.specs.get(name)
        if spec is None:
            return set()
        if not getattr(spec, "runtime", None) and spec.path and Path(spec.path).is_file():
            spec.runtime = runtime_names(Path(spec.path).read_text(encoding="utf-8", errors="replace"))
        found = set()
        for req in getattr(spec, "runtime", ()) or ():
            atom, _op, _ver = split_atom(req)
            if atom:
                found.add(atom)
        return found

    def _direct_provider_names(self, name):
        spec = self.specs.get(name)
        if spec is None:
            return set()
        found = set()
        for _arch, reqs in self.own_requirements(spec).items():
            for req in reqs:
                atom, op, want = split_atom(req)
                if not atom or atom.startswith(("%", "(")):
                    continue
                found |= self.resolver.spec_providers(atom, op, want)
        return found

    def try_split(self, graph, members, option):
        trial = self.force_bootstrap(graph, members, option)
        if trial is None:
            return None
        fanout = set()
        for name in option:
            fanout |= self._runtime_fanout(name)
        if fanout:
            direct_cache = {}
            for node in list(trial):
                if str(node).endswith(BOOT) or show(node) in option:
                    continue
                node_name = show(node)
                direct = direct_cache.get(node_name)
                if direct is None:
                    direct = self._direct_provider_names(node_name)
                    direct_cache[node_name] = direct
                for dep in list(trial.get(node, ())):
                    dep_name = show(dep)
                    if dep_name in fanout and dep_name not in direct and dep_name not in option:
                        trial[node].discard(dep)
        boots = {name + BOOT for name in option}
        part = {key: value for key, value in trial.items() if key in members or key in boots}
        if all(len(piece) == 1 for piece in tarjan(part)):
            return trial, list(option)
        return None

    def cascade(self, graph, blocked):
        reverse = defaultdict(set)
        for name, deps in graph.items():
            for dep in deps:
                reverse[dep].add(name)
        queue = deque(blocked)
        while queue:
            name = queue.popleft()
            for user in reverse.get(name, ()):
                if user not in blocked:
                    blocked[user] = ["blocked prerequisite: " + show(name)]
                    queue.append(user)
        for key in list(blocked):
            if key.endswith(BOOT):
                base = key.removesuffix(BOOT)
                blocked.setdefault(base, blocked[key])

    def spec_provide_names(self, name):
        spec = self.specs.get(show(name))
        found = {show(name)}
        if not spec:
            return found
        for binary in spec.binaries or ():
            found.add(binary["name"])
            for entry in binary.get("provides") or ():
                if entry:
                    found.add(entry[0])
        return found

    def policy_rank(self, name):
        provs = self.spec_provide_names(name)
        if provs & {"system-rpm-config", "redhat-rpm-config"}:
            return 0
        if "gcc(major)" in provs:
            return 1
        return 2

    def layer(self, graph, blocked):
        live = {name for name in graph if name not in blocked and show(name) not in blocked}
        remaining = set(live)
        layers = []
        while remaining:
            ready = sorted(name for name in remaining
                           if all(dep not in remaining for dep in graph[name]))
            if not ready:
                raise PlanError("internal error, cycle left in " + ", ".join(sorted(remaining)[:10]))
            policy = {name for name in remaining if self.policy_rank(name) == 0}
            need = set()
            stack = list(policy)
            seen = set()
            while stack:
                node = stack.pop()
                for dep in graph.get(node, ()):
                    if dep not in remaining or dep in seen:
                        continue
                    seen.add(dep)
                    if self.policy_rank(dep) > 0:
                        need.add(dep)
                        stack.append(dep)
            lead_prereqs = sorted(name for name in ready if name in need)
            if lead_prereqs:
                layers.append(lead_prereqs)
                remaining -= set(lead_prereqs)
                continue
            solo = sorted((name for name in ready if self.base_updater(name)),
                          key=lambda name: (self.policy_rank(name), self.base_depth(name), name))
            for name in solo:
                layers.append([name])
            rest = [name for name in ready if name not in solo]
            if rest:
                layers.append(rest)
            remaining -= set(ready)
        return layers

    def base_depth(self, name):
        """Lowest requires distance from the buildroot group of the base binaries name republishes.

        The buildroot group's own packages (the build tools and their configuration)
        are at 0; republishing them first lets every later base update build with them.
        """
        hits = set(self.buildroot_update(show(name)))
        found = [base[binary] for base in self.buildroot.values() if isinstance(base, dict)
                 for binary in hits if binary in base]
        return min(found) if found else 0

    def base_updater(self, name):
        """A build that republishes a buildroot base binary runs alone in its layer.

        Publishing it replaces the base binary every concurrent job's buildroot
        installs, so jobs sharing its layer fetch a removed build.
        """
        base = show(name)
        if base not in self.specs or getattr(self, "done", None) and base in self.done:
            return False
        try:
            return bool(self.buildroot_update(base))
        except (KeyError, TypeError):
            return False


DEFAULT_GROUPS = [
    ("rust-crates", ["rust-*"]),
    ("haskell", ["ghc-*", "ghc", "cabal-*", "alex", "happy", "pandoc*", "shellcheck"]),
    ("ocaml", ["ocaml-*", "ocaml", "dune*"]),
    ("perl", ["perl-*", "perl"]),
    ("ruby", ["rubygem-*", "ruby", "ruby-*"]),
    ("python", ["python-*", "python3*", "py*", "pytest*", "python"]),
    ("golang", ["golang-*", "golang", "go-*"]),
    ("java", ["maven*", "jackson*", "plexus*", "apache-commons-*", "jakarta-*", "javapackages*", "xmvn*",
              "java-*", "jetty*", "tomcat*", "ant", "ant-*", "junit*", "slf4j*", "guava", "guice*"]),
    ("texlive", ["texlive*", "tex-*"]),
    ("mingw", ["mingw-*"]),
    ("kde", ["kf5-*", "kf6-*", "plasma-*", "qt5-*", "qt6-*", "k3b", "kdevelop*", "kde-*", "ktorrent", "libkscreen*",
             "kio-*", "kmail*", "kontact*", "akonadi*", "kdepim*", "kate", "konsole", "dolphin*", "okular*"]),
    ("gnome", ["gnome-*", "gtk*", "glib*", "gdk-*", "libadwaita", "mutter", "gjs", "nautilus*", "evolution*", "gvfs*",
               "gstreamer*", "pango*", "cairo*", "atk*", "at-spi2-*", "gdm", "libsoup*", "webkitgtk*", "epiphany",
               "totem*", "gedit*", "libgnome*", "libgedit*"]),
    ("fonts", ["*-fonts", "*-fonts-*", "google-noto-*"]),
    ("core", ["glibc", "gcc", "binutils", "gdb", "llvm*", "clang*", "lld*", "kernel*", "systemd*", "rpm", "dnf*",
              "libdnf*", "bash", "coreutils", "util-linux", "openssl*", "filesystem", "setup", "glibc-*", "grub2*",
              "dracut", "make", "cmake", "meson", "ninja-build", "autoconf", "automake", "libtool", "pkgconf*"]),
]

_GROUP_HINTS = (
    ("rust-crates", re.compile(r"^(cargo-rpm-macros|rust-packaging)\b")),
    ("python", re.compile(r"^(python3-devel|pyproject-rpm-macros)\b")),
    ("haskell", re.compile(r"^ghc-rpm-macros\b")),
    ("java", re.compile(r"^(maven-local|javapackages-local|javapackages-bootstrap)\b")),
    ("ocaml", re.compile(r"^ocaml\b")),
    ("golang", re.compile(r"^(go-rpm-macros|golang)\b")),
    ("kde", re.compile(r"^(extra-cmake-modules|kf6-rpm-macros|cmake\(KF[56])")),
)


class Groups:
    def __init__(self, root):
        self.root = Path(root)
        self.rules = [(name, pattern) for name, patterns in DEFAULT_GROUPS for pattern in patterns]

    def of(self, spec):
        marker = self.root / spec.name / "chain.group"
        if marker.is_file():
            text = marker.read_text(encoding="utf-8").strip().split()
            if text:
                return text[0]
        for name, pattern in self.rules:
            if fnmatch.fnmatchcase(spec.name, pattern):
                return name
        for requirement in spec.brs.get("x86_64", ()):
            for name, rule in _GROUP_HINTS:
                if rule.match(requirement):
                    return name
        return "misc"

    def mapping(self, specs):
        return {name: self.of(spec) for name, spec in specs.items()}


def split_by_group(plan, group_of, wanted, with_prereqs=False):
    """Layers for one group. Needs from other groups are listed, or included."""
    names = {name for layer in plan.layers for name in layer}
    graph = plan.graph
    take = {name for name in names if group_of.get(show(name)) in wanted}
    for name in list(take):
        if name.endswith(BOOT):
            if show(name) in names:
                take.add(show(name))
        elif name + BOOT in names:
            take.add(name + BOOT)
    needs = defaultdict(set)
    for name in sorted(take):
        for dep in graph.get(name, ()):
            if dep in names and dep not in take:
                needs[group_of.get(show(dep), "misc")].add(show(dep))
    if with_prereqs:
        queue = deque(take)
        while queue:
            name = queue.popleft()
            extra = [show(name)] if name.endswith(BOOT) and show(name) in names else []
            if name + BOOT in names:
                extra.append(name + BOOT)
            for item in extra:
                if item not in take:
                    take.add(item)
                    queue.append(item)
            for dep in graph.get(name, ()):
                if dep in names and dep not in take:
                    take.add(dep)
                    queue.append(dep)
        needs = defaultdict(set)
    layers = [[name for name in layer if name in take] for layer in plan.layers]
    return [layer for layer in layers if layer], {key: sorted(value) for key, value in needs.items()}
