import bz2
import fnmatch
import gzip
import hashlib
import json
import lzma
import os
import re
import subprocess
import tarfile
import tempfile
import threading
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

try:
    from . import planner as P
    from . import soname_sources as U
except ImportError:
    import planner as P
    import soname_sources as U

KEPT, REMOVED, UNKNOWN = "kept", "removed", "unknown"
READER = "1"

_ENTRY = re.compile(r"^(lib[^/\s:]*?)\.so((?:\.[^/\s]*)?|\*.*|\{.*)$")
_SCRIPT_MADE = re.compile(r"(?:^|[\s;&|])(?:ln|install|cp|mv)\s")
_FLAG = re.compile(r"-soname(?:=|,|\s+-Wl,|\s+)(lib[\w.+-]+?\.so\.\d+(?:\.\d+)*)(?![\w.$%])")
_SECTION = re.compile(r"(?m)^%(files|prep|generate_buildrequires|conf|build|install|check|clean|changelog|pre|post|"
                      r"preun|postun|pretrans|posttrans|triggerin|package|description|sourcelist|patchlist)\b[^\n]*")
_ALTERS = re.compile(r"(?i)(?:so_?version|soname|version-info|version-number|lt_?current|lt_?age|abi_?(?:ver|major)|"
                     r"so_?major|version_info|ltversion|libversion)\w*[\s:=,\"'-]*[^\s,;\]]*")


def split_cap(cap):
    m = P.SONAME.match(cap or "")
    return (m[1], m[2], m[3] or "") if m and P.is_soname(cap) else None


def capability(lib, version, wide):
    return "%s.so.%s()%s" % (lib, version, wide)


def embedded(cap):
    m = P.EMBEDDED_SONAME.match(cap or "")
    return (m[1], m[2], m[3] or "") if m else None


def embedded_capability(lib, version, wide):
    return "%s%s.so()%s" % (lib, version, wide)


def _link_family(cap):
    parts = split_cap(cap)
    if parts:
        return ("", parts[0], parts[2]), ("", _family(parts[0]), parts[2])
    lib, _ver, wide = embedded(cap)
    return (".so", lib, wide), (".so", re.sub(r"\d+(?:\.\d+)*", "#", lib), wide)


def judge_embedded(text, cap, old_version, new_version):
    lib, ver, wide = embedded(cap)
    named = set(re.findall(r"(?<![\w.+-])(lib[\w.+*?-]*?)\.so(?![\w.])", text))
    old, moved = lib + ver, derive(ver, None, old_version, new_version)
    if old in named:
        return KEPT, cap, "spec file list"
    if moved is None:
        return UNKNOWN, None, "the version in the library name does not follow the package version"
    if moved == ver:
        return KEPT, cap, "version-derived soname"
    new = lib + moved
    if new in named or any("*" in n and fnmatch.fnmatchcase(new, n) and not fnmatch.fnmatchcase(old, n) for n in named):
        return REMOVED, embedded_capability(lib, moved, wide), "spec file list"
    return UNKNOWN, None, "the spec does not name %s.so" % new


def newest(evrs):
    best = None
    for e in evrs:
        if best is None or P.evr_compare(tuple(e), best) > 0:
            best = tuple(e)
    return best


def build_epochs(repo):
    builds = dict(getattr(repo, "builds", {}))
    seen = defaultdict(set)
    named = {}
    for (binary, evr), build in getattr(repo, "owners", {}).items():
        build = tuple(build)
        if tuple(evr[1:]) != build[1:]:
            continue
        seen[build].add(str(evr[0]))
        if binary == build[0]:
            named[build] = str(evr[0])
    for build, epochs in seen.items():
        if len(epochs) > 1 and build in builds:
            builds[build] = named.get(build) or max(epochs, key=int)
    return builds


class Published:
    def __init__(self, repo):
        self.latest = {}
        by_source = defaultdict(list)
        builds = build_epochs(repo)
        for (source, ver, rel), epoch in builds.items():
            by_source[source].append((str(epoch), ver, rel))
        for source, evrs in by_source.items():
            self.latest[source] = evrs[0] if len(evrs) == 1 else newest(evrs)
        self.provides = defaultdict(dict)
        self.owners = defaultdict(set)
        self.users = defaultdict(set)
        for (source, ver, rel), binary, evr, given, used in getattr(repo, "linked", ()):
            top = self.latest.get(source)
            if top is None or top[1:] != (ver, rel):
                continue
            for cap in given:
                self.provides[source].setdefault(cap, tuple(evr))
                self.owners[cap].add(source)
            for cap in used:
                self.users[cap].add(source)

        self.replaced = defaultdict(dict)
        base = getattr(repo, "base_builds", ())
        if base:
            before = defaultdict(list)
            for (source, ver, rel), epoch in builds.items():
                if (source, ver, rel) in base:
                    before[source].append((str(epoch), ver, rel))
            old = {s: (e[0] if len(e) == 1 else newest(e)) for s, e in before.items()}
            old = {s: e for s, e in old.items() if e != self.latest.get(s)}
            given_before = defaultdict(set)
            for (source, ver, rel), _binary, _evr, given, _used in getattr(repo, "linked", ()):
                if source in old and old[source][1:] == (ver, rel):
                    given_before[source].update(given)
            for source, caps in given_before.items():
                now = set(self.provides.get(source, {}))
                added = sorted(now - caps)
                for cap in sorted(caps - now):
                    exact, family = _link_family(cap)
                    same = [n for n in added if _link_family(n)[0] == exact]
                    same = same or [n for n in added if _link_family(n)[1] == family]
                    if same:
                        self.replaced[source][cap] = same[-1]

    def consumers(self, source, cap):
        return self.users.get(cap, set()) - {source}


def sections(text):
    out, marks = [], list(_SECTION.finditer(text))
    out.append(("head", "", text[:marks[0].start()] if marks else text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out.append((m[1], m[0], text[m.end():end]))
    return out


def _entry(path):
    folder, _, base = path.rpartition("/")
    if folder and ("/share/" in folder or "/debug" in folder or "/mingw" in folder or "/sys-root/" in folder
                   or "/etc" in folder[:8]):
        return None
    m = _ENTRY.match(base)
    if not m or not m[2] or re.search(r"[$%]", base):
        return None
    tail = m[2][1:] if m[2].startswith(".") else "*"
    return m[1], base, tail


class Evidence:
    def __init__(self, text, declared=(), derived=None):
        self.declared = set(declared)
        self.entries = {}
        self.loose = set()
        self.derived = dict(derived or {})
        self.system, self.forced, self.sub = build_system(text)
        self.altered = False
        for kind, first, body in sections(text):
            if kind in ("head", "package"):
                for m in re.finditer(r"(?mi)^Provides(?:\([^)]*\))?\s*:\s*(\S+)", body):
                    if P.is_soname(m[1]):
                        self.declared.add(P.soname_base(m[1]))
                continue
            if kind == "files":
                for line in body.splitlines():
                    line = line.strip()
                    if not line or line.startswith(("#", "%exclude", "%ghost", "%dir", "%doc")):
                        continue
                    path = next((w.strip('"') for w in line.split() if w.strip('"').startswith("/")), None)
                    for one in P.brace_expand(path) if path else ():
                        self.note(one, "-f" not in first.split())
                continue
            if kind not in ("prep", "conf", "build", "install", "check"):
                continue
            joined = body.replace("\\\n", " ")
            code = "\n".join(x for x in joined.splitlines() if not x.lstrip().startswith("#"))
            if kind != "check" and any(_ALTERS.search(x) and re.search(r"\b(?:sed|perl|echo|printf|patch|touch)\b|>>?|-D\w*(?i:so_?ver|soname|abi)", x)
                                       for x in code.splitlines() if "soname" not in x.lower() or "sed" in x or "-D" in x):
                self.altered = True
            if kind in ("install", "build", "conf"):
                for m in _FLAG.finditer(code):
                    self.note(m[1], True)
            if kind != "install":
                continue
            automatic = "autosplit" in code
            for line in code.splitlines():
                if ".so" not in line:
                    continue
                if automatic:
                    for tok in re.findall(r"(?:^|[\s\"'])((?:opt:)?[A-Za-z0-9_+.-]+):(/[^\s\"']+)", line):
                        for one in P.brace_expand(tok[1]):
                            if tok[0] == "skip":
                                continue
                            self.note(one, False)
                if _SCRIPT_MADE.search(line) and not re.search(r"^\s*rm\s", line):
                    for one in re.findall(r"(lib[\w.+-]+?\.so\.\d+(?:\.\d+)?)(?![\w.+-])", line):
                        self.loose.add(one)
                elif re.search(r"SONAME", line):
                    for one in re.findall(r"(lib[\w.+-]+?\.so\.\d+(?:\.\d+)?)(?![\w.+-])", line):
                        self.note(one, True)

    def note(self, path, strict):
        e = _entry(path)
        if not e:
            return
        lib, _base, tail = e
        pinned = re.match(r"\d+(?:\.\d+)*", tail)
        if pinned and not re.fullmatch(r"(?:\.?[*\[?].*)?", tail[pinned.end():]):
            self.loose.add(lib + "*")
            return
        if not pinned and re.match(r"[A-Za-z]", tail):
            return
        slot = self.entries.setdefault((lib, tail), strict)
        self.entries[(lib, tail)] = slot or strict

    def candidates(self, lib):
        exact = {t: s for (l, t), s in self.entries.items() if l == lib}
        wide = {t: s for (l, t), s in self.entries.items() if "*" in l and fnmatch.fnmatchcase(lib, l)}
        return exact, wide


def _matches(tail, version):
    tail = re.sub(r"\[0-9\]\*|\[0-9\]", "*", tail)
    return fnmatch.fnmatchcase(version, tail) or tail == version + ".*"


def _pinned(tail):
    if not re.match(r"\d", tail):
        return None
    return re.match(r"\d+(?:\.\d+)*", tail)[0]


def _shape(v):
    return v.count(".")


def judge_spec(ev, cap, old_version, new_version, siblings=1):
    lib, ver, wide = split_cap(cap)
    if cap in ev.declared:
        return KEPT, cap, "Provides"
    same = [c for c in ev.declared if split_cap(c)[0] == lib and split_cap(c)[2] == wide]
    full = "%s.so.%s" % (lib, ver)
    exact, broad = ev.candidates(lib)
    tails = dict(broad)
    tails.update(exact)
    if full in ev.loose:
        if any(not _matches(t, ver) and _pinned(t) for t in exact) and not any(_matches(t, ver) for t in tails):
            return UNKNOWN, None, "the spec's install step still names it"
    for t in tails:
        if _matches(t, ver) and _pinned(t):
            return KEPT, cap, "spec file list"
    open_ended = any(_matches(t, ver) for t in tails)
    pinned = [_pinned(t) for t in tails if _pinned(t) and not _matches(t, ver)]
    if pinned and all(p.startswith(ver + ".") for p in pinned):
        return UNKNOWN, None, "only longer file versions are listed"
    if pinned and not open_ended:
        usable = [t for t in tails if _pinned(t)]
        names = [lib_ for (lib_, t) in ev.entries if t in usable and fnmatch.fnmatchcase(lib, lib_)]
        if not exact and (len(set(pinned)) > 1 or any(len(x.strip("*.-_")) <= 4 for x in names)):
            return None
        strict = any(tails[t] for t in usable)
        chosen = min(pinned, key=lambda p: (abs(_shape(p) - _shape(ver)), _shape(p)))
        old_parts, new_parts = ver.split("."), chosen.split(".")
        common = min(len(old_parts), len(new_parts))
        if siblings > 1 or lib + "*" in ev.loose:
            return UNKNOWN, None, "several sonames of one library"
        if old_parts[:common] == new_parts[:common]:
            return UNKNOWN, None, "the spec lists a different form"
        if _derived_form(ver, old_version) and _shape(chosen) != _shape(ver) and not (
                _derived_form(chosen, new_version) == _derived_form(ver, old_version)) and not strict:
            return None
        new = derive(ver, chosen, old_version, new_version) if _shape(chosen) < _shape(ver) else chosen
        if new is None:
            new = chosen + "*" if any(t == chosen + "*" for t in usable) else chosen
        elif _shape(chosen) > _shape(ver) and not _derived_form(chosen, new_version):
            new = ".".join(new_parts[:_shape(ver) + 1])
        return REMOVED, capability(lib, new, wide), "spec file list"
    if same and not open_ended:
        return (REMOVED, sorted(same)[0], "Provides") if len(same) == 1 and siblings == 1 else (UNKNOWN, None, "Provides disagree")
    if not exact:
        moved = renamed(ev, lib, old_version, new_version)
        if moved:
            return REMOVED, capability(moved[0], moved[1], wide), "spec file list"
    return None


def renamed(ev, lib, old_version, new_version):
    m = re.fullmatch(r"(.+?[-_]?v?)(\d+(?:[._]\d+)*)", lib)
    o, n = _parts(old_version), _parts(new_version)
    if not m or not o or not n:
        return None
    nums = re.split(r"[._]", m[2])
    if o[:len(nums)] != nums or n[:len(nums)] == nums or len(n) < len(nums):
        return None
    sep = (re.search(r"[._]", m[2]) or [""])[0] or "."
    other = m[1] + sep.join(n[:len(nums)])
    tails = [t for (l, t) in ev.entries if l == other and _pinned(t)]
    return (other, min((_pinned(t) for t in tails), key=len)) if tails else None


def _parts(version):
    m = re.match(r"\d+(?:\.\d+)*", version or "")
    return m[0].split(".") if m else []


def _derived_form(so, version):
    parts = _parts(version)
    for k in range(1, len(parts) + 1):
        if so == ".".join(parts[:k]):
            return k
    return 0


def derive(so, hint, old_version, new_version):
    k = _derived_form(so, old_version)
    n = _parts(new_version)
    if k and len(n) >= k:
        return ".".join(n[:k])
    return None


def derived_forms(raw, new_version, old_version, text=""):
    n, o = _parts(new_version), _parts(old_version)
    found = {}
    if not n or not o:
        return found
    globs = dict(re.findall(r"(?m)^%(?:global|define)\s+(\w+)\s+(\S+)\s*$", raw))

    def used(name, value):
        return bool(re.search(r"%%\{?%s\b" % name, raw) or re.search(r"\.so\.%s(?!\.?\d)" % re.escape(value), text))
    for name, expr in re.findall(r"(?mi)^%(?:global|define)\s+(so_?ver(?:sion)?|soname_?ver(?:sion)?|so_suffix)\s+(\S+)\s*$", raw):
        if expr == "%{version}":
            if not used(name, new_version):
                continue
            if len(o) == len(n) and len(n) > 1 and all(re.fullmatch(r"\d+(?:\.\d+)+", v) for v in (new_version, old_version)):
                found[".".join(o)] = ".".join(n)
            continue
        bits = [re.fullmatch(r"%\{(\w*(?:maj|min)\w*)\}", b, re.I) for b in expr.split(".")]
        k = len(bits)
        if k > 1 and all(bits) and len(n) >= k and len(o) >= k and [globs.get(b[1]) for b in bits] == n[:k]:
            if used(name, ".".join(n[:k])):
                found[".".join(o[:k])] = ".".join(n[:k])
    return found


def build_system(text):
    code = []
    for kind, _f, body in sections(text):
        if kind in ("conf", "build"):
            code += [x for x in body.replace("\\\n", " ").splitlines() if not x.lstrip().startswith("#") and "mingw" not in x]
    code = "\n".join(code)
    hits = []
    for name, pat in (("cmake", r"(?:^|[\s/;&|(])cmake(?:\{[\w,_]+\})?3?(?![\w-])|%\{?(?:__)?cmake(?:_[a-z]+)?\b|oreon-build cmake\b"),
                      ("meson", r"(?:^|[\s/;&|(])meson(?![\w-])|%\{?(?:__)?meson(?:_[a-z]+)?\b|oreon-build meson\b"),
                      ("autotools", r"(?:(?:\.|\.\.)/|^\s*|[\s;&|])configure(?![\w.-])|%\{?configure\b|oreon-build configure\b")):
        m = re.search(pat, code, re.M)
        if m:
            hits.append((name, m.end()))
    if len(hits) > 1:
        real = [h for h in hits if not (h[0] == "autotools" and not re.search(r"/configure\b|%\{?configure|oreon-build configure", code))]
        hits = real or hits
    if len(hits) > 1:
        return "mixed", {}, ""
    if not hits:
        return ("make" if re.search(r"\b(?:g?make(?:_build)?|oreon-build make)\b", code) else ""), {}, ""
    system = hits[0][0]
    forced = {}
    for k, v in re.findall(r"\s-D\s*([A-Za-z_][\w.-]*)(?::[A-Z]+)?=(\"[^\"]*\"|'[^']*'|[^\s;\\]*)", code):
        v = v.strip("\"'")
        if "$" in v or "%" in v or "`" in v:
            forced[k] = None
        elif k in forced and forced[k] != v:
            forced[k] = None
        else:
            forced[k] = v
    forced = {k: (v if v is not None else "\x00") for k, v in forced.items()}
    sub = ""
    if system == "cmake":
        m = re.search(r"cmake3?\b[^\n]*?\s-S\s*\"?((?:\./)?[A-Za-z_][\w./-]*)", code)
        sub = m[1] if m else ""
    if system == "autotools":
        m = re.search(r"(?m)^\s*cd\s+\"?([A-Za-z_][\w./-]*)", code)
        sub = m[1] if m and "/configure" not in code.split(m[0])[0] else ""
    return system, forced, sub


def source_url(text):
    m = re.search(r"(?mi)^Source0?\s*:\s*(\S+)", text)
    return m[1] if m else ""


def previous_urls(url, new_version, old_version):
    snap = re.fullmatch(r"(\d+(?:\.\d+)+)\^[\d.]*git([0-9a-f]{7,40})", old_version or "")
    hub = re.match(r"https://github\.com/([^/]+/[^/]+)/archive/", url)
    if snap and hub:
        return ["https://github.com/%s/archive/%s.tar.gz" % (hub[1], snap[2])]
    new, old = _plain(new_version), _plain(old_version)
    if not new or not old:
        return []
    link, mark, name = url.partition("#")
    out = link
    for sep in (".", "_", "-", ""):
        a, b = new.replace(".", sep), old.replace(".", sep)
        if a == b or len(a) < 3 or (not sep and len(a) < 4):
            continue
        out = re.sub(r"(?<![\d.])%s(?!\.?\d)" % re.escape(a), b, out)
    if out != link:
        name = name.replace(new, old)
        pn, po = new.split("."), old.split(".")
        if len(pn) > 2 and len(po) > 1:
            out = re.sub(r"(?<=[/v-])%s(?=/)" % re.escape(".".join(pn[:2])), ".".join(po[:2]), out)
        first = out + (mark + name if mark else "")
        alt = re.sub(r"\.(tar\.(?:xz|gz|bz2|zst))$", lambda m: ".tar.gz" if m[1] != "tar.gz" else ".tar.xz", out)
        return [first] + ([alt + (mark + name if mark else "")] if alt != out else [])
    return []


def _plain(version):
    return version if re.fullmatch(r"\d+(?:\.\d+)+", version or "") else ""


def _wanted(name):
    base = name.rsplit("/", 1)[-1]
    low = base.lower()
    return (base in ("CMakeLists.txt", "meson.build", "configure.ac", "configure.in", "boostcpp.jam", "uvernum.h",
                     "Makefile", "GNUmakefile", "makefile", "Makefile.in", "Makefile.am", "Make.inc", "version",
                     ".version", ".tarball-version", "shlib.conf", "Makefile.inc.in",
                     "Jamroot", "mkargs", "meson.options", "meson_options.txt", "config.in")
            or base.startswith("configure") and base.endswith((".ac", ".in"))
            or base.endswith((".cmake", ".am", ".mk", ".mk.in", ".mak", ".in.cmake", "VERSION"))
            or base.endswith(".m4") and base not in ("aclocal.m4", "libtool.m4")
            or "version" in low and low.endswith((".h", ".hpp", ".hh", ".hxx", ".txt", ".h.in", ".cmake.in"))
            or any(part.lower() == "ffbuild" for part in name.split("/")[1:2]))


def unpack(archive, dest):
    dest = Path(dest).resolve()

    def save(name, data):
        target = Path(os.path.normpath(dest / name.lstrip("/")))
        if target.is_relative_to(dest):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data.read())
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if not info.is_dir() and info.file_size <= 8 << 20 and _wanted(info.filename):
                    with z.open(info) as data:
                        save(info.filename, data)
    else:
        with open(archive, "rb") as raw:
            magic = raw.read(6)
            raw.seek(0)
            opener = bz2.open if magic[:3] == b"BZh" else gzip.open if magic[:2] == b"\x1f\x8b" else \
                lzma.open if magic == b"\xfd7zXZ\x00" else None
            with (opener(raw) if opener else raw) as stream, tarfile.open(fileobj=stream, mode="r|") as t:
                for member in t:
                    if member.isfile() and member.size <= 8 << 20 and _wanted(member.name):
                        save(member.name, t.extractfile(member))
    kids = list(dest.iterdir())
    return kids[0] if len(kids) == 1 and kids[0].is_dir() else dest


def patches_alter(spec_path, text):
    for item in re.findall(r"(?mi)^Patch\d*\s*:\s*(\S+)", text):
        f = Path(spec_path).parent / Path(item).name
        try:
            body = f.read_text(errors="replace") if f.is_file() else ""
        except OSError:
            continue
        seen = {"+": Counter(), "-": Counter()}
        for line in body.splitlines():
            if line[:1] in seen and not line.startswith(("+++", "---")):
                seen[line[0]].update(m[0].strip() for m in _ALTERS.finditer(line))
                if re.search(r"PROPERTIES.*\bVERSION\b|^\S\s*version\s*:|^\S\s*VERSION\s", line):
                    seen[line[0]][line[1:].strip()] += 1
        if seen["+"] != seen["-"]:
            return True
    return False


def legacy_entries(root, system, libs):
    try:
        from . import chain_metadata as meta
    except ImportError:
        import chain_metadata as meta
    reader = {"cmake": meta.cmake_shared_library_sonames, "meson": meta.meson_shared_library_sonames,
              "autotools": meta.libtool_shared_library_sonames}.get(system)
    if reader is None or not libs:
        return {}
    try:
        return {lib: [so.rsplit(".so.", 1)[1]] for lib, so in reader(Path(root), set(libs)).items()}
    except Exception:
        return {}


class Upstream:
    def __init__(self, cli, cache_dir):
        self.cli = cli
        self.cache = Path(cache_dir) if cache_dir else None
        self.locks = defaultdict(threading.Lock)
        self.guard = threading.Lock()
        self.seen = {}

    def fetch(self, url, dest):
        return bool(self.cli._fetch_source_archive(self.cli._genbr_http(), url, dest))

    def read(self, spec_path, url, digest, ev, version, libs):
        key = hashlib.sha256(json.dumps([READER, url, digest, ev.system, sorted(ev.forced.items()), ev.sub, version,
                                         sorted(libs)]).encode()).hexdigest()
        with self.guard:
            lock = self.locks[key]
        with lock:
            if key in self.seen:
                return self.seen[key]
            stored = self.cache / "sonames" / (key[:40] + ".json") if self.cache else None
            table = None
            if stored and stored.is_file():
                try:
                    table = json.loads(stored.read_text())
                except (OSError, ValueError):
                    table = None
            if table is None:
                table = self._read(spec_path, url, digest, ev, version, libs)
                if stored and not table.get("error"):
                    stored.parent.mkdir(parents=True, exist_ok=True)
                    tmp = stored.with_suffix(".%d.tmp" % threading.get_ident())
                    tmp.write_text(json.dumps(table))
                    tmp.replace(stored)
            self.seen[key] = table
            return table

    def _read(self, spec_path, url, digest, ev, version, libs):
        try:
            with tempfile.TemporaryDirectory(prefix="orbscli-soname-") as work:
                work = Path(work)
                parts = urlsplit(url)
                archive = Path(spec_path).parent / Path(parts.fragment.lstrip("/") or parts.path).name
                loose = self.cache / "sources" / "any" / hashlib.sha256(url.encode()).hexdigest() if self.cache and digest == "" else None
                if loose is not None and loose.is_file() and not archive.is_file():
                    archive = loose
                if not (digest is not None and archive.is_file()):
                    if not url.startswith(("https://", "http://")):
                        return {"error": "no upstream archive"}
                    have = None
                    if self.cache and digest:
                        have = self.cache / "sources" / "verified" / (hashlib.sha256(url.encode()).hexdigest() + "-" + digest)
                    if have is not None and have.is_file():
                        archive = have
                    else:
                        archive = work / "archive"
                        if not self.fetch(url, archive):
                            return {"error": "cannot download " + url}
                if digest:
                    h = hashlib.sha256()
                    with open(archive, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                    if h.hexdigest() != digest:
                        return {"error": "Source0 does not match source0_hash"}
                out = work / "tree"
                out.mkdir()
                root = unpack(archive, out)
                root = locate(root, ev)
                forced = {k: (None if v == "\x00" else v) for k, v in ev.forced.items()}
                if ev.system == "meson":
                    forced = {k: v for k, v in forced.items() if v is not None}
                table = U.read_tree(root, ev.system, forced, version)
                missing = [lib for lib in libs if U.entries(table, lib) is None and not table["shared"]]
                table["libs"].update(legacy_entries(root, ev.system, missing))
                return table
        except Exception as exc:
            return {"error": "cannot read upstream sources: %s" % (str(exc) or exc.__class__.__name__)}


def locate(root, ev):
    marker = {"cmake": ("CMakeLists.txt",), "meson": ("meson.build",), "autotools": ("configure.ac", "configure.in")}.get(ev.system, ())
    if ev.sub and (root / ev.sub).is_dir() and any((root / ev.sub / m).is_file() for m in marker):
        return root / ev.sub
    return root


def judge_upstream(cap, table, earlier, siblings=1):
    lib, ver, wide = split_cap(cap)
    vals = U.entries(table, lib)
    if vals is not None:
        new = U.single(vals)
        if new is None:
            return UNKNOWN, None, "upstream soname is ambiguous"
        if new == ver:
            return KEPT, cap, "upstream parsing"
        before = earlier()
        if U.single(U.entries(before, lib)) != ver:
            return UNKNOWN, None, "upstream parsing does not reproduce the published %s" % ver
        return REMOVED, capability(lib, new, wide), "upstream"
    if siblings > 1:
        return UNKNOWN, None, "several sonames of one library"
    shared = U.single(table.get("shared"))
    named = [k for k in table.get("libs", {}) if _family(k) == _family(lib) and k != lib and _family(lib) != lib]
    if named:
        if len(named) != 1:
            return UNKNOWN, None, "upstream soname is ambiguous"
        held = U.single(U.entries(table, named[0]))
        stem = named[0][3:] if named[0].startswith("lib") else named[0]
        if U.entries(table, "lib" + re.sub(r"[-_]?\d+(?:[._]\d+)*$", "", stem)) is None and held:
            before = earlier()
            gone = [k for k in before.get("libs", {}) if _family(k) == _family(lib)]
            if gone == [lib] and U.single(U.entries(before, lib)) == ver:
                return REMOVED, capability(named[0], held, wide), "upstream"
            return UNKNOWN, None, "upstream soname is ambiguous"
        every = {v for k, vs in table["libs"].items() if k == named[0] or lib.startswith(k + "-") or lib.startswith(k + "_") for v in vs if v}
        if shared and every <= {shared} and shared != ver:
            before = earlier()
            gone = [k for k in before.get("libs", {}) if _family(k) == _family(lib)]
            if gone == [lib] and U.single(before.get("shared")) == ver and ver in (U.entries(before, lib) or ()):
                return REMOVED, capability(named[0], shared, wide), "upstream"
        return UNKNOWN, None, "upstream soname is ambiguous"
    if shared and shared != ver:
        if U.single(earlier().get("shared")) == ver:
            return REMOVED, capability(lib, shared, wide), "upstream"
    return UNKNOWN, None, "upstream has no readable soname rule"


def _family(name):
    return re.sub(r"\d+(?:[._]\d+)*$", "#", name)


class Change:
    def __init__(self, provider, arch, cap, new, why, consumers, built=False):
        self.provider, self.arch, self.cap, self.new, self.why = provider, arch, cap, new, why
        self.consumers = tuple(sorted(consumers))
        self.built = built


def digest_of(raw):
    m = re.search(r"(?m)^%global\s+source0_hash\s+([0-9a-f]{64})\s*$", raw)
    return m[1] if m else ""


def _git(folder, *args):
    try:
        run = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True, errors="replace",
                             timeout=60, env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat"))
    except (OSError, subprocess.SubprocessError):
        return ""
    return run.stdout if run.returncode == 0 else ""


def reaches(graph, start, goal):
    seen, pending = set(), [start]
    while pending:
        node = pending.pop()
        if node == goal:
            return True
        if node not in seen:
            seen.add(node)
            pending.extend(graph.get(node, ()))
    return False


class Checker:
    def __init__(self, tool, specs, repos, arches, jobs=8, progress=None, upstream=None, add=False):
        self.tool, self.specs, self.arches, self.jobs = tool, specs, list(arches), jobs
        self.raw = repos
        self.repos = {a: Published(repos[a]) for a in self.arches}
        self.say = progress or (lambda message: None)
        self.upstream = upstream or Upstream(getattr(tool, "cli", None), getattr(tool, "cache_dir", None))
        self.add = add
        self.judged = {}
        self.changes = []
        self._names = None
        self._texts = None
        self.buildroots = None
        self.graph = None

    def first_arch(self, spec):
        return next((a for a in spec.arches if a in self.arches), self.arches[0])

    def evidence(self, spec, arch, old=""):
        raw = Path(spec.path).read_text(errors="replace")
        text = self.tool.expanded(arch, spec.path)
        ev = Evidence(text, (), derived_forms(raw, spec.evr[1], old, text) if old else None)
        ev.altered = ev.altered or patches_alter(spec.path, text)
        return raw, text, ev

    def earlier_sources(self, spec, old):
        path = Path(spec.path).resolve()
        found = []
        commits = _git(path.parent, "log", "--format=%H", "-n", "60", "--", path.name).split()
        last, tried = None, 0
        with tempfile.TemporaryDirectory(prefix="orbscli-earlier-") as work:
            for commit in commits:
                body = _git(path.parent, "show", "%s:./%s" % (commit, path.name))
                head = re.search(r"(?m)^Version\s*:\s*(\S+)", body)
                mark = (head[1] if head else "", digest_of(body))
                if not body or (mark == last and mark[1]):
                    continue
                last = mark
                if head and re.fullmatch(r"[\w.+~^]+", head[1]) and head[1] != old:
                    continue
                tried += 1
                if tried > 6:
                    break
                copy = Path(work) / commit / path.parent.name / path.name
                copy.parent.mkdir(parents=True)
                copy.write_text(body)
                extra = ["--define", "_sourcedir %s" % path.parent]
                try:
                    evr = P.read_head(self.tool, copy)[0]
                    cut = head and "%{" in head[1] and re.match(r"[^%]+", head[1]) and old.startswith(evr[1]) \
                        and old.startswith(re.match(r"[^%]+", head[1])[0])
                    if evr[1] != old and not cut:
                        continue
                    text = self.tool.expanded(self.first_arch(spec), copy, extra)
                except (P.PlanError, OSError, ValueError):
                    continue
                url = source_url(text)
                if url.startswith(("https://", "http://")):
                    found.append((url, Evidence(text)))
                    break
        return found

    def judge(self, name):
        if name not in self.judged:
            self.judged[name] = self._judge(name)
        return self.judged[name]

    def _judge(self, name):
        spec = self.specs.load(name)
        if spec.error or not spec.evr:
            return {}
        source, new = spec.rpm_name or spec.name, tuple(spec.evr)
        out = {}
        cache = {}
        raw0 = None
        for arch in self.arches:
            repo = self.repos[arch]
            old = repo.latest.get(source)
            if old is None or (spec.arches and arch not in spec.arches) or P.evr_compare(new, old) <= 0:
                continue
            caps = [c for c in repo.provides.get(source, {}) if repo.consumers(source, c)]
            if not caps:
                continue
            if raw0 is None:
                raw0 = Path(spec.path).read_text(errors="replace")
            key = (old[1], arch if P.ARCH_SENSITIVE.search(raw0) else "")
            if key not in cache:
                try:
                    raw, text, ev = self.evidence(spec, arch, old[1])
                except (P.PlanError, OSError, ValueError) as exc:
                    for c in caps:
                        out[(arch, c)] = (UNKNOWN, None, "cannot expand the spec: %s" % exc)
                    continue
                libs = sorted({split_cap(c)[0] for r in self.repos.values() for c in r.provides.get(source, {})
                               if split_cap(c)})
                cache[key] = (raw, text, ev, self._upstream(spec, raw, text, ev, old[1], libs))
            _raw, text, ev, (now, before) = cache[key]
            family = Counter(split_cap(c)[::2] for c in repo.provides[source] if split_cap(c))
            for c in sorted(caps):
                if not split_cap(c):
                    if old[1] != new[1]:
                        out[(arch, c)] = judge_embedded(text, c, old[1], new[1])
                    continue
                lib, ver, wide = split_cap(c)
                count = family[(lib, wide)]
                verdict = judge_spec(ev, c, old[1], new[1], count)
                moved = ev.derived.get(ver) if count == 1 else None
                if verdict is None and moved:
                    verdict = (KEPT, c, "version-derived soname") if moved == ver else (
                        REMOVED, capability(lib, moved, wide), "version-derived soname in the spec")
                if verdict is None:
                    if old[1] == new[1]:
                        continue
                    verdict = self._from_upstream(ev, c, now(), before, count)
                out[(arch, c)] = verdict
        return out

    def _upstream(self, spec, raw, text, ev, old, libs):
        url, new = source_url(text), spec.evr[1]
        memo = {}

        def now():
            if "now" not in memo:
                memo["now"] = self.upstream.read(spec.path, url, digest_of(raw), ev, new, libs)
            return memo["now"]

        def before():
            if "before" not in memo:
                memo["before"] = {"libs": {}, "shared": []}
                tries = self.earlier_sources(spec, old) + [(u, ev) for u in previous_urls(url, new, old)]
                done = set()
                for link, other in tries:
                    if link in done or link == url:
                        continue
                    done.add(link)
                    table = self.upstream.read(spec.path, link, None, other, old, libs)
                    if not table.get("error"):
                        memo["before"] = table
                        break
            return memo["before"]
        return now, before

    def _from_upstream(self, ev, cap, table, before, count):
        if table.get("error"):
            return UNKNOWN, None, table["error"]
        verdict = judge_upstream(cap, table, before, count)
        if verdict[0] == REMOVED and ev.altered:
            return UNKNOWN, None, "a patch or spec step touches the soname rules"
        return verdict

    def spec_for(self, source):
        if source in self.specs and (self.specs.evr(source)[1] or source) == source:
            return source
        if self._names is None:
            names = list(self.specs)
            self.specs.prefetch(names, self.jobs)
            self._names = {}
            for n in names:
                self._names.setdefault(self.specs.evr(n)[1] or n, n)
        return self._names.get(source)

    def kept_elsewhere(self, cap, arch, provider):
        for owner in self.repos[arch].owners.get(cap, ()):
            name = self.spec_for(owner)
            if name == provider:
                continue
            if name is not None and name in self.chain and self.judge(name).get((arch, cap), (KEPT,))[0] == REMOVED:
                continue
            return True
        if self._texts is None:
            self._texts = {}
            for n in self.specs:
                try:
                    self._texts[n] = Path(self.specs.peek(n).path).read_text(errors="replace")
                except (OSError, TypeError):
                    continue
        if not split_cap(cap):
            return False
        lib, ver, _wide = split_cap(cap)
        stem = lib[3:] if lib.startswith("lib") and len(lib) > 4 else lib
        for n, raw in self._texts.items():
            if n == provider or ".so." not in raw or stem not in raw:
                continue
            evr, rpm_name, _err = self.specs.evr(n)
            if evr is None:
                continue
            top = self.repos[arch].latest.get(rpm_name or n)
            if top is not None and P.evr_compare(tuple(evr), top) <= 0:
                continue
            spec = self.specs.load(n)
            if spec.error or (spec.arches and arch not in spec.arches):
                continue
            try:
                found = self.evidence(spec, arch)[2]
                verdict = judge_spec(found, cap, ver, ver)
                if verdict and verdict[2] != "Provides" and not found.candidates(lib)[0]:
                    continue
            except (P.PlanError, OSError, ValueError):
                continue
            if verdict and verdict[0] == KEPT:
                return True
        return False

    def detect(self, chain):
        self.chain = set(chain)
        todo = sorted(n for n in self.chain if n not in self.judged and self.affected(n))
        if todo:
            self.say("Checking sonames of %d bumped packages" % len(todo))
            with ThreadPoolExecutor(max_workers=max(self.jobs, 12)) as pool:
                list(pool.map(self.judge, todo))
        self.changes = []
        for name in sorted(self.chain):
            source = self.specs.load(name).rpm_name or name
            for (arch, cap), (state, new, why) in sorted(self.judged.get(name, {}).items()):
                if state == REMOVED and not self.kept_elsewhere(cap, arch, name):
                    users = self.repos[arch].consumers(source, cap)
                    self.changes.append(Change(name, arch, cap, new, why, users))
        for arch in self.arches:
            repo = self.repos[arch]
            for source, caps in sorted(repo.replaced.items()):
                name = self.spec_for(source)
                if name is None:
                    continue
                for cap, new in sorted(caps.items()):
                    users = repo.consumers(source, cap)
                    if users and not self.kept_elsewhere(cap, arch, name):
                        self.changes.append(Change(name, arch, cap, new, "already built in the side tag", users, True))
        return self.changes

    def affected(self, name):
        spec = self.specs.load(name)
        if spec.error or not spec.evr:
            return False
        source = spec.rpm_name or spec.name
        for repo in self.repos.values():
            old = repo.latest.get(source)
            if old and P.evr_compare(tuple(spec.evr), old) > 0 and any(repo.consumers(source, c) for c in repo.provides.get(source, ())):
                return True
        return False

    def state(self, source, arch):
        name = self.spec_for(source)
        if name is None:
            return None, "orphan"
        evr = self.specs.evr(name)[0]
        if evr is None:
            return name, "orphan"
        if P.evr_compare(tuple(evr), self.repos[arch].latest[source]) > 0 or name in getattr(self, "unfinished", ()):
            return name, "fresh"
        return name, "stale"

    def additions(self, done=()):
        if not self.add:
            return []
        extra = set()
        for ch in self.changes:
            for source in ch.consumers:
                name, state = self.state(source, ch.arch)
                if state == "fresh" and name not in self.chain and name not in done:
                    extra.add(name)
        return sorted(extra)

    def order(self, graph):
        for ch in self.changes:
            for source in ch.consumers:
                name = self.spec_for(source)
                if name in graph and ch.provider in graph and not reaches(graph, ch.provider, name):
                    graph[name].add(ch.provider)

    def order_buildroots(self, planner, graph, blocked, soft=()):
        try:
            from . import buildroots as B
        except ImportError:
            import buildroots as B
        if self.buildroots is None:
            self.buildroots = B.Buildroots(self, planner)
        self.graph = graph
        return self.buildroots.order(graph, blocked, soft)

    def problems(self, layers, selected=()):
        where = {}
        for i, layer in enumerate(layers):
            for node in layer:
                if not node.endswith(P.BOOT):
                    where[node] = i
        rows = {}
        for ch in self.changes:
            if ch.provider not in where and not ch.built:
                continue
            got = defaultdict(set)
            for source in ch.consumers:
                name, state = self.state(source, ch.arch)
                if state == "orphan":
                    got["orphan"].add(source)
                elif name in where:
                    if state == "stale":
                        got["stale"].add(name)
                    elif not ch.built and where[name] <= where[ch.provider]:
                        got["early"].add(name)
                elif state == "stale":
                    got["stale" if name in selected else "missing_stale"].add(name)
                else:
                    got["missing"].add(name)
            if got:
                key = (ch.provider, ch.cap, ch.new, tuple((k, tuple(sorted(v))) for k, v in sorted(got.items())))
                rows.setdefault(key, []).append(ch.arch)
        titles = {"missing": "not in the chain", "missing_stale": "not in the chain and need a Release bump",
                  "stale": "selected for the chain but without a Release bump", "early": "in the chain but cannot be built after the provider (the provider depends on it, or it pins the older version)",
                  "orphan": "no usable spec in the tree"}
        lines = []
        for (provider, cap, new, got), arches in rows.items():
            lines.append("%s removes %s (now %s) on %s" % (provider, cap, new, ", ".join(arches)))
            for kind, names in got:
                lines.append("    %s: %s" % (titles[kind], ", ".join(names)))
        return lines

    def verify(self, layers, selected=()):
        lines = self.problems(layers, set(selected))
        if lines:
            raise P.HardStop("bumped packages remove sonames that published packages still link against. "
                             "rebuild every consumer after its provider in the same chain, with a Release bump:\n  "
                             + "\n  ".join(lines))
        if self.buildroots is not None:
            lines = self.buildroots.problems(layers, self.graph)
            if lines:
                raise P.HardStop("buildroots of the chain would install packages that still link a removed soname, "
                                 "so those builds would link the old library. rebuild the stale package first, "
                                 "or keep it out of that buildroot:\n  " + "\n  ".join(lines))

    def unknown(self):
        seen = {}
        for name in sorted(getattr(self, "chain", ())):
            for (arch, cap), (state, _new, why) in sorted(self.judged.get(name, {}).items()):
                if state == UNKNOWN:
                    seen.setdefault("%s: soname unknown for %s (%s)" % (name, cap, why), None)
        return list(seen)

    def handled(self):
        out = {}
        for ch in self.changes:
            out.setdefault("%s: %s becomes %s (%s), consumers %s" % (ch.provider, ch.cap, ch.new, ch.why, ", ".join(ch.consumers)), None)
        return list(out)
