import hashlib
import pickle
import re
import stat
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations
from pathlib import Path

try:
    from . import buildroots as B
    from . import planner as P
    from . import sonames as SN
except ImportError:
    import buildroots as B
    import planner as P
    import sonames as SN

CHECKS = (
    ("downgrade", "Side tag builds older than stable"),
    ("bootstrap", "Bootstrap builds without a full build"),
    ("soname", "Packages that still require a removed soname"),
    ("requires", "Unresolvable requires"),
    ("files", "File conflicts"),
    ("subpackage", "Missing subpackages"),
)
_FILELISTS = "{http://linux.duke.edu/metadata/filelists}"
_BUILD_ID = "/usr/lib/.build-id/"
_BOOT_ARGS = re.compile(r"--define[ =]['\"]?(?:with_)?bootstrap[ =]1|--with[ =]['\"]?bootstrap\b")
_LIBRARY = re.compile(r"^([^/\s()]+\.so(?:\.[^/\s()]+)?)\([^()]*\)(\(64bit\))?(?:\([^()]+\))?$")
_MAGIC = b"\x8e\xad\xe8\x01"


def library(cap):
    if P.is_soname(cap):
        return P.soname_base(cap)
    found = _LIBRARY.match(cap)
    return "%s()%s" % (found[1], found[2] or "") if found and ".debug(" not in cap else None


def evr_text(evr):
    epoch, version, release = (str(part) for part in evr)
    text = version + ("-" + release if release else "")
    return text if epoch in ("0", "") else epoch + ":" + text


def dep_text(dep):
    name, op, want = dep
    return "%s %s %s" % (name, op, evr_text(want)) if op and want else name


def overlap(have_op, have, op, want):
    if not op or not have_op or have is None or want is None:
        return True
    if have_op in ("=", "=="):
        return P.op_holds(P.evr_compare(have, want), op)
    if op in ("=", "=="):
        return P.op_holds(P.evr_compare(want, have), have_op)
    order = P.evr_compare(have, want)
    if have_op[0] == op[0]:
        return True
    if order == 0:
        return "=" in have_op and "=" in op
    return (order > 0) == (have_op[0] == "<")


class Package:
    __slots__ = ("name", "arch", "evr", "build", "source", "id", "url", "span", "provides", "requires",
                 "conflicts", "obsoletes", "files", "side")

    def __init__(self, record, url="", side=False):
        self.name, self.arch, self.evr = record["name"], record["arch"], tuple(record["evr"])
        self.build = tuple(record["build"])
        self.source = self.build[0]
        self.id = record["id"] or "%s-%s.%s" % (self.name, evr_text(self.evr), self.arch)
        self.url = url.rstrip("/") + "/" + record["href"] if record["href"] else ""
        self.span = record["span"]
        self.provides, self.requires = record["provides"], record["requires"]
        self.conflicts, self.obsoletes = record["conflicts"], record["obsoletes"]
        self.files = record["files"]
        self.side = side

    @property
    def label(self):
        return "%s-%s" % (self.name, evr_text(self.evr))


class Build:
    def __init__(self, key, evr, packages):
        self.key, self.evr, self.packages = key, evr, packages
        self.source = key[0]

    @property
    def label(self):
        return "%s-%s" % (self.source, evr_text(self.evr))


def builds_of(repo, packages):
    epochs = SN.build_epochs(repo)
    grouped = defaultdict(list)
    for pkg in packages:
        grouped[pkg.build].append(pkg)
    out = defaultdict(list)
    for key, items in grouped.items():
        out[key[0]].append(Build(key, (str(epochs.get(key, "0")), key[1], key[2]), items))
    return out


def top(builds):
    best = None
    for build in builds:
        if best is None or P.evr_compare(build.evr, best.evr) > 0:
            best = build
    return best


def _family(arch):
    return "compat" if arch in ("i386", "i486", "i586", "i686", "armv7hl", "ppc") else "native"


def newest_binaries(packages):
    kept = {}
    for pkg in packages:
        slot = (pkg.name, _family(pkg.arch))
        old = kept.get(slot)
        if old is None or P.evr_compare(pkg.evr, old.evr) > 0:
            kept[slot] = pkg
    return list(kept.values())


class Finding:
    def __init__(self, check, arch, package, capability, reason, cause="", paths=(), old=False, group=None):
        self.check, self.arches, self.package = check, [arch], package
        self.capability, self.reason, self.cause = capability, reason, cause
        self.paths, self.old = list(paths), old
        self.group = group or (check, package, capability, reason, cause, tuple(paths), old)
        self.job = None

    def to_json(self):
        data = {"check": self.check, "arches": self.arches, "package": self.package,
                "capability": self.capability, "reason": self.reason, "cause": self.cause}
        if self.paths:
            data["paths"] = self.paths
        return data


class Index:
    def __init__(self, packages, wanted_files=()):
        self.packages = packages
        self.gives = defaultdict(list)
        self.names = defaultdict(list)
        self.obsoletes = defaultdict(list)
        self._hits = {}
        self._trees = {}
        self._ok = {}
        self.keys = {id(pkg): number for number, pkg in enumerate(packages)}
        for key, pkg in enumerate(packages):
            self.names[pkg.name].append(pkg)
            own = False
            for name, op, have in pkg.provides:
                self.gives[name].append((op, have, key))
                own = own or name == pkg.name
            if not own:
                self.gives[pkg.name].append(("=", pkg.evr, key))
            for path, _kind in pkg.files:
                if path in wanted_files:
                    self.gives[path].append((None, None, key))
            for name, op, want in pkg.obsoletes:
                self.obsoletes[name].append((op, want, key))

    def providers(self, dep):
        hit = self._hits.get(dep)
        if hit is None:
            name, op, want = dep
            if name.startswith("rpmlib("):
                hit = frozenset((-1,))
            else:
                hit = frozenset(key for have_op, have, key in self.gives.get(name, ())
                                if overlap(have_op, have, op, want))
            self._hits[dep] = hit
        return hit

    def tree(self, text):
        node = self._trees.get(text)
        if node is None:
            node = self._trees[text] = P.parse_rich(text)
        return node

    def _atom(self, text):
        return bool(self.providers(P.split_atom(text)))

    def members(self, node):
        if node[0] == "atom":
            return self.providers(P.split_atom(node[1]))
        kids, ops = B._children(node), node[2]
        if not kids:
            return frozenset()
        if not ops:
            return self.members(kids[0])
        found = self.members(kids[0])
        for kid in kids[1:]:
            if ops[0] == "without":
                found = found - self.members(kid)
            elif ops[0] == "with":
                found = found & self.members(kid)
            else:
                found = found | self.members(kid)
        return found

    def holds(self, node):
        if node[0] == "atom":
            return self._atom(node[1])
        kids, ops = B._children(node), node[2]
        if ops and ops[0] in ("with", "without"):
            return bool(self.members(node))
        if not any(self._joint(kid) for kid in kids):
            return B.holds(node, self._atom)
        if ops and ops[0] == "or":
            return any(self.holds(kid) for kid in kids)
        if ops and ops[0] in ("if", "unless") and len(kids) > 1:
            if self.holds(kids[1]) == (ops[0] == "if"):
                return self.holds(kids[0])
            return self.holds(kids[2]) if len(kids) > 2 else True
        return all(self.holds(kid) for kid in kids)

    def _joint(self, node):
        return node[0] != "atom" and (any(op in ("with", "without") for op in node[2])
                                      or any(self._joint(kid) for kid in B._children(node)))

    def ok(self, dep):
        hit = self._ok.get(dep)
        if hit is None:
            name = dep[0]
            hit = self.holds(self.tree(name)) if name.startswith("(") else bool(self.providers(dep))
            self._ok[dep] = hit
        return hit

    def atoms(self, dep):
        if not dep[0].startswith("("):
            return [dep]
        return [P.split_atom(text) for text in _atom_texts(self.tree(dep[0]))]

    def broken(self):
        out = []
        for pkg in self.packages:
            for dep in pkg.requires:
                if not dep[0].startswith("rpmlib(") and not self.ok(dep):
                    out.append((pkg, dep))
        return out

    def obsoleting(self, pkg):
        return [self.packages[key] for op, want, key in self.obsoletes.get(pkg.name, ())
                if overlap("=", pkg.evr, op, want) and self.packages[key].name != pkg.name]

    def excludes(self, a, b):
        for one, other in ((a, b), (b, a)):
            if other in self.obsoleting(one):
                return True
            for dep in one.conflicts:
                if dep[0].startswith("("):
                    node = self.tree(dep[0])
                    if B.fires(node, lambda text: self.keys[id(other)] in self.providers(P.split_atom(text))):
                        return True
                elif self.keys[id(other)] in self.providers(dep):
                    return True
        return False


def _atom_texts(node):
    if node[0] == "atom":
        return [node[1]]
    return [text for kid in B._children(node) for text in _atom_texts(kid)]


def parse_filelists(stream, keep, paths=None):
    out = {}
    for _event, element in ET.iterparse(stream, events=("end",)):
        if element.tag != _FILELISTS + "package":
            continue
        ident = element.get("pkgid")
        if ident in keep:
            files = []
            for item in element:
                if item.tag == _FILELISTS + "file" and item.text and (paths is None or item.text in paths):
                    files.append((item.text, item.get("type") or ""))
            out[ident] = files
        element.clear()
    return out


def file_facts(header):
    rpm = P.rpm
    names = header[rpm.RPMTAG_FILENAMES] or []
    count = len(names)

    def column(tag, empty):
        values = header[tag]
        return list(values) if values is not None and len(values) == count else [empty] * count

    algo = header[rpm.RPMTAG_FILEDIGESTALGO] or 1
    facts = {}
    for row in zip(names, column(rpm.RPMTAG_FILEMODES, 0), column(rpm.RPMTAG_FILEFLAGS, 0),
                   column(rpm.RPMTAG_FILEDIGESTS, ""), column(rpm.RPMTAG_FILELINKTOS, ""),
                   column(rpm.RPMTAG_FILECOLORS, 0), column(rpm.RPMTAG_FILESIZES, 0)):
        path, mode, flags, digest, link, color, size = row
        facts[path] = (mode, flags, "%s:%s" % (algo, digest) if digest else "", link, color, size)
    return facts


def _fetch_range(url, start, end):
    if url.startswith("file://"):
        with open(urllib.request.url2pathname(url[7:]), "rb") as handle:
            handle.seek(start)
            return handle.read(end - start)
    request = urllib.request.Request(url, headers={"User-Agent": "orbscli-planner",
                                                  "Range": "bytes=%d-%d" % (start, end - 1)})
    with urllib.request.urlopen(request, timeout=120) as response:
        if response.status == 206:
            return response.read()
        return response.read(end)[start:end]


class Headers:
    def __init__(self, cache_dir, refresh=False):
        self.cache = Path(cache_dir) / "filefacts"
        self.cache.mkdir(parents=True, exist_ok=True)
        self.refresh = refresh

    def __call__(self, pkg):
        stored = self.cache / (hashlib.sha256(pkg.id.encode()).hexdigest()[:32] + ".pickle")
        if stored.is_file() and not self.refresh:
            try:
                with open(stored, "rb") as handle:
                    return pickle.load(handle)
            except Exception:
                stored.unlink(missing_ok=True)
        start, end = pkg.span
        if not pkg.url or end <= start:
            raise P.PlanError("no header location for " + pkg.label)
        blob = b""
        for attempt in range(3):
            try:
                blob = _fetch_range(pkg.url, start, end)
                break
            except OSError as exc:
                if attempt == 2:
                    raise P.PlanError("cannot read the header of %s: %s" % (pkg.label, exc))
        if blob[:4] != _MAGIC:
            raise P.PlanError("unexpected header data for " + pkg.label)
        facts = file_facts(P.rpm.hdr(blob[8:]))
        temp = stored.with_suffix(".%d.tmp" % id(pkg))
        with open(temp, "wb") as handle:
            pickle.dump(facts, handle, protocol=5)
        temp.replace(stored)
        return facts


_KINDS = {stat.S_IFREG: "file", stat.S_IFDIR: "directory", stat.S_IFLNK: "symlink"}


def clash(a, b):
    mode_a, flags_a, digest_a, link_a, color_a, size_a = a
    mode_b, flags_b, digest_b, link_b, color_b, size_b = b
    if flags_a & 64 or flags_b & 64:
        return ""
    kind_a, kind_b = stat.S_IFMT(mode_a), stat.S_IFMT(mode_b)
    if kind_a != kind_b:
        return "%s and %s" % (_KINDS.get(kind_a, "special file"), _KINDS.get(kind_b, "special file"))
    if kind_a == stat.S_IFDIR:
        return ""
    if kind_a == stat.S_IFLNK:
        return "" if link_a == link_b else "different symlink targets"
    if kind_a != stat.S_IFREG:
        return ""
    if digest_a and digest_b and digest_a.split(":")[0] == digest_b.split(":")[0]:
        same = digest_a == digest_b
    else:
        same = size_a == size_b
    if same or (color_a and color_b and color_a != color_b):
        return ""
    return "different content"


def _clash_kind(kind_a, kind_b):
    if kind_a == kind_b or "ghost" in (kind_a, kind_b):
        return ""
    return "%s and %s" % ("directory" if kind_a == "dir" else "file", "directory" if kind_b == "dir" else "file")


class Merge:
    def __init__(self, arch, stable, side, stable_url="", side_url=""):
        self.arch = arch
        self.stable_repo, self.side_repo = stable, side
        self.stable_url, self.side_url = stable_url, side_url
        self.findings = []
        before = [Package(r, stable_url) for r in stable.records if not B._skip(r["name"])]
        after = [Package(r, side_url, True) for r in side.records if not B._skip(r["name"])]
        self.old_builds = builds_of(stable, before)
        self.new_builds = {source: top(items) for source, items in builds_of(side, after).items()}
        self.before = newest_binaries(before)
        self.applied = {}
        self.previous = {}
        self.replaced = {}
        for source, new in sorted(self.new_builds.items()):
            old = top(self.old_builds.get(source, ()))
            if old is not None:
                order = P.evr_compare(new.evr, old.evr)
                if order < 0:
                    self.add("downgrade", new.label, evr_text(new.evr),
                             "older than %s in stable" % old.label, new.label)
                    continue
                if order == 0 and {p.id for p in new.packages} == {p.id for p in old.packages}:
                    continue
                self.previous[source] = old
            self.applied[source] = new
        fresh = {}
        for new in self.applied.values():
            for pkg in new.packages:
                fresh[(pkg.name, _family(pkg.arch))] = pkg
        kept = []
        for pkg in self.before:
            rival = fresh.get((pkg.name, _family(pkg.arch)))
            if rival is not None and P.evr_compare(rival.evr, pkg.evr) < 0:
                by = self.applied[rival.source].label
                self.add("downgrade", rival.label, evr_text(rival.evr), "older than %s in stable%s" % (
                    pkg.label, "" if by == rival.label else " (built by %s)" % by), by)
            if pkg.source in self.applied:
                self.replaced[pkg.id] = self.applied[pkg.source]
            elif rival is not None:
                self.replaced[pkg.id] = self.applied[rival.source]
            else:
                kept.append(pkg)
        self.after = kept + [pkg for new in self.applied.values() for pkg in new.packages]
        self.wanted = set()
        for pkg in (*self.before, *self.after):
            for dep in (*pkg.requires, *pkg.conflicts):
                if dep[0].startswith("/"):
                    self.wanted.add(dep[0])
                elif dep[0].startswith("(") and "/" in dep[0]:
                    self.wanted.update(a for a in B.atoms(P.parse_rich(dep[0])) if a.startswith("/"))

    def add(self, *args, **kw):
        self.findings.append(Finding(args[0], self.arch, *args[1:], **kw))

    def attach(self, side_files, stable_files):
        for pkg in (*self.before, *self.after):
            files = (side_files if pkg.side else stable_files).get(pkg.id)
            if files is not None:
                pkg.files = files
        self.old_index = Index(self.before, self.wanted)
        self.index = Index(self.after, self.wanted)

    def side_paths(self, side_files):
        paths = set(self.wanted)
        for new in self.applied.values():
            for pkg in new.packages:
                paths.update(path for path, kind in side_files.get(pkg.id, ()) if not path.startswith(_BUILD_ID))
        return paths

    def run(self, facts, jobs=8, boots=None):
        self.check_requires()
        self.check_subpackages()
        self.check_files(facts, jobs)
        for source, (reason, missing) in sorted((boots or {}).items()):
            new = self.new_builds.get(source)
            if new is not None:
                found = re.match(r"job (\d+) (.*)", reason)
                self.add("bootstrap", new.label, ", ".join(missing) or "full build", reason, new.label,
                         group=("bootstrap", new.label, found[2] if found else reason))
                if found:
                    self.findings[-1].job = ([found[1]], found[2])
        return self.findings

    def _replacements(self):
        self.stable_repo.base = True
        both = P.merge_repos([self.stable_repo, self.side_repo])
        return SN.Published(both).replaced

    def _causes(self, dep):
        causes, gone = {}, []
        for atom in self.old_index.atoms(dep):
            for key in sorted(self.old_index.providers(atom)):
                if key < 0:
                    continue
                pkg = self.old_index.packages[key]
                by = self.replaced.get(pkg.id)
                if by is not None:
                    causes[by.label] = by
                    gone.append(pkg)
        return list(causes.values()), gone

    def check_requires(self):
        old_broken = set()
        for pkg, dep in self.old_index.broken():
            old_broken.add((pkg.name, dep))
            old_broken.add((pkg.source, dep))
        replaced = None
        stale = defaultdict(set)
        for pkg, dep in self.index.broken():
            text = dep_text(dep)
            if (pkg.name, dep) in old_broken or (pkg.side and (pkg.source, dep) in old_broken):
                self.add("requires", pkg.label, text, "already unresolvable in stable", old=True)
                continue
            causes, gone = self._causes(dep) if self.old_index.ok(dep) else ([], [])
            cap = None
            if causes:
                failing = [a[0] for a in self.index.atoms(dep) if not self.index.providers(a)]
                cap = library(failing[0]) if len(failing) == 1 else None
            if cap:
                if not self.index.providers((cap, None, None)) and self.old_index.providers((cap, None, None)):
                    stale[(causes[0].label, cap)].add(pkg.source)
                    continue
            if causes:
                first = gone[0]
                now = sorted({evr_text(have) for atom in self.index.atoms(dep)
                              for _op, have, _key in self.index.gives.get(atom[0], ()) if have})
                reason = "%s no longer provides it (was in %s)" % (", ".join(c.label for c in causes), first.label)
                if now and not dep[0].startswith("("):
                    reason = "%s changed it, now %s" % (", ".join(c.label for c in causes), ", ".join(now[:3]))
                self.add("requires", pkg.label, text, reason, causes[0].label)
            elif pkg.side:
                self.add("requires", pkg.label, text, "new requirement that nothing provides",
                         self.applied[pkg.source].label)
            else:
                fresh = sorted({self.applied[self.after[key].source].label for atom in self.index.atoms(dep)
                                for key in self.index.providers(atom) if key >= 0 and self.after[key].side})
                self.add("requires", pkg.label, text, "its condition now holds%s" % (
                    " because of " + ", ".join(fresh) if fresh else " after the merge"), fresh[0] if fresh else "")
        for (cause, cap), users in sorted(stale.items()):
            if replaced is None:
                replaced = self._replacements()
            source = next(s for s, b in self.applied.items() if b.label == cause)
            new = replaced.get(source, {}).get(cap)
            if not new and not P.is_soname(cap):
                shape = re.sub(r"\d+(?:\.\d+)*", "#", cap)
                had = {name for b in self.old_builds.get(source, ()) for q in b.packages for name, _o, _h in q.provides}
                alike = sorted(name for q in self.applied[source].packages for name, _o, _h in q.provides
                               if name not in had and library(name) == name and re.sub(r"\d+(?:\.\d+)*", "#", name) == shape)
                new = alike[-1] if alike else None
            reason = "%s removed it%s" % (cause, ", now " + new if new else "")
            self.add("soname", ", ".join(sorted(users)), cap, reason, cause)

    def check_subpackages(self):
        for source, old in sorted(self.previous.items()):
            new = self.applied[source]
            for pkg in sorted(old.packages, key=lambda p: p.name):
                if pkg.name in self.index.names or self.index.gives.get(pkg.name) or self.index.obsoleting(pkg):
                    continue
                self.add("subpackage", pkg.label, pkg.name,
                         "%s no longer builds it and nothing obsoletes or provides it" % new.label, new.label)

    def _overlaps(self, index, focus):
        owners = defaultdict(list)
        for pkg in index.packages:
            for path, kind in pkg.files:
                if path in focus and kind != "ghost":
                    owners[path].append((pkg, kind))
        pairs = defaultdict(list)
        for path, items in owners.items():
            if len(items) < 2 or all(kind == "dir" for _pkg, kind in items):
                continue
            for (a, kind_a), (b, kind_b) in combinations(sorted(items, key=lambda i: (i[0].name, i[0].arch)), 2):
                if a.name == b.name or kind_a == kind_b == "dir":
                    continue
                pairs[(index.keys[id(a)], index.keys[id(b)])].append((path, kind_a, kind_b))
        return {key: rows for key, rows in pairs.items()
                if not index.excludes(index.packages[key[0]], index.packages[key[1]])}

    def check_files(self, facts, jobs=8):
        focus = {path for pkg in self.after if pkg.side for path, kind in pkg.files
                 if kind != "ghost" and not path.startswith(_BUILD_ID)}
        pairs = {key: rows for key, rows in self._overlaps(self.index, focus).items()
                 if self.after[key[0]].side or self.after[key[1]].side}
        if not pairs:
            return
        names = {(self.after[a].name, self.after[b].name) for a, b in pairs}
        shared = {path for rows in pairs.values() for path, _x, _y in rows}
        earlier = {}
        for (a, b), rows in self._overlaps(self.old_index, shared).items():
            if (self.before[a].name, self.before[b].name) in names:
                earlier[(a, b)] = rows
        need = {}
        for table, packages in ((pairs, self.after), (earlier, self.before)):
            for (a, b), rows in table.items():
                if any(x == y for _p, x, y in rows):
                    need[packages[a].id], need[packages[b].id] = packages[a], packages[b]
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
            known = dict(zip(need, pool.map(facts, need.values())))

        def judge(a, b, rows):
            out = {}
            for path, x, y in rows:
                if x != y:
                    out[path] = _clash_kind(x, y)
                    continue
                left, right = known[a.id].get(path), known[b.id].get(path)
                why = clash(left, right) if left and right else ""
                if why:
                    out[path] = why
            return out

        prior = {}
        for (a, b), rows in earlier.items():
            prior[(self.before[a].name, self.before[b].name)] = judge(self.before[a], self.before[b], rows)
        for (a, b), rows in sorted(pairs.items()):
            left, right = self.after[a], self.after[b]
            found = judge(left, right, rows)
            was = prior.get((left.name, right.name), {})
            lead, other = (left, right) if left.side else (right, left)
            cause = self.applied[lead.source].label
            for old in (False, True):
                paths = sorted(path for path in found if (path in was) == old)
                if not paths:
                    continue
                kinds = ", ".join(sorted({found[path] for path in paths}))
                reason = "conflicts with %s on %d path%s (%s)" % (other.label, len(paths),
                                                                 "" if len(paths) == 1 else "s", kinds)
                self.add("files", lead.label, other.name, reason, cause, paths, old)


def load_merge(arch, stable_url, side_url, cache_dir, refresh=False, loaded=None):
    if loaded is None:
        loaded = load_pair(stable_url, side_url, cache_dir, refresh)
    merge = Merge(arch, loaded[0], loaded[1], stable_url, side_url)
    side_ids = {p.id for p in merge.after if p.side}
    side_files = {}
    if side_ids:
        href, _sum = P.repo_data(side_url, "filelists")
        side_files = P.read_repo_data(side_url, href, lambda s: parse_filelists(s, side_ids))
        if side_ids - set(side_files):
            raise P.PlanError("filelists of %s do not match its primary metadata, run again" % side_url)
    stable_ids = {p.id for p in merge.before}
    paths = merge.side_paths(side_files)
    stable_files = {}
    if stable_ids:
        href, _sum = P.repo_data(stable_url, "filelists")
        stable_files = P.read_repo_data(stable_url, href, lambda s: parse_filelists(s, stable_ids, paths))
        if stable_ids - set(stable_files):
            raise P.PlanError("filelists of %s do not match its primary metadata, run again" % stable_url)
    merge.attach(side_files, stable_files)
    return merge


def load_pair(stable_url, side_url, cache_dir, refresh=False):
    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(lambda url: P.load_repo(url, cache_dir, refresh, records=True), (stable_url, side_url)))


def latest_runs(runs):
    return max(runs, key=lambda run: (run.get("done") or run["created"], run["job"])) if runs else None


def full_only(planner, spec, arch, build):
    if spec.error or spec.evr is None or arch not in spec.arches:
        return []
    full = {row["name"]: tuple(row["evr"]) for row in planner._boot_records(spec, (), arch)}
    have = {pkg.name: pkg.evr for pkg in build.packages}
    common = [name for name in full if name in have]
    if not common or any(P.evr_compare(full[name], have[name]) for name in common):
        return []
    boot = {row["name"] for row in planner._boot_records(spec, P.worker_bootstrap_args(), arch)}
    if not boot:
        return []
    return sorted(set(full) - boot - set(have))


def bootstrap_leftovers(merge, runs_of=None, confirm=None, forms=None, jobs=8):
    def one(item):
        source, build = item
        missing = forms(source, merge.arch, build) if forms else []
        run = latest_runs(runs_of(source, merge.arch)) if runs_of else None
        marked = bool(run is not None and run["bootstrap"] and (confirm(run, build) if confirm else True))
        return source, missing, run, marked

    out = {}
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        rows = list(pool.map(one, sorted(merge.new_builds.items())))
    for source, missing, run, marked in rows:
        detail = ", lacks %s that only the full build makes" % ", ".join(missing) if missing else ""
        if marked:
            out[source] = ("job %s in chain %s was a bootstrap build and no full build finished%s"
                           % (run["job"], run["plan"], detail), missing)
        elif missing:
            out[source] = ("published in its bootstrap form" + detail, missing)
    return out


def built_as_bootstrap(fetch, run, build):
    attempts = fetch("/api/builds/jobs/%s/attempts" % run["job"])
    done = [a for a in attempts or () if a.get("status") == "success"]
    if not done:
        return True
    attempt = max(done, key=lambda a: a["id"])["id"]
    made = fetch("/api/builds/attempts/%s/artifacts" % attempt) or []
    sources = {a.get("filename") for a in made if str(a.get("filename", "")).endswith(".src.rpm")}
    if sources and "%s-%s-%s.src.rpm" % build.key not in sources:
        return False
    listing = fetch("/api/logs/attempts/%s/files" % attempt) or {}
    names = [f.get("name", "") for f in listing.get("files", ())]
    logs = [n for n in names if n.endswith("mock_output.log")]
    logs.sort(key=lambda n: not n.startswith("rebuild/"))
    for name in logs[:1]:
        text = fetch("/api/logs/attempts/%s/files/%s" % (attempt, name))
        if isinstance(text, str) and "args:" in text:
            return any(_BOOT_ARGS.search(line) for line in text.splitlines() if "args:" in line)
    return True


def combine(findings):
    rows = {}
    for item in findings:
        seen = rows.get(item.group)
        if seen is None:
            rows[item.group] = item
        else:
            seen.arches.extend(a for a in item.arches if a not in seen.arches)
            if seen.job and item.job:
                seen.job[0].extend(item.job[0])
                seen.reason = "jobs %s %s" % (", ".join(seen.job[0]), seen.job[1].replace(
                    "was a bootstrap build", "were bootstrap builds", 1))
    order = {check: number for number, (check, _title) in enumerate(CHECKS)}
    return sorted(rows.values(), key=lambda f: (order[f.check], f.cause, f.package, f.capability))


def report(side_tag, base, rows, counts, notes=(), show_old=False):
    new = [f for f in rows if not f.old]
    old = [f for f in rows if f.old]
    lines = ["Side tag %s merged into %s" % (side_tag, base)]
    for arch, (builds, packages) in counts.items():
        lines.append("  %s: %d side tag builds applied, %d packages after the merge" % (arch, builds, packages))

    def section(items):
        for check, title in CHECKS:
            chosen = [f for f in items if f.check == check]
            if not chosen:
                continue
            lines.extend(("", "%s (%d)" % (title, len(chosen))))
            for f in chosen:
                if check == "soname":
                    lines.append("  [%s] %s: %s" % (",".join(f.arches), f.capability, f.reason))
                    lines.append("      still required by %s" % f.package)
                    continue
                subject = f.package if check in ("downgrade", "files", "subpackage", "bootstrap") \
                    else "%s requires %s" % (f.package, f.capability)
                lines.append("  [%s] %s: %s" % (",".join(f.arches), subject, f.reason))
                lines.extend("      " + path for path in f.paths[:5])
                if len(f.paths) > 5:
                    lines.append("      and %d more" % (len(f.paths) - 5))

    section(new)
    lines.append("")
    lines.extend("warning: " + note for note in notes)
    if old:
        lines.append("warning: %d problems were already present in %s%s" % (
            len(old), base, "" if show_old else " (--preexisting lists them)"))
        if show_old:
            section(old)
            lines.append("")
    if new:
        tally = ", ".join("%s %d" % (check, sum(f.check == check for f in new))
                          for check, _title in CHECKS if any(f.check == check for f in new))
        lines.append("FAILED: %d problems (%s)" % (len(new), tally))
    else:
        lines.append("OK: no problems found")
    return "\n".join(lines)


def report_json(release, side_tag, base, rows, counts, notes=()):
    new = [f for f in rows if not f.old]
    return {"release": release, "side_tag": side_tag, "base": base, "ok": not new,
            "arches": {arch: {"builds": b, "packages": p} for arch, (b, p) in counts.items()},
            "counts": {check: sum(f.check == check for f in new) for check, _title in CHECKS},
            "problems": [f.to_json() for f in new],
            "preexisting": [f.to_json() for f in rows if f.old],
            "warnings": list(notes)}
