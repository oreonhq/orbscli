import re
from collections import defaultdict, deque
from pathlib import Path

try:
    from . import planner as P
except ImportError:
    import planner as P

_WEAK_FMT = ("%{NAME}\x1f[%{RECOMMENDNAME}\x1c%{RECOMMENDFLAGS:depflags}\x1c%{RECOMMENDVERSION}\x1d]"
             "\x1f[%{SUPPLEMENTNAME}\x1c%{SUPPLEMENTFLAGS:depflags}\x1c%{SUPPLEMENTVERSION}\x1d]\x1e")
_AUTO = re.compile(r"\.so(?:\.|\()|^(?:pkgconfig|cmake|perl|python[\d.]*dist|rubygem|mvn|osgi|golang|crate|typelib|application|metainfo|mimehandler|config)\(|^python\(abi\)|^rtld\(|^/")
_DEVEL = re.compile(r"(?:-devel|-dev|-headers)$|^pkgconfig\(|^cmake\(")


def _skip(binary):
    return binary.endswith(("-debuginfo", "-debugsource"))


def _bare(name):
    return P._ISA.sub("", name or "")


def _dep(name, op, version):
    return (name, op or None, P.evr_tuple(version) if op and version else None)


def _rows(text):
    out = []
    for item in text.split("\x1d"):
        parts = item.strip("\n").split("\x1c")
        if len(parts) == 3 and parts[0]:
            out.append(_dep(parts[0], parts[1].strip(), parts[2].strip()))
    return out


def _children(node):
    return [P._flatten(item) for item in node[1] if item]


def holds(node, test):
    if node[0] == "atom":
        return test(node[1])
    kids, ops = _children(node), node[2]
    if not kids:
        return False
    if not ops:
        return holds(kids[0], test)
    op = ops[0]
    if op == "or":
        return any(holds(k, test) for k in kids)
    if op in ("if", "unless") and len(kids) > 1:
        cond = holds(kids[1], test) == (op == "if")
        if cond:
            return holds(kids[0], test)
        return holds(kids[2], test) if len(kids) > 2 else True
    if op == "without":
        return holds(kids[0], test)
    return all(holds(k, test) for k in kids)


def fires(node, test):
    if node[0] == "atom":
        return test(node[1])
    kids, ops = _children(node), node[2]
    if kids and ops and ops[0] in ("if", "unless") and len(kids) > 1:
        cond = holds(kids[1], test) == (ops[0] == "if")
        if cond:
            return fires(kids[0], test)
        return fires(kids[2], test) if len(kids) > 2 else False
    return holds(node, test)


def wanted(node, test):
    if node[0] == "atom":
        return [node[1]]
    kids, ops = _children(node), node[2]
    if not kids:
        return []
    if not ops:
        return wanted(kids[0], test)
    op = ops[0]
    if op == "or":
        if any(holds(k, test) for k in kids):
            return []
        return [("or", [a for k in kids for a in wanted(k, test)])]
    if op in ("if", "unless") and len(kids) > 1:
        cond = holds(kids[1], test) == (op == "if")
        if cond:
            return wanted(kids[0], test)
        return wanted(kids[2], test) if len(kids) > 2 else []
    if op in ("with", "without"):
        return wanted(kids[0], test)
    return [a for k in kids for a in wanted(k, test)]


def atoms(node):
    if node[0] == "atom":
        return [P.split_atom(node[1])[0]]
    return [a for k in _children(node) for a in atoms(k)]


class Pkg:
    __slots__ = ("name", "source", "evr", "needs", "weak", "supp", "links", "gives", "edges", "rich", "soft")

    def __init__(self, name, source, evr, needs=(), weak=(), supp=(), links=(), gives=()):
        self.name, self.source, self.evr = name, source, evr
        self.needs, self.weak, self.supp = list(needs), list(weak), list(supp)
        self.links, self.gives = set(links), set(gives)
        self.edges, self.rich, self.soft = [], [], []


class World:
    def __init__(self, repo, latest):
        self.repo = repo
        self.pkgs = {}
        self.by_source = defaultdict(list)
        owners = getattr(repo, "owners", {})
        linked = {(b, tuple(e)): (g, u) for _k, b, e, g, u in getattr(repo, "linked", ())}
        recs, supps = getattr(repo, "recommends", {}), getattr(repo, "supplements", {})
        for (binary, evr), (source, ver, rel) in owners.items():
            top = latest.get(source)
            if _skip(binary) or top is None or top[1:] != (ver, rel):
                continue
            key = (binary, evr)
            gives, links = linked.get((binary, tuple(evr)), ((), ()))
            needs = [d for d in repo.requires_evr.get(key, ()) if not d[0].startswith("rpmlib(")]
            pkg = Pkg(binary, source, tuple(evr), needs, recs.get(key, ()), supps.get(key, ()), links, gives)
            self.pkgs[binary] = pkg
            self.by_source[source].append(binary)
        self.original = dict(self.pkgs)
        self.extra = defaultdict(list)
        self._prov = {}
        self._rich = {}
        self.supplemented = defaultdict(list)
        for pkg in self.pkgs.values():
            self.index(pkg)

    def tree(self, text):
        node = self._rich.get(text)
        if node is None:
            node = self._rich[text] = P.parse_rich(text)
        return node

    def providers(self, name, op=None, want=None):
        key = (name, op, want)
        hit = self._prov.get(key)
        if hit is not None:
            return hit
        found = []
        for k in P.provide_keys(name):
            for entry in self.repo.provides.get(k, ()):
                pkg = self.pkgs.get(entry[2])
                if pkg is None or pkg.name in found:
                    continue
                if op and not P.provide_holds(entry, op, want):
                    continue
                found.append(pkg.name)
            for binary in self.extra.get(k, ()):
                if binary not in found:
                    found.append(binary)
            if found:
                break
        if not found and op:
            found = list(self.providers(name))
        bare = _bare(name)
        found.sort(key=lambda b: (b != bare, len(b), b))
        self._prov[key] = tuple(found)
        return self._prov[key]

    def add(self, pkg, gives=()):
        self.pkgs[pkg.name] = pkg
        self.by_source[pkg.source].append(pkg.name)
        for cap in (pkg.name, *gives):
            self.extra[cap].append(pkg.name)
        self._prov.clear()

    def index(self, pkg, again=False):
        pkg.edges, pkg.rich, pkg.soft = [], [], []
        seen = set()
        for name, op, want in pkg.needs:
            if name.startswith("("):
                pkg.rich.append(self.tree(name))
                continue
            found = self.providers(name, op, want)
            if found and pkg.name not in found and found not in seen:
                seen.add(found)
                pkg.edges.append(found)
        for name, op, want in pkg.weak:
            if name.startswith("("):
                pkg.soft.append(self.tree(name))
            else:
                found = self.providers(name, op, want)
                if found and pkg.name not in found:
                    pkg.soft.append(found)
        for name, _op, _want in pkg.supp:
            for atom in dict.fromkeys(atoms(self.tree(name))):
                for binary in self.providers(atom):
                    if binary != pkg.name and (not again or (pkg.name, name) not in self.supplemented[binary]):
                        self.supplemented[binary].append((pkg.name, name))

    def closure(self, roots, state=None, weak=True, start=None):
        state = state or {}
        seen = dict(start) if start else {}
        queue = deque()
        later = []
        conds = []
        def get(b):
            pkg = state.get(b) or self.pkgs.get(b)
            return None if pkg is _GONE else pkg

        def has(text):
            name, op, want = P.split_atom(text)
            return any(b in seen for b in self.providers(name, op, want))

        def take(binary, via):
            if binary not in seen and get(binary) is not None:
                seen[binary] = via
                queue.append(binary)

        def pick(found, via):
            for b in found:
                if b in seen:
                    return
            for b in found:
                if get(b) is not None:
                    take(b, via)
                    return

        def rich(node, via):
            for item in wanted(node, has):
                if isinstance(item, tuple):
                    for alt in item[1]:
                        if isinstance(alt, str):
                            found = self.providers(*P.split_atom(alt))
                            if found:
                                pick(found, via)
                                break
                else:
                    pick(self.providers(*P.split_atom(item)), via)

        def drain():
            while queue:
                binary = queue.popleft()
                pkg = get(binary)
                for found in pkg.edges:
                    pick(found, binary)
                for node in pkg.rich:
                    if node[0] == "group" and ("if" in node[2] or "unless" in node[2]):
                        conds.append((node, binary))
                    else:
                        rich(node, binary)
                if weak:
                    if pkg.soft:
                        later.append(binary)
                    for other, text in self.supplemented.get(binary, ()):
                        if other not in seen:
                            later.append((other, text, binary))

        for root in roots:
            if isinstance(root, tuple):
                pick(root, None)
            else:
                rich(self.tree(root), None)
        def settle():
            drain()
            size = -1
            while size != len(seen):
                size = len(seen)
                for node, via in list(conds):
                    rich(node, via)
                    drain()

        softconds = []
        if start:
            for binary in start:
                if weak:
                    softconds.extend((s, binary) for s in get(binary).soft if s[0] == "group")
                for node in get(binary).rich:
                    if node[0] == "group" and ("if" in node[2] or "unless" in node[2]):
                        conds.append((node, binary))
        settle()
        for soft, via in softconds:
            rich(soft, via)
            settle()
        while later:
            batch, later[:] = list(later), []
            for item in batch:
                if isinstance(item, tuple):
                    other, text, via = item
                    pkg = get(other) if other not in seen else None
                    if pkg is not None and any(d[0] == text for d in pkg.supp) and fires(self.tree(text), has):
                        take(other, via)
                        settle()
                    continue
                for soft in get(item).soft:
                    if soft[0] == "group":
                        softconds.append((soft, item))
                        rich(soft, item)
                    else:
                        pick(soft, item)
                    settle()
            for soft, via in softconds:
                rich(soft, via)
                settle()
        return seen


def _closure_of(graph, start, skip=()):
    seen, pending = set(), [start]
    while pending:
        node = pending.pop()
        for dep in graph.get(node, ()):
            if dep not in seen and (node, dep) not in skip:
                seen.add(dep)
                pending.append(dep)
    return seen


def _path(graph, start, goal):
    back, queue = {start: None}, deque([start])
    while queue:
        node = queue.popleft()
        if node == goal:
            out = []
            while node is not None:
                out.append(node)
                node = back[node]
            return out[::-1]
        for dep in sorted(graph.get(node, ())):
            if dep not in back:
                back[dep] = node
                queue.append(dep)
    return []


class Group:
    def __init__(self, provider, source, arch, built):
        self.provider, self.source, self.arch, self.built = provider, source, arch, built
        self.caps = {}
        self.consumers = set()


class Finding:
    def __init__(self, node, arch, group, binary, consumer, trail, made):
        self.node, self.arch, self.group, self.binary = node, arch, group, binary
        self.consumer, self.trail, self.made, self.cap = consumer, trail, made, ""


class Buildroots:
    def __init__(self, checker, planner):
        self.checker, self.planner = checker, planner
        self.specs = checker.specs
        self.worlds = {}
        self._forms = {}
        self._roots = {}
        self._names = {}
        self._gone = {}
        self._hits = {}
        self._groups = {}
        self._seen = {}
        self.moved = []
        self.inserted = set()

    def source(self, name):
        base = P.show(name)
        if base not in self._names:
            self._names[base] = (self.specs.evr(base)[1] if base in self.specs else None) or base
        return self._names[base]

    def world(self, arch):
        if arch not in self.worlds:
            self.worlds[arch] = World(self.checker.raw[arch], self.checker.repos[arch].latest)
        return self.worlds[arch]

    def groups(self, arch):
        key = (arch, id(self.checker.changes), len(self.checker.changes))
        if key not in self._groups:
            self._groups[key] = self._group(arch)
        return self._groups[key]

    def _group(self, arch):
        out = {}
        for ch in self.checker.changes:
            if ch.arch != arch:
                continue
            key = (ch.provider, ch.built)
            g = out.get(key) or out.setdefault(key, Group(ch.provider, self.source(ch.provider), arch, ch.built))
            g.caps[ch.cap] = ch.new
            g.consumers.update(ch.consumers)
        return list(out.values())

    def base(self, arch):
        table = (getattr(self.planner, "buildroot", None) or {}).get(arch) or {}
        w = self.world(arch)
        names = [b for b, d in table.items() if d == 0] if isinstance(table, dict) else list(table)
        return [w.providers(b) for b in sorted(names) if w.providers(b)]

    def requirements(self, name, arch, boot):
        spec = self.specs.load(name)
        extra = P.worker_bootstrap_args() if boot else ()
        try:
            items = list(self.planner.own_requirements(spec, extra=extra).get(arch, ()))
        except P.PlanError:
            items = list(spec.brs.get(arch, ()))
        cache = getattr(self.planner, "dynamic_cache", {}) or {}
        items += cache.get((name, arch) + tuple(extra), cache.get((name, arch), ()))
        return items

    def roots(self, name, arch, boot):
        key = (name, arch, boot)
        if key not in self._roots:
            w, out = self.world(arch), []
            for item in self.requirements(name, arch, boot):
                item = item.strip()
                if not item or item.startswith(("rpmlib(", "%")):
                    continue
                if item.startswith("("):
                    out.append((item, item))
                    continue
                atom, op, want = P.split_atom(item)
                found = w.providers(atom, op, want)
                if found:
                    out.append((atom, found))
            self._roots[key] = out
        return self._roots[key]

    def direct(self, name, arch, boot):
        w = self.world(arch)
        return {w.pkgs[r[0]].source for _a, r in self.roots(name, arch, boot) if isinstance(r, tuple)}

    def unlinked(self, name, arch):
        key = (name, arch)
        if key not in self._gone:
            self._gone[key] = self.direct(name, arch, False) - self.direct(name, arch, True)
        return self._gone[key]

    def form(self, name, arch, boot):
        key = (name, arch, boot)
        if key in self._forms:
            return self._forms[key]
        w, spec, source = self.world(arch), self.specs.load(name), self.source(name)
        extra = P.worker_bootstrap_args() if boot else ()
        records = list(spec.binaries or ())
        if boot:
            try:
                records = self.planner._boot_records(spec, extra, arch)
            except (P.PlanError, AttributeError):
                pass
        weak = {}
        try:
            raw = Path(spec.path).read_text(errors="replace") if spec.path else ""
            if re.search(r"(?m)^\s*(?:Recommends|Supplements)\s*:", raw):
                for row in self.planner.tool.query(arch, Path(spec.path), "binaries", _WEAK_FMT, extra).split("\x1e"):
                    parts = row.strip("\n").split("\x1f")
                    if len(parts) == 3:
                        weak[parts[0]] = (_rows(parts[1]), _rows(parts[2]))
        except (P.PlanError, OSError, AttributeError):
            weak = None
        declared = {r["name"]: r for r in records}
        known = [b for b in w.by_source.get(source, ()) if b in w.original]
        added = [b for b in declared if b not in w.original]
        for b in added:
            r = declared[b]
            gives = [p[0] for p in r.get("provides", ())] + [f for f in r.get("files", ()) if not f.startswith("glob:")]
            if b not in w.pkgs:
                w.add(Pkg(b, source, tuple(r.get("evr") or spec.evr)), gives)
        out = {}
        gone = self.unlinked(name, arch) if boot else set()

        def kept(dep):
            if not gone or dep[0].startswith("(") or not _AUTO.search(dep[0]):
                return True
            found = w.providers(dep[0])
            return not found or w.pkgs[found[0]].source not in gone

        for b in known + added:
            old = w.original.get(b)
            r = declared.get(b)
            if r is None and boot and declared:
                out[b] = None
                continue
            mine = [_dep(n, o, v) for n, o, v in (r.get("requires", ()) if r else ())]
            mine = [(n, None, None) for n, _o, _v in mine]
            recs, supps = (weak or {}).get(b, ((), ()))
            if old is None:
                gives = [p[0] for p in r.get("provides", ()) if P.linked_soname(p[0])]
                pkg = Pkg(b, source, w.pkgs[b].evr, mine, recs, supps, (), gives)
            else:
                have = {_bare(d[0]) for d in old.needs}
                needs = [(n, None, None) for n, _o, _v in old.needs if kept((n,))] + [d for d in mine if _bare(d[0]) not in have]
                recs = list(old.weak) + [d for d in recs if _bare(d[0]) not in {_bare(o[0]) for o in old.weak}]
                supps = list(old.supp) + [d for d in supps if _bare(d[0]) not in {_bare(o[0]) for o in old.supp}]
                pkg = Pkg(b, source, old.evr, needs, recs, supps, [c for c in old.links if kept((c,))], old.gives)
            out[b] = pkg
        for b, pkg in out.items():
            if pkg is not None:
                w.index(pkg, again=True)
        self._forms[key] = out
        return out

    def exposed(self, name, arch, boot, groups):
        key = (name, arch, boot, tuple(id(g) for g in groups))
        if key not in self._hits:
            self._hits[key] = self._exposed(name, arch, boot, groups)
        return self._hits[key]

    def _exposed(self, name, arch, boot, groups):
        w, source = self.world(arch), self.source(name)
        own = [w.original[b] for b in w.by_source.get(source, ()) if b in w.original]
        links = set().union(*(p.links for p in own)) if own else set()
        direct = self.direct(name, arch, boot)
        gone = self.unlinked(name, arch) if boot else set()
        reach = None
        hit = []
        for g in groups:
            if g.source == source or g.source in gone:
                continue
            if g.source in direct or links & (set(g.caps) | set(g.caps.values())):
                hit.append(g)
            elif not own:
                if reach is None:
                    reach = {w.pkgs[b].source for b in w.closure([r for _a, r in self.roots(name, arch, boot)], weak=False)
                             if _DEVEL.search(b)}
                if g.source in reach:
                    hit.append(g)
        return hit

    def prepare(self, layers):
        names = {}
        before = len(self._forms)
        for layer in layers:
            for node in layer:
                names.setdefault(P.show(node), set()).add(node.endswith(P.BOOT))
        for arch in self.checker.arches:
            if not self.groups(arch):
                continue
            for name, forms in names.items():
                spec = self.specs.load(name)
                if arch in spec.arches:
                    for boot in sorted(forms):
                        self.form(name, arch, boot)
        if len(self._forms) == before:
            return
        self._roots.clear()
        self._gone.clear()
        self._hits.clear()
        self._seen.clear()

    def scan(self, layers):
        found = []
        where = {node: i for i, layer in enumerate(layers) for node in layer}
        for arch in self.checker.arches:
            groups = [g for g in self.groups(arch) if g.built or g.provider in where]
            if not groups:
                continue
            w = self.world(arch)
            at = {id(g): (-1 if g.built else where[g.provider]) for g in groups}
            owner = {cap: g for g in groups for cap in g.caps}
            state, made = {}, {}
            trail_key = ()
            base_roots = self.base(arch)
            for i, layer in enumerate(layers):
                live = [g for g in groups if at[id(g)] < i]
                if live:
                    for node in layer:
                        name, boot = P.show(node), node.endswith(P.BOOT)
                        if (name, arch, boot) not in self._forms:
                            continue
                        hit = self.exposed(name, arch, boot, live)
                        if not hit:
                            continue
                        key = (arch, trail_key, name, boot)
                        seen = self._seen.get(key)
                        if seen is None:
                            bkey = (arch, trail_key)
                            if bkey not in self._seen:
                                self._seen[bkey] = w.closure(base_roots, state)
                            seen = self._seen[key] = w.closure([r for _a, r in self.roots(name, arch, boot)], state,
                                                               start=self._seen[bkey])
                        caps = {cap: g for g in hit for cap in g.caps}
                        done = set()
                        own, hard = self.source(name), None
                        for b in seen:
                            pkg = state.get(b) or w.pkgs[b]
                            if not pkg.links:
                                continue
                            via = seen
                            if pkg.source == own:
                                if not any(cap in caps for cap in pkg.links):
                                    continue
                                if hard is None:
                                    hard = w.closure([r for _a, r in self.roots(name, arch, boot)], state, weak=False,
                                                     start=w.closure(base_roots, state, weak=False))
                                if b not in hard:
                                    continue
                                via = hard
                            for cap in sorted(pkg.links):
                                g = caps.get(cap)
                                if g is None or g.source == pkg.source or (pkg.source, id(g)) in done:
                                    continue
                                done.add((pkg.source, id(g)))
                                trail, cur = [], b
                                while cur is not None:
                                    trail.append(cur)
                                    cur = via[cur]
                                consumer = self.checker.spec_for(pkg.source) or pkg.source
                                found.append(Finding(node, arch, g, b, consumer, trail, made.get(pkg.source)))
                                found[-1].cap = cap
                done_now = []
                for node in layer:
                    name, boot = P.show(node), node.endswith(P.BOOT)
                    form = self._forms.get((name, arch, boot))
                    if form is None:
                        continue
                    for b, pkg in form.items():
                        if pkg is not None and pkg.links:
                            keep = set()
                            for cap in pkg.links:
                                g = owner.get(cap)
                                if g is None:
                                    keep.add(cap)
                                elif at[id(g)] < i:
                                    keep.add(g.caps[cap])
                                else:
                                    keep.add(cap)
                            if keep != pkg.links:
                                copy = Pkg(b, pkg.source, pkg.evr, pkg.needs, pkg.weak, pkg.supp, keep, pkg.gives)
                                copy.edges, copy.rich, copy.soft = pkg.edges, pkg.rich, pkg.soft
                                pkg = copy
                        state[b] = pkg if pkg is not None else _GONE
                    made[self.source(name)] = node
                    done_now.append(node)
                if done_now:
                    trail_key += tuple((n, tuple(at[id(g)] < i for g in groups)) for n in sorted(done_now))
        return found

    def place(self, graph, node, dep, soft, relax=True):
        if node == dep:
            return False
        if dep in _closure_of(graph, node):
            return True
        reach = _closure_of(graph, dep)
        if node not in reach:
            graph[node].add(dep)
            return True
        if not relax:
            return False
        reach.add(dep)
        users = defaultdict(set)
        for a, deps in graph.items():
            for b in deps:
                users[b].add(a)
        after, pending = {node}, [node]
        while pending:
            for u in users[pending.pop()]:
                if u in reach and u not in after:
                    after.add(u)
                    pending.append(u)
        for level in sorted(set(soft.values())):
            loose = {e for e, l in soft.items() if l <= level and e[0] in after and e[1] in after}
            if node in _closure_of(graph, dep, loose):
                continue
            for a, b in loose:
                graph[a].discard(b)
            for a, b in sorted(loose, key=lambda e: (-soft[e], e)):
                if b != node and node not in _closure_of(graph, b):
                    graph[a].add(b)
                else:
                    del soft[(a, b)]
            graph[node].add(dep)
            return True
        return False

    def attempt(self, graph, soft, steps, relax=True):
        if len(steps) == 1 and not relax:
            return self.place(graph, steps[0][0], steps[0][1], soft, False)
        trial, loose = {k: set(v) for k, v in graph.items()}, dict(soft)
        for node, dep in steps:
            if not self.place(trial, node, dep, loose, relax):
                return False
        graph.clear()
        graph.update(trial)
        soft.clear()
        soft.update(loose)
        return True

    def plans(self, f, graph):
        g, c = f.group, f.consumer
        lead = [] if g.built or g.provider not in graph else [g.provider]
        out = []
        if c == P.show(f.node):
            return out
        boot = c + P.BOOT
        if boot in graph and f.made == boot and lead:
            out.append((boot, [(boot, p) for p in lead]))
        if boot in graph and f.made != boot:
            out.append((boot, ([] if g.source in self.unlinked(c, f.arch) else [(boot, p) for p in lead]) + [(f.node, boot)]))
        if c in graph and f.made != c:
            out.append((c, [(c, p) for p in lead] + [(f.node, c)]))
        return out

    def can_boot(self, name, graph, blocked):
        if name not in graph or name + P.BOOT in graph or name in blocked or name not in self.specs:
            return False
        if name in (getattr(self.planner, "bootstrap", None) or {}) or name in (getattr(self.planner, "done", None) or ()):
            return False
        spec = self.specs.load(name)
        if "bootstrap" not in (spec.flags or ()) or not P.has_switch(spec):
            return False
        return self.planner.bootstrap_changes(spec)

    def boot_deps(self, name, graph):
        owners = self.planner.alt_owners(name)
        if owners is None:
            return None
        deps = set()
        for dep in owners:
            if dep == name:
                continue
            if dep + P.BOOT in graph:
                deps.add(dep + P.BOOT)
            elif dep in graph:
                deps.add(dep)
            elif not self.planner._boot_dep_ok(dep, graph):
                return None
        for ch in self.checker.changes:
            if not ch.built and ch.provider in graph and self.source(name) in ch.consumers \
                    and self.source(ch.provider) not in self.unlinked(name, ch.arch):
                deps.add(ch.provider)
        return deps

    def breaks(self, f, name, boot=True):
        w = self.world(f.arch)
        form = self.form(name, f.arch, boot)
        for i, b in enumerate(f.trail):
            if w.pkgs[b].source != self.source(name):
                continue
            pkg = form.get(b)
            if pkg is None:
                return True
            if i == 0:
                if f.cap not in pkg.links:
                    return True
                continue
            nxt = f.trail[i - 1]
            if not any(nxt in e for e in pkg.edges) and not any(nxt in e for e in pkg.soft) and not pkg.rich:
                return True
        return False

    def along(self, f):
        w = self.world(f.arch)
        names = []
        for b in reversed(f.trail):
            name = self.checker.spec_for(w.pkgs[b].source)
            if name and name not in names and name != P.show(f.node):
                names.append(name)
        return names

    def cut(self, f, graph, soft):
        for name in self.along(f):
            if name == f.consumer or name not in graph:
                continue
            for node, boot in ((name + P.BOOT, True), (name, False)):
                if node not in graph or (name, f.arch, boot) not in self._forms:
                    continue
                if not self.breaks(f, name, boot):
                    continue
                if node in _closure_of(graph, f.node):
                    continue
                for d in [d for d in graph[node] if soft.get((node, d)) == 0]:
                    graph[node].discard(d)
                    del soft[(node, d)]
                if self.place(graph, f.node, node, soft):
                    return node
        return None

    def bootstrap(self, f, graph, blocked, soft):
        for name in self.along(f):
            if not self.can_boot(name, graph, blocked) or not self.breaks(f, name):
                continue
            deps = self.boot_deps(name, graph)
            if deps is None:
                continue
            node = name + P.BOOT
            trial = {k: set(v) for k, v in graph.items()}
            trial[node] = deps
            trial[name].add(node)
            g = f.group
            if not g.built and g.provider in graph:
                self.place(trial, node, g.provider, {}, False)
            loose = dict(soft)
            if not self.place(trial, f.node, node, loose):
                continue
            graph.clear()
            graph.update(trial)
            soft.clear()
            soft.update(loose)
            self.planner.bootstrap[name] = P.worker_bootstrap_args()
            self.inserted.add(node)
            return node
        return None

    def order(self, graph, blocked, soft=None):
        soft = dict(soft or {})
        self.moved = []
        start, start_soft = {k: set(v) for k, v in graph.items()}, dict(soft)
        layers = self.planner.layer(graph, blocked)
        self.prepare(layers)
        for _round in range(200):
            found = self.scan(layers)
            if not found:
                break
            progress = False
            for f in found:
                if any(all(a != b and a not in _closure_of(graph, b) for a, b in steps) for _t, steps in self.plans(f, graph)):
                    continue
                kept = {k: set(v) for k, v in graph.items()}
                graph.clear()
                graph.update({k: set(v) for k, v in start.items()})
                loose = dict(start_soft)
                target = self.cut(f, graph, loose) or self.bootstrap(f, graph, blocked, loose)
                if target:
                    self.inserted.add(target)
                if target is None:
                    graph.clear()
                    graph.update(kept)
                    continue
                for other in found:
                    if other.node != target and P.show(target) in {self.checker.spec_for(self.world(other.arch).pkgs[b].source) for b in other.trail}:
                        self.place(graph, other.node, target, loose, False)
                start, start_soft = {k: set(v) for k, v in graph.items()}, dict(loose)
                soft = loose
                self.moved = [(m, t) for m, t in self.moved if t in self.inserted] + [(f, target)]
                progress = True
                break
            if progress:
                layers = self.planner.layer(graph, blocked)
                self.prepare(layers)
                continue
            for f in found:
                for target, steps in self.plans(f, graph):
                    if self.attempt(graph, soft, steps, False):
                        self.moved.append((f, target))
                        progress = True
                        break
            if not progress:
                for f in found:
                    for target, steps in self.plans(f, graph):
                        if self.attempt(graph, soft, steps):
                            self.moved.append((f, target))
                            progress = True
                            break
                    if progress:
                        break
            if not progress:
                break
            layers = self.planner.layer(graph, blocked)
            self.prepare(layers)
        return layers

    def problems(self, layers, graph=None):
        self.prepare(layers)
        rows = {}
        for f in self.scan(layers):
            why = ""
            if f.consumer == P.show(f.node):
                why = "the published build of %s itself holds the old library in its buildroot, build a bootstrap of a package on that path without it first" % f.consumer
            elif graph is not None:
                if f.consumer not in graph:
                    why = "%s is not rebuilt in this chain, bump its Release and add it" % f.consumer
                else:
                    path = _path(graph, f.consumer, f.node)
                    if path:
                        why = "%s cannot be built earlier because it depends on %s" % (f.consumer, " -> ".join(path[1:]))
            line = "%s: its buildroot installs %s through %s, and %s still requires %s, which %s removed" % (
                f.node, f.binary, " -> ".join(reversed(f.trail)), f.binary, f.cap, f.group.provider)
            rows.setdefault(line + ("; " + why if why else ""), []).append(f.arch)
        return ["%s [%s]" % (line, ", ".join(arches)) for line, arches in rows.items()]

    def notes(self):
        out, boots = {}, {}
        for f, target in self.moved:
            out.setdefault(P.show(f.node), set()).add(P.show(target))
            if target in self.inserted and target.endswith(P.BOOT):
                boots[P.show(target)] = "bootstrap build goes first so later buildroots get the current %s sonames" % f.group.provider
        notes = {n: "built after %s so its buildroot gets the current sonames" % ", ".join(sorted(t)) for n, t in out.items()}
        for n, text in boots.items():
            notes[n] = (notes[n] + ", " + text) if n in notes else text
        return notes


_GONE = Pkg("", "", ("0", "0", "0"))
