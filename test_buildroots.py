import io
import shutil
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

import buildroots as B
import planner as P
import sonames as S

OLD, NEW = "libicu.so.1()(64bit)", "libicu.so.2()(64bit)"


def pkg(name, needs=(), gives=(), recs=(), supps=(), version="1.0", rel="1", source=None):
    return dict(name=name, needs=needs, gives=gives, recs=recs, supps=supps, version=version, rel=rel, source=source or name)


def repo(packages):
    def block(tag, items):
        return "<rpm:%s>%s</rpm:%s>" % (tag, "".join("<rpm:entry name=%s/>" % quoteattr(i) for i in items), tag)
    rows = "".join(
        '<package><name>%(name)s</name><version epoch="0" ver="%(version)s" rel="%(rel)s"/><format>'
        "<rpm:sourcerpm>%(source)s-%(version)s-%(rel)s.src.rpm</rpm:sourcerpm>" % p
        + block("provides", p["gives"]) + block("requires", p["needs"]) + block("recommends", p["recs"])
        + block("supplements", p["supps"]) + "</format></package>" for p in packages)
    xml = '<metadata xmlns="%s" xmlns:rpm="%s">%s</metadata>' % (P._NS["c"], P._NS["r"], rows)
    return P.parse_primary(io.BytesIO(xml.encode()))


def merged(stable, side):
    base = repo(stable)
    base.base = True
    return P.merge_repos([base, repo(side)])


class Store(dict):
    def load(self, name):
        return self[name]

    peek = load

    def evr(self, name):
        return self[name].evr, self[name].rpm_name, ""

    def prefetch(self, _names, _jobs):
        pass


class FakeTool:
    def expanded(self, _arch, path, _extra=()):
        return Path(path).read_text()


class FakePlanner:
    def __init__(self, specs, base=("tool",)):
        self.specs = specs
        self.buildroot = {"x86_64": {b: 0 for b in base}}
        self.dynamic_cache = {}
        self.bootstrap = {}
        self.done = set()
        self.boot = {}
        self.tool = None

    def own_requirements(self, spec, extra=(), dynamic=None):
        return {"x86_64": list(self.boot[spec.name] if extra else spec.brs["x86_64"])}

    def _boot_records(self, spec, extra, arch=None):
        return spec.binaries

    def bootstrap_changes(self, spec):
        return spec.name in self.boot

    def alt_owners(self, name):
        return set()

    def _boot_dep_ok(self, dep, graph):
        return True

    def layer(self, graph, blocked):
        left, layers = set(graph), []
        while left:
            ready = sorted(n for n in left if not (graph[n] & left))
            assert ready
            layers.append(ready)
            left -= set(ready)
        return layers


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.store = Store()
        self.planner = FakePlanner(self.store)
        self.spec("icu", "2.0", "1", body="%files\n/usr/lib64/libicu.so.2*\n")
        self.lib = pkg("icu", gives=[OLD])
        self.libdev = pkg("icu-devel", needs=["icu"], source="icu")

    def spec(self, name, version="1.0", rel="2", brs=(), body="", flags=()):
        path = self.root / (name + ".spec")
        path.write_text("Name: %s\nVersion: %s\n%s" % (name, version, body))
        evr = ("0", version, rel)
        self.store[name] = P.Spec(name=name, path=str(path), evr=evr, arches=["x86_64"], rpm_name=name,
                                  brs={"x86_64": list(brs)}, flags=list(flags),
                                  binaries=[{"name": name, "evr": list(evr), "provides": [], "files": [], "requires": []}])

    def checker(self, data, chain, add=False):
        c = S.Checker(FakeTool(), self.store, {"x86_64": data}, ["x86_64"], upstream=object(), add=add)
        c.detect({P.show(n) for n in chain})
        return c

    def world(self, extra=(), tool=None):
        self.spec("app", brs=["icu-devel"])
        self.spec("stale", brs=["icu-devel"])
        return repo([self.lib, self.libdev, tool or pkg("tool", recs=["front"]), pkg("front", needs=["stale"]),
                     pkg("stale", needs=[OLD]), pkg("app", needs=[OLD]), *extra])


def where(layers):
    return {n: i for i, layer in enumerate(layers) for n in layer}


class Metadata(unittest.TestCase):
    def test_weak_and_base(self):
        data = merged([pkg("a", recs=["b"], supps=["c"])], [pkg("a", rel="2")])
        key = ("a", ("0", "1.0", "1"))
        self.assertEqual(data.recommends[key], [("b", None, None)])
        self.assertEqual(data.supplements[key], [("c", None, None)])
        self.assertEqual(data.owners[key], ("a", "1.0", "1"))
        self.assertEqual(data.base_builds, {("a", "1.0", "1")})

    def test_mixed_subpackage_epochs(self):
        data = repo([pkg("perl-debuginfo", source="perl"), pkg("perl", rel="7"), pkg("perl-sub", rel="7", source="perl")])
        data.owners = {(b, ("0" if b == "perl-sub" else "4",) + e[1:]): k for (b, e), k in data.owners.items()}
        data.builds = {("perl", "1.0", "1"): "4", ("perl", "1.0", "7"): "0"}
        latest = S.Published(data).latest
        self.assertEqual(latest["perl"], ("4", "1.0", "7"))
        self.assertEqual(set(B.World(data, latest).pkgs), {"perl", "perl-sub"})

    def test_closure(self):
        data = repo([pkg("a", needs=["(late if z)", "b"], recs=["w", "(never if absent)", "(cond if w)"]),
                     pkg("b", needs=["z"]), pkg("z"), pkg("late"), pkg("w"), pkg("never"), pkg("cond"),
                     pkg("s", supps=["(b and z)"]), pkg("t", supps=["(b and absent)"]), pkg("absent")])
        w = B.World(data, S.Published(data).latest)
        self.assertEqual(set(w.closure([w.providers("a")])), {"a", "b", "z", "late", "w", "cond", "s"})
        self.assertEqual(set(w.closure([w.providers("a")], weak=False)), {"a", "b", "z", "late"})


class SideTag(Case):
    def test_built_provider_counts(self):
        self.spec("stale")
        data = merged([self.lib, pkg("stale", needs=[OLD])], [pkg("icu", gives=[NEW], version="2.0")])
        c = self.checker(data, [], add=True)
        self.assertEqual([(ch.provider, ch.cap, ch.new, ch.consumers, ch.built) for ch in c.changes],
                         [("icu", OLD, NEW, ("stale",), True)])
        self.assertEqual(c.additions(), ["stale"])
        with self.assertRaises(P.HardStop) as stop:
            c.verify([])
        self.assertIn("not in the chain: stale", str(stop.exception))

    def test_built_provider_consumer_rebuilt_in_chain(self):
        self.spec("stale")
        data = merged([self.lib, pkg("stale", needs=[OLD])], [pkg("icu", gives=[NEW], version="2.0")])
        c = self.checker(data, ["stale"])
        c.verify([["stale"]])

    def test_built_provider_consumer_without_release_bump(self):
        self.spec("stale", rel="1")
        data = merged([self.lib, pkg("stale", needs=[OLD])], [pkg("icu", gives=[NEW], version="2.0")])
        c = self.checker(data, ["stale"])
        with self.assertRaises(P.HardStop) as stop:
            c.verify([["stale"]])
        self.assertIn("without a Release bump: stale", str(stop.exception))

    def test_rebuilt_consumer_is_clean(self):
        self.spec("stale")
        data = merged([self.lib, pkg("stale", needs=[OLD])],
                      [pkg("icu", gives=[NEW], version="2.0"), pkg("stale", needs=[NEW], rel="2")])
        self.assertEqual(self.checker(data, []).changes, [])


class EmbeddedVersion(Case):
    old, new = "libtcl9.0.so()(64bit)", "libtcl9.1.so()(64bit)"

    def setUp(self):
        super().setUp()
        self.spec("tcl", "9.1.0", "1", body="%files\n/usr/lib64/libtcl9.1.so\n")
        self.stable = [pkg("tcl", gives=[self.old], version="9.0.4"), pkg("stale", needs=[self.old])]

    def test_only_versioned_names(self):
        self.assertEqual(P.linked_soname(self.old), self.old)
        self.assertEqual(P.linked_soname("libtcl9tk9.0.so()"), "libtcl9tk9.0.so()")
        self.assertEqual(P.linked_soname("liblua-5.5.so()(64bit)"), "liblua-5.5.so()(64bit)")
        self.assertEqual(P.linked_soname(OLD), OLD)
        for cap in ("libfoo.so()(64bit)", "libnss3.so()(64bit)", "libtcl9.0.so.debug()(64bit)"):
            self.assertIsNone(P.linked_soname(cap))

    def test_built_provider_stops(self):
        self.spec("stale", rel="1")
        data = merged(self.stable, [pkg("tcl", gives=[self.new], version="9.1.0")])
        c = self.checker(data, [])
        self.assertEqual([(ch.provider, ch.cap, ch.new, ch.consumers, ch.built) for ch in c.changes],
                         [("tcl", self.old, self.new, ("stale",), True)])
        with self.assertRaises(P.HardStop) as stop:
            c.verify([])
        self.assertIn("not in the chain and need a Release bump: stale", str(stop.exception))

    def test_renamed_middle_version(self):
        old, new = "libtcl8tk8.6.so()(64bit)", "libtcl9tk9.0.so()(64bit)"
        data = merged([pkg("tk", gives=[old], version="8.6.1")], [pkg("tk", gives=[new], version="9.0.0")])
        self.assertEqual(S.Published(data).replaced["tk"], {old: new})

    def test_rebuilt_consumer_is_clean(self):
        self.spec("stale")
        data = merged(self.stable, [pkg("tcl", gives=[self.new], version="9.1.0")])
        self.checker(data, ["stale"]).verify([["stale"]])

    def test_planned_bump(self):
        self.spec("stale", rel="1")
        c = self.checker(repo(self.stable), ["tcl"])
        self.assertEqual([(ch.cap, ch.new, ch.built) for ch in c.changes], [(self.old, self.new, False)])
        with self.assertRaises(P.HardStop):
            c.verify([["tcl"]])

    def test_planned_glob(self):
        self.spec("tcl", "9.1.0", "1", body="%files\n/usr/lib64/lib*9.1.so\n")
        self.assertEqual([ch.new for ch in self.checker(repo(self.stable), ["tcl"]).changes], [self.new])

    def test_point_release_and_kept_compat(self):
        self.assertEqual(S.judge_embedded("", self.old, "9.0.4", "9.0.5")[0], S.KEPT)
        text = "/usr/lib64/libtcl9.0.so\n/usr/lib64/libtcl9.1.so\n"
        self.assertEqual(S.judge_embedded(text, self.old, "9.0.4", "9.1.0")[0], S.KEPT)
        self.assertEqual(S.judge_embedded("", self.old, "9.0.4", "9.1.0")[0], S.UNKNOWN)


class Ordering(Case):
    def test_moves_after_stale_consumer(self):
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu"}}
        c = self.checker(self.world(), graph)
        layers = c.order_buildroots(self.planner, graph, {})
        at = where(layers)
        self.assertLess(at["stale"], at["app"])
        c.verify(layers)
        self.assertIn("stale", c.buildroots.notes()["app"])

    def test_supplement_counts(self):
        data = self.world([pkg("extra", needs=["stale"], supps=["tool"])], tool=pkg("tool"))
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu"}}
        c = self.checker(data, graph)
        at = where(c.order_buildroots(self.planner, graph, {}))
        self.assertLess(at["stale"], at["app"])

    def test_unrelated_build_stays(self):
        data = self.world([pkg("other")])
        self.spec("other")
        graph = {"icu": set(), "other": {"icu"}, "stale": {"icu"}, "app": {"stale"}}
        c = self.checker(data, graph)
        c.order_buildroots(self.planner, graph, {})
        self.assertEqual(graph["other"], {"icu"})

    def test_side_tag_provider(self):
        self.spec("app", brs=["icu-devel"])
        self.spec("stale", brs=["icu-devel"])
        data = merged([self.lib, self.libdev, pkg("tool", recs=["stale"]), pkg("stale", needs=[OLD]), pkg("app", needs=[OLD])],
                      [pkg("icu", gives=[NEW], version="2.0"), pkg("icu-devel", needs=["icu"], source="icu", version="2.0")])
        graph = {"app": set(), "stale": set()}
        c = self.checker(data, graph)
        at = where(c.order_buildroots(self.planner, graph, {}))
        self.assertLess(at["stale"], at["app"])

    def test_relaxes_soft_edge(self):
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu", "app"}}
        c = self.checker(self.world(), graph)
        layers = c.order_buildroots(self.planner, graph, {}, {("stale", "app"): 0})
        self.assertLess(where(layers)["stale"], where(layers)["app"])
        c.verify(layers)

    def test_hard_stop(self):
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu", "app"}}
        c = self.checker(self.world(), graph)
        layers = c.order_buildroots(self.planner, graph, {})
        with self.assertRaises(P.HardStop) as stop:
            c.verify(layers)
        text = str(stop.exception)
        self.assertIn("tool -> front -> stale", text)
        self.assertIn(OLD, text)
        self.assertIn("stale cannot be built earlier", text)

    def test_bootstrap_breaks_cycle(self):
        self.world()
        self.spec("front", brs=["stale"], body="%oreon_bootstrap\n", flags=["bootstrap"])
        link = "libstale.so.1()(64bit)"
        data = repo([self.lib, self.libdev, pkg("tool", recs=["front"]), pkg("front", needs=[link]),
                     pkg("stale", needs=[OLD], gives=[link]), pkg("app", needs=[OLD])])
        self.planner.boot["front"] = []
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu", "app"}, "front": {"stale"}}
        c = self.checker(data, graph)
        layers = c.order_buildroots(self.planner, graph, {})
        at = where(layers)
        self.assertLess(at["front#boot"], at["app"])
        self.assertLess(at["stale"], at["front"])
        self.assertIn("front", self.planner.bootstrap)
        c.verify(layers)

    def test_early_bootstrap_moves_after_provider(self):
        data = self.world()
        self.planner.boot["stale"] = ["icu-devel"]
        graph = {"icu": set(), "stale#boot": set(), "app": {"icu"}, "stale": {"icu", "app", "stale#boot"}}
        c = self.checker(data, graph)
        layers = c.order_buildroots(self.planner, graph, {})
        at = where(layers)
        self.assertLess(at["icu"], at["stale#boot"])
        self.assertLess(at["stale#boot"], at["app"])
        c.verify(layers)

    def test_existing_bootstrap_cuts_path(self):
        self.world()
        self.spec("front", brs=["stale"], body="%oreon_bootstrap\n", flags=["bootstrap"])
        link = "libstale.so.1()(64bit)"
        data = repo([self.lib, self.libdev, pkg("tool", recs=["front"]), pkg("front", needs=[link]),
                     pkg("stale", needs=[OLD], gives=[link]), pkg("app", needs=[OLD])])
        self.planner.boot["front"] = []
        self.planner.bootstrap["front"] = ["--with", "bootstrap"]
        graph = {"icu": set(), "app": {"icu"}, "stale": {"icu", "app"}, "front#boot": {"app"},
                 "front": {"stale", "front#boot"}}
        c = self.checker(data, graph)
        layers = c.order_buildroots(self.planner, graph, {}, {("front#boot", "app"): 0})
        self.assertLess(where(layers)["front#boot"], where(layers)["app"])
        c.verify(layers)


class OwnBuild(Case):
    link = "libstale.so.1()(64bit)"

    def setUp(self):
        super().setUp()
        self.spec("stale", brs=["icu-devel"])
        self.spec("front", brs=["stale"], body="%oreon_bootstrap\n", flags=["bootstrap"])

    def data(self, tool):
        return merged([self.lib, self.libdev, tool, pkg("front", needs=[self.link]), pkg("stale", needs=[OLD], gives=[self.link])],
                      [pkg("icu", gives=[NEW], version="2.0"), pkg("icu-devel", needs=["icu"], source="icu", version="2.0")])

    def test_own_published_build_stops(self):
        graph = {"stale": set()}
        c = self.checker(self.data(pkg("tool", needs=["front"])), graph)
        layers = c.order_buildroots(self.planner, graph, {})
        with self.assertRaises(P.HardStop) as stop:
            c.verify(layers)
        text = str(stop.exception)
        self.assertIn("tool -> front -> stale", text)
        self.assertIn("the published build of stale itself", text)

    def test_own_build_pulled_by_a_requirement(self):
        self.spec("stale", brs=["icu-devel", "front"])
        graph = {"stale": set()}
        c = self.checker(self.data(pkg("tool")), graph)
        layers = c.order_buildroots(self.planner, graph, {})
        with self.assertRaises(P.HardStop):
            c.verify(layers)

    def test_weak_path_is_ignored(self):
        graph = {"stale": set()}
        c = self.checker(self.data(pkg("tool", recs=["front"])), graph)
        c.verify(c.order_buildroots(self.planner, graph, {}))

    def test_bootstrap_on_the_path(self):
        self.planner.boot["front"] = []
        graph = {"stale": set(), "front": {"stale"}}
        c = self.checker(self.data(pkg("tool", needs=["front"])), graph)
        layers = c.order_buildroots(self.planner, graph, {})
        at = where(layers)
        self.assertLess(at["front#boot"], at["stale"])
        self.assertLess(at["stale"], at["front"])
        c.verify(layers)
