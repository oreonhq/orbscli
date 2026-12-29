import gzip
import hashlib
import io
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import quoteattr

import click
from click.testing import CliRunner

import plancmd
import planner as P
import sidetag as T

OLD, NEW = "libicu.so.1()(64bit)", "libicu.so.2()(64bit)"
FLAGS = {v: k for k, v in P._FLAGS.items()}


def pkg(name, version="1.0", rel="1", epoch="0", source=None, build=None, arch="x86_64", needs=(), gives=(),
        obsoletes=(), conflicts=(), files=()):
    return dict(name=name, version=version, rel=rel, epoch=epoch, source=source or name,
                build=build or (version, rel), arch=arch, needs=needs, gives=gives, obsoletes=obsoletes,
                conflicts=conflicts, files=files, id=hashlib.sha256(repr((name, version, rel, epoch, source, build,
                                                                         arch, needs, gives, files)).encode()).hexdigest())


def entry(text):
    if text.startswith("("):
        return "<rpm:entry name=%s/>" % quoteattr(text)
    name, op, want = P.split_atom(text)
    if not op:
        return "<rpm:entry name=%s/>" % quoteattr(name)
    return '<rpm:entry name=%s flags="%s" epoch="%s" ver="%s" rel="%s"/>' % (quoteattr(name), FLAGS[op], *want)


def file_xml(path):
    kind, _, rest = path.partition(":")
    return '<file type="%s">%s</file>' % (kind, rest) if rest else "<file>%s</file>" % path


def primary(packages):
    rows = []
    for p in packages:
        deps = "".join("<rpm:%s>%s</rpm:%s>" % (tag, "".join(map(entry, p[key])), tag) for tag, key in (
            ("provides", "gives"), ("requires", "needs"), ("obsoletes", "obsoletes"), ("conflicts", "conflicts")))
        rows.append('<package><name>%s</name><arch>%s</arch><version epoch="%s" ver="%s" rel="%s"/>'
                    '<checksum>%s</checksum><format><rpm:sourcerpm>%s-%s-%s.src.rpm</rpm:sourcerpm>%s'
                    '</format></package>' % (p["name"], p["arch"], p["epoch"], p["version"], p["rel"], p["id"],
                                             p["source"], *p["build"], deps))
    return ('<metadata xmlns="%s" xmlns:rpm="%s">%s</metadata>' % (P._NS["c"], P._NS["r"], "".join(rows))).encode()


def filelists(packages):
    rows = "".join('<package pkgid="%s">%s</package>' % (p["id"], "".join(map(file_xml, p["files"])))
                   for p in packages)
    return ('<filelists xmlns="http://linux.duke.edu/metadata/filelists">%s</filelists>' % rows).encode()


def fact(digest="a", kind=stat.S_IFREG, link="", color=0, flags=0):
    return (kind | 0o644, flags, "8:" + digest if digest else "", link, color, 1)


def run(stable, side, facts=None, arch="x86_64", boots=None):
    merge = T.Merge(arch, P.parse_primary(io.BytesIO(primary(stable)), True),
                    P.parse_primary(io.BytesIO(primary(side)), True))
    side_files = T.parse_filelists(io.BytesIO(filelists(side)), {p["id"] for p in side})
    stable_files = T.parse_filelists(io.BytesIO(filelists(stable)), {p["id"] for p in stable},
                                     merge.side_paths(side_files))
    merge.attach(side_files, stable_files)
    facts = facts or {}
    return merge, merge.run(lambda p: facts.get(p.label, {}), 2, boots)


def found(stable, side, check, **kw):
    return [f for f in run(stable, side, **kw)[1] if f.check == check and not f.old]


class RequiresTest(unittest.TestCase):
    def test_removed_provide(self):
        hit = found([pkg("lib", gives=["cap"]), pkg("app", needs=["cap"])], [pkg("lib", "2.0")], "requires")
        self.assertEqual([(f.package, f.capability, f.cause) for f in hit], [("app-1.0-1", "cap", "lib-2.0-1")])
        self.assertIn("no longer provides", hit[0].reason)

    def test_version_bound(self):
        hit = found([pkg("lib"), pkg("app", needs=["lib < 2"])], [pkg("lib", "2.0")], "requires")
        self.assertIn("now 2.0-1", hit[0].reason)

    def test_file_dependency(self):
        stable = [pkg("lib", files=["/opt/tool"]), pkg("app", needs=["/opt/tool"])]
        self.assertEqual(len(found(stable, [pkg("lib", "2.0")], "requires")), 1)
        self.assertEqual(found(stable, [pkg("lib", "2.0", files=["/opt/tool"])], "requires"), [])

    def test_rich(self):
        stable = [pkg("a"), pkg("b"), pkg("x", needs=["(a or b)"]), pkg("y", needs=["(a >= 1 with a < 2)"]),
                  pkg("z", needs=["(a = 1.0 if b)"]), pkg("w", needs=["(gone unless b)"]),
                  pkg("v", needs=["(a without b)"])]
        self.assertEqual(found(stable, [pkg("a", rel="2")], "requires"), [])
        hit = found(stable, [pkg("a", "2.0")], "requires")
        self.assertEqual(sorted(f.package for f in hit), ["y-1.0-1", "z-1.0-1"])
        hit = found(stable, [pkg("a", "2.0"), pkg("c", needs=["(gone if c)"])], "requires")
        self.assertIn("c-1.0-1", [f.package for f in hit])

    def test_with_needs_one_provider(self):
        stable = [pkg("a", gives=["cap = 2"])]
        hit = found(stable, [pkg("a", "2.0", gives=["cap = 1"]), pkg("b", gives=["cap = 5"]),
                             pkg("x", needs=["(cap >= 2 with cap < 3)"])], "requires")
        self.assertEqual(len(hit), 1)

    def test_new_requirement(self):
        hit = found([pkg("a")], [pkg("x", needs=["nothing", "rpmlib(PayloadIsZstd) <= 5.4.18-1"])], "requires")
        self.assertEqual([(f.capability, f.cause) for f in hit], [("nothing", "x-1.0-1")])

    def test_preexisting(self):
        _m, rows = run([pkg("a", needs=["gone"]), pkg("b", needs=["lost"])], [pkg("a", "2.0", needs=["gone"])])
        self.assertEqual([f.old for f in rows], [True, True])
        self.assertIn("OK", T.report("t", "stable", rows, {}))
        self.assertNotIn("gone", T.report("t", "stable", rows, {}))
        self.assertIn("gone", T.report("t", "stable", rows, {}, show_old=True))

    def test_ranges_and_epochs(self):
        e = P.evr_tuple
        self.assertTrue(T.overlap(">=", e("1"), "<", e("2")))
        self.assertFalse(T.overlap(">=", e("3"), "<", e("2")))
        self.assertFalse(T.overlap(">", e("2"), "<=", e("2")))
        self.assertTrue(T.overlap("<=", e("2"), "<=", e("1")))
        stable = [pkg("a", epoch="1"), pkg("x", needs=["a >= 1:1.0", "a = 1:1.0"])]
        self.assertEqual(found(stable, [pkg("a", epoch="1", rel="1", gives=["more"])], "requires"), [])

    def test_debug_packages_ignored(self):
        stable = [pkg("a", gives=["cap"]), pkg("x-debuginfo", source="x", needs=["cap"])]
        self.assertEqual(found(stable, [pkg("a", "2.0")], "requires"), [])


class SonameTest(unittest.TestCase):
    def test_stale(self):
        stable = [pkg("icu", gives=[OLD, "libicu.so.1(V1)(64bit)"]), pkg("app", needs=[OLD, "libicu.so.1(V1)(64bit)"]), pkg("tool", needs=[OLD])]
        _m, rows = run(stable, [pkg("icu", "2.0", gives=[NEW]), pkg("tool", rel="2", needs=[NEW])])
        self.assertEqual([(f.check, f.package, f.capability) for f in rows], [("soname", "app", OLD)])
        self.assertIn("now " + NEW, rows[0].reason)

    def test_kept_elsewhere(self):
        stable = [pkg("icu", gives=[OLD]), pkg("app", needs=[OLD])]
        self.assertEqual(run(stable, [pkg("icu", "2.0", gives=[NEW]), pkg("icu1", gives=[OLD])])[1], [])

    def test_unversioned_and_conditional(self):
        stable = [pkg("tcl", gives=["libtcl9.0.so()(64bit)"]), pkg("icu", gives=[OLD]),
                  pkg("app", needs=["libtcl9.0.so()(64bit)", "(%s if tcl)" % OLD])]
        side = [pkg("tcl", "2.0", gives=["libtcl9.1.so()(64bit)"]), pkg("icu", "2.0", gives=[NEW])]
        hit = found(stable, side, "soname")
        self.assertEqual(len(hit), 2)
        self.assertIn("now libtcl9.1.so()(64bit)", hit[1].reason)


class DowngradeTest(unittest.TestCase):
    def test_lower(self):
        merge, rows = run([pkg("a", "2.0")], [pkg("a", "1.0")])
        self.assertEqual([f.check for f in rows], ["downgrade"])
        self.assertEqual([p.label for p in merge.after], ["a-2.0-1"])

    def test_epoch(self):
        self.assertEqual(found([pkg("a", "2.0")], [pkg("a", "1.0", epoch="1")], "downgrade"), [])
        self.assertEqual(len(found([pkg("a", "1.0", epoch="1")], [pkg("a", "2.0")], "downgrade")), 1)

    def test_mixed_subpackage_epochs(self):
        def build(rel, sub):
            return [pkg("perl", rel=rel, epoch="4"), pkg("perl-x", sub, source="perl", build=("1.0", rel))]
        self.assertEqual(run(build("1", "3.0"), build("2", "3.1"))[1], [])
        hit = found(build("1", "3.0"), build("2", "2.0"), "downgrade")
        self.assertEqual([f.cause for f in hit], ["perl-4:1.0-2"])

    def test_same_build_is_ignored(self):
        merge, rows = run([pkg("a")], [pkg("a")])
        self.assertEqual((rows, merge.applied), ([], {}))


class SubpackageTest(unittest.TestCase):
    stable = [pkg("a"), pkg("a-doc", source="a")]

    def test_missing(self):
        hit = found(self.stable, [pkg("a", "2.0")], "subpackage")
        self.assertEqual([(f.capability, f.cause) for f in hit], [("a-doc", "a-2.0-1")])

    def test_covered(self):
        for side in ([pkg("a", "2.0", obsoletes=["a-doc < 2.0"])], [pkg("a", "2.0", gives=["a-doc"])],
                     [pkg("a", "2.0"), pkg("a-doc", "2.0")]):
            self.assertEqual(found(self.stable, side, "subpackage"), [])
        self.assertEqual(len(found(self.stable, [pkg("a", "2.0", obsoletes=["a-doc < 0.5"])], "subpackage")), 1)

    def test_arch_change(self):
        self.assertEqual(run(self.stable, [pkg("a", "2.0"), pkg("a-doc", "2.0", source="a", arch="noarch")])[1], [])


class FilesTest(unittest.TestCase):
    stable = [pkg("a", files=["/usr/bin/t", "dir:/usr/share/t"]), pkg("b")]

    def side(self, **kw):
        return [pkg("b", "2.0", files=["/usr/bin/t", "dir:/usr/share/t"], **kw)]

    def test_content(self):
        facts = {"a-1.0-1": {"/usr/bin/t": fact("a")}, "b-2.0-1": {"/usr/bin/t": fact("b")}}
        hit = found(self.stable, self.side(), "files", facts=facts)
        self.assertEqual([(f.package, f.capability, f.paths) for f in hit], [("b-2.0-1", "a", ["/usr/bin/t"])])
        facts["b-2.0-1"] = {"/usr/bin/t": fact("a")}
        self.assertEqual(found(self.stable, self.side(), "files", facts=facts), [])

    def test_type_and_ghost(self):
        self.assertEqual(len(found(self.stable, [pkg("b", "2.0", files=["/usr/share/t"])], "files")), 1)
        self.assertEqual(found(self.stable, [pkg("b", "2.0", files=["ghost:/usr/bin/t"])], "files"), [])

    def test_excluded(self):
        facts = {"a-1.0-1": {"/usr/bin/t": fact("a")}, "b-2.0-1": {"/usr/bin/t": fact("b")}}
        self.assertEqual(found(self.stable, self.side(conflicts=["a"]), "files", facts=facts), [])
        self.assertEqual(found(self.stable, self.side(obsoletes=["a < 2"]), "files", facts=facts), [])

    def test_preexisting(self):
        stable = [self.stable[0], pkg("b", files=["/usr/bin/t"])]
        facts = {"a-1.0-1": {"/usr/bin/t": fact("a")}, "b-1.0-1": {"/usr/bin/t": fact("b")},
                 "b-2.0-1": {"/usr/bin/t": fact("c")}}
        self.assertEqual([f.old for f in run(stable, self.side(), facts=facts)[1]], [True])

    def test_same_package_and_multilib(self):
        stable = [pkg("a", files=["/usr/bin/t"]), pkg("a", arch="i686", files=["/usr/bin/t"])]
        merge, rows = run(stable, [pkg("a", "2.0", files=["/usr/bin/t"]),
                                   pkg("a", "2.0", arch="i686", files=["/usr/bin/t"])])
        self.assertEqual((rows, len(merge.after)), ([], 2))
        self.assertEqual(T.clash(fact("a", color=1), fact("b", color=2)), "")
        self.assertEqual(T.clash(fact("a", color=2), fact("b", color=2)), "different content")
        self.assertEqual(T.clash(fact(kind=stat.S_IFLNK, link="x"), fact(kind=stat.S_IFLNK, link="y")),
                         "different symlink targets")


class Forms:
    def _boot_records(self, spec, extra, arch=None):
        names = ["a"] if extra else ["a", "a-gui"]
        return [{"name": n, "evr": ("0", "2.0", "1")} for n in names]


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.merge, _rows = run([pkg("a")], [pkg("a", "2.0")])
        self.boot = {"job": 1, "plan": 9, "created": 10, "bootstrap": True}
        self.full = {"job": 2, "plan": 9, "created": 20, "bootstrap": False}

    def test_history(self):
        left = T.bootstrap_leftovers(self.merge, lambda s, a: [self.boot])
        self.assertIn("chain 9", left["a"][0])
        self.assertEqual(T.bootstrap_leftovers(self.merge, lambda s, a: [self.full, self.boot]), {})

    def test_forms(self):
        spec = P.Spec("a", evr=("0", "2.0", "1"), arches=["x86_64"])
        build = self.merge.new_builds["a"]
        self.assertEqual(T.full_only(Forms(), spec, "x86_64", build), ["a-gui"])
        left = T.bootstrap_leftovers(self.merge, forms=lambda s, a, b: T.full_only(Forms(), spec, a, b))
        self.assertEqual(left["a"][1], ["a-gui"])
        older, _rows = run([], [pkg("a", "1.5")])
        self.assertEqual(T.full_only(Forms(), spec, "x86_64", older.new_builds["a"]), [])

    def test_confirm(self):
        build = self.merge.new_builds["a"]
        data = {"/api/builds/jobs/1/attempts": [{"id": 5, "status": "success"}],
                "/api/builds/attempts/5/artifacts": [{"filename": "a-2.0-1.src.rpm"}],
                "/api/logs/attempts/5/files": {"files": [{"name": "rebuild/mock_output.log"}]},
                "/api/logs/attempts/5/files/rebuild/mock_output.log": "mock starting, args: mock --define 'bootstrap 1'"}
        self.assertTrue(T.built_as_bootstrap(data.get, self.boot, build))
        data["/api/logs/attempts/5/files/rebuild/mock_output.log"] = "mock starting, args: mock --rebuild"
        self.assertFalse(T.built_as_bootstrap(data.get, self.boot, build))
        self.assertTrue(T.built_as_bootstrap({}.get, self.boot, build))

    def test_combined(self):
        rows = []
        for arch, job in (("x86_64", 1), ("aarch64", 2)):
            rows += run([], [pkg("a")], arch=arch,
                        boots={"a": ("job %d in chain 9 was a bootstrap build and no full build finished" % job, [])})[1]
        rows = T.combine(rows)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].arches, ["x86_64", "aarch64"])
        self.assertIn("jobs 1, 2", rows[0].reason)


class Cli:
    def _side_tag_repo_dirs(self, tag):
        return [tag]

    def _repo_url(self, base, release, tag, arch):
        return "%s/%s/%s/%s" % (base, release, tag, arch)


def publish(folder, packages):
    (folder / "repodata").mkdir(parents=True)
    rows = ""
    for kind, blob in (("primary", primary(packages)), ("filelists", filelists(packages))):
        data = gzip.compress(blob)
        (folder / "repodata" / (kind + ".xml.gz")).write_bytes(data)
        rows += '<data type="%s"><checksum>%s</checksum><location href="repodata/%s.xml.gz"/></data>' % (
            kind, hashlib.sha256(data).hexdigest(), kind)
    (folder / "repodata" / "repomd.xml").write_text('<repomd xmlns="%s">%s</repomd>' % (P._NS["m"], rows))


class CommandTest(unittest.TestCase):
    def invoke(self, side, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            publish(root / "rel" / "stable" / "x86_64", [pkg("a")])
            publish(root / "rel" / "tag" / "x86_64", side)
            group = click.Group()
            plancmd.register(group, Cli())
            with mock.patch.object(plancmd, "CACHE", root / "cache"), \
                    mock.patch.object(plancmd, "_boot_sources", lambda *a: (None, None, None, None)):
                return CliRunner().invoke(group, ["plan", "sidetag-check", "--release", "rel", "--side-tag", "tag",
                                                  "--arch", "x86_64", "--repo-base", root.as_uri(), *extra])

    def test_clean(self):
        result = self.invoke([pkg("a", "2.0")])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("OK", result.output)

    def test_failure(self):
        result = self.invoke([pkg("a", "0.5")])
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("FAILED", result.output)

    def test_json(self):
        result = self.invoke([pkg("a", "0.5")], "--json")
        data = json.loads(result.output[result.output.index("{"):])
        self.assertEqual((result.exit_code, data["ok"], data["counts"]["downgrade"]), (1, False, 1))


class Store(dict):
    def __init__(self, specs):
        super().__init__(specs)
        self.light = self

    def load(self, name):
        return self[name]

    def done(self, name, repos):
        return P.published(self[name], repos)


class Resolver:
    def refresh(self, spec):
        pass


class Planner(Forms):
    finish_bootstrap = P.Planner.finish_bootstrap
    prepare = P.Planner.prepare

    def __init__(self, specs, repos):
        self.specs, self.repos = specs, repos
        self.force, self.finishing, self.fresh_notes, self.boot_brs = set(), set(), {}, {}
        self.resolver, self.dynamic = Resolver(), False

    def published_incomplete(self, name):
        return []


class Response:
    def __init__(self, body):
        self.status_code, self.body = 200, body
        self.headers = {"content-type": "text/plain" if isinstance(body, str) else "application/json"}
        self.text = body

    def json(self):
        return self.body


class History(Cli):
    def __init__(self, jobs, groups):
        self.jobs, self.groups = jobs, groups

    def get_api_url(self):
        return "api"

    def get_token(self):
        return ""

    def _side_tag_info(self, api, tag):
        return tag, 1

    def http_json(self, method, api, path, token=None, params=None):
        if path == "/api/builds":
            return {"items": self.jobs, "total": len(self.jobs)}
        return {"groups": self.groups}

    def http_request_raw(self, method, api, path, timeout=None):
        if path.endswith("/attempts"):
            return Response([{"id": 7, "status": "success"}])
        if path.endswith("/artifacts"):
            return Response([{"filename": "a-2.0-1.src.rpm"}])
        if path.endswith("/files"):
            return Response({"files": [{"name": "rebuild/mock_output.log"}]})
        return Response("mock starting, args: mock --define 'bootstrap 1'")


def job(number, name, layer):
    return {"id": number, "package_name": name, "architecture": "x86_64", "rpmbuild_plan_id": 9,
            "rpmbuild_layer_index": layer, "created_at": "2026-12-29T0%d:00:00Z" % number,
            "completed_at": "2026-12-29T0%d:10:00Z" % number}


class FullBuildTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        stable, side = [pkg("a"), pkg("b")], [pkg("a", "2.0"), pkg("b", "2.0")]
        publish(root / "stable", stable)
        publish(root / "tag", side)
        patch = mock.patch.object(plancmd, "CACHE", root / "cache")
        patch.start()
        self.addCleanup(patch.stop)
        base = P.parse_primary(io.BytesIO(primary(stable)))
        base.base = True
        self.repos = {"x86_64": P.merge_repos([base, P.parse_primary(io.BytesIO(primary(side)))])}
        self.store = Store({n: P.Spec(n, evr=("0", "2.0", "1"), arches=["x86_64"], rpm_name=n) for n in "ab"})
        self.planner = Planner(self.store, self.repos)
        self.urls = {"x86_64": [(root / "stable").as_uri(), (root / "tag").as_uri()]}

    def unfinished(self, jobs, groups=(("a", "b"), ("a",))):
        cli = History(jobs, [list(g) for g in groups])
        ctx = plancmd.Context.__new__(plancmd.Context)
        ctx.cli, ctx.side_tag, ctx._jobs, ctx._plan_groups = cli, "tag", None, {}
        ctx.urls, ctx.specs = self.urls, self.store
        return plancmd.unfinished_bootstraps(cli, ctx, self.planner, 2)

    def test_leftover_bootstrap_gets_full_build(self):
        left = self.unfinished([job(1, "a", 0), job(2, "b", 0)])
        self.assertEqual(list(left), ["a"])
        self.assertIsNone(self.planner.prepare("a"))
        self.assertEqual(plancmd.schedule_full_builds(self.planner, left, ["b"], True), ["b", "a"])
        self.assertEqual(self.planner.prepare("a").name, "a")
        self.assertIn("a", self.planner.force)
        self.assertIn("chain 9", self.planner.fresh_notes["a"])
        self.assertIsNone(self.planner.prepare("b"))

    def test_consumers_keep_using_the_published_build(self):
        self.planner.finish_bootstrap("a", "job 1")
        self.planner.arches, self.planner.dynamic_cache = ["x86_64"], {}
        self.planner.own_requirements = lambda spec, dynamic=None: {"x86_64": ["a"]}
        self.planner.resolver.spec_providers = lambda *a: {"a"}
        self.planner.resolver.served = lambda *a: True
        graph = {"a": set(), "b": set()}
        self.assertEqual(P.Planner.chain_br_providers(self.planner, "b", graph), set())
        self.planner.resolver.served = lambda *a: False
        self.assertEqual(P.Planner.chain_br_providers(self.planner, "b", graph), {"a"})

    def test_finished_full_build_stays_out(self):
        self.assertEqual(self.unfinished([job(1, "a", 0), job(2, "a", 1)]), {})

    def test_exact_selection(self):
        left = self.unfinished([job(1, "a", 0)])
        self.assertEqual(plancmd.schedule_full_builds(self.planner, left, ["b"], False), ["b"])
        self.assertEqual(self.planner.force, set())
        self.assertEqual(plancmd.schedule_full_builds(self.planner, left, ["a"], False), ["a"])
        self.assertEqual(self.planner.force, {"a"})

    def test_bumped_spec_is_not_forced(self):
        self.store["a"].evr = ("0", "2.0", "2")
        left = self.unfinished([job(1, "a", 0)])
        self.assertEqual(plancmd.schedule_full_builds(self.planner, left, [], True), ["a"])
        self.assertEqual(self.planner.force, set())

    def test_missing_history_stops(self):
        with mock.patch.object(History, "_side_tag_info", lambda *a: ("tag", None)):
            with self.assertRaises(click.ClickException):
                self.unfinished([])


if __name__ == "__main__":
    unittest.main()
