# Copyright (C) 2026 Oreon HQ
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cabal
import planner as P


def make_spec(name, brs=(), binaries=None, version="1.0", release="1.or11", arches=("x86_64", "aarch64"),
              flags=(), dynamic=False, chain_deps=()):
    spec = P.Spec(name)
    spec.path = "/nonexistent/%s/%s.spec" % (name, name)
    spec.evr = ("0", version, release)
    spec.arches = list(arches)
    spec.brs = {arch: list(brs) for arch in arches}
    names = binaries if binaries is not None else [name]
    spec.binaries = [{"name": item, "evr": ["0", version, release],
                      "provides": [[item, "=", "%s-%s" % (version, release)]], "files": []} for item in names]
    spec.flags = list(flags)
    spec.dynamic = dynamic
    spec.chain_deps = list(chain_deps)
    return spec


def make_repo(provides=None, sources=None):
    repo = P.Repo()
    for name, entries in (provides or {}).items():
        repo.provides[name] = entries
    for name, evrs in (sources or {}).items():
        repo.sources[name] = set(evrs)
    return repo


class FakeTool:
    cli = None
    root = tempfile.gettempdir()
    cache_dir = Path(tempfile.gettempdir())


class TestPlanner(P.Planner):
    alternates = {}

    def own_requirements(self, spec, extra=(), dynamic=None):
        if extra:
            return {arch: list(self.alternates.get(spec.name, ())) for arch in spec.arches}
        return super().own_requirements(spec, extra, dynamic)


class MemStore(dict):
    @property
    def full(self):
        return self

    def load(self, name):
        return self[name]

    def done(self, name, repos):
        return P.published(self[name], repos)

    def evr(self, name):
        spec = self[name]
        return (spec.evr, getattr(spec, "rpm_name", None) or name, "")


def build(specs, repo=None, alternates=None):
    repos = {"x86_64": repo or make_repo(), "aarch64": repo or make_repo()}
    table = MemStore({spec.name: spec for spec in specs})
    planner = TestPlanner(FakeTool(), table, repos, ["x86_64", "aarch64"], dynamic=False)
    planner.alternates = alternates or {}
    return planner


class AtomTests(unittest.TestCase):
    def test_evr(self):
        self.assertEqual(P.evr_tuple("2:1.4-3.or11"), ("2", "1.4", "3.or11"))
        self.assertEqual(P.evr_tuple("1.4"), ("0", "1.4", ""))

    def test_compare_ignores_missing_release(self):
        self.assertEqual(P.evr_compare(("0", "1.0", "5"), ("0", "1.0", "")), 0)
        self.assertGreater(P.evr_compare(("0", "1.1", "1"), ("0", "1.0", "")), 0)

    def test_split_atom(self):
        self.assertEqual(P.split_atom("pkgconfig(glib-2.0) >= 2.52"), ("pkgconfig(glib-2.0)", ">=", ("0", "2.52", "")))
        self.assertEqual(P.split_atom("gcc"), ("gcc", None, None))

    def test_repo_versions(self):
        repo = make_repo({"foo": [("=", ("0", "1.5", "1.or11"))], "bare": [(None, None)]})
        self.assertTrue(repo.satisfies("foo", ">=", ("0", "1.4", "")))
        self.assertFalse(repo.satisfies("foo", ">=", ("0", "1.6", "")))
        self.assertTrue(repo.satisfies("bare", ">=", ("0", "9", "")))
        self.assertFalse(repo.satisfies("missing", None, None))

    def test_rich_tokenizer_keeps_parens_in_names(self):
        tokens = P.tokenize_rich("(pkgconfig(foo) >= 1 or (bar if baz))")
        self.assertEqual(tokens[:3], ["(", "pkgconfig(foo)", ">="])
        self.assertIn("baz", tokens)

    def test_rich_or_uses_repo_first(self):
        repo = make_repo({"a": [(None, None)]})
        planner = build([make_spec("x")], repo)
        result = planner.resolver.requirement("(a or b)", "x86_64")
        self.assertTrue(result.repo_ok)
        self.assertFalse(result.unresolved)

    def test_rich_and_needs_both(self):
        repo = make_repo({"a": [(None, None)]})
        planner = build([make_spec("x")], repo)
        result = planner.resolver.requirement("(a and b)", "x86_64")
        self.assertEqual(result.unresolved, {"b"})

    def test_rich_with_needs_single_provider_for_both_clauses(self):
        repo = make_repo({"crate(term/default)": [("=", ("0", "1.2.1", ""))]})
        specs = [make_spec("rust-app", ["(crate(term/default) >= 0.7.0 with crate(term/default) < 0.8.0~)"]),
                 make_spec("rust-term0.7", binaries=["rust-term0.7+default-devel"], version="0.7.0")]
        plan = build(specs, repo).plan(["rust-app", "rust-term0.7"])
        self.assertEqual(plan.chain, "rust-term0.7 : rust-app")

    def test_rich_with_satisfied_by_one_provider(self):
        repo = make_repo({"crate(term/default)": [("=", ("0", "0.7.0", ""))]})
        specs = [make_spec("rust-app", ["(crate(term/default) >= 0.7.0 with crate(term/default) < 0.8.0~)"])]
        plan = build(specs, repo).plan(["rust-app"])
        self.assertEqual(plan.chain, "rust-app")

    def test_rich_with_python_dist_range(self):
        repo = make_repo({"python3dist(cssselect)": [("=", ("0", "2.0", ""))]})
        specs = [make_spec("python-cssselect", binaries=["python3-cssselect"], version="1.5"),
                 make_spec("app", ["(python3dist(cssselect) < 2~~ with python3dist(cssselect) >= 1.2)"])]
        plan = build(specs, repo).plan(["app", "python-cssselect"])
        self.assertEqual(plan.chain, "python-cssselect : app")

    def test_rich_with_crate_default_feature_fallback(self):
        repo = make_repo({"crate(foldhash)": [("=", ("0", "0.2.0", ""))]})
        specs = [make_spec("rust-app", ["(crate(foldhash) >= 0.1.2 with crate(foldhash) < 0.2.0~)"]),
                 make_spec("rust-foldhash0.1", binaries=["rust-foldhash0.1-devel"], version="0.1.5")]
        plan = build(specs, repo).plan(["rust-app", "rust-foldhash0.1"])
        self.assertEqual(plan.chain, "rust-foldhash0.1 : rust-app")


class OrderTests(unittest.TestCase):
    def test_provider_first(self):
        specs = [make_spec("app", ["libfoo-devel"]), make_spec("libfoo", binaries=["libfoo", "libfoo-devel"])]
        plan = build(specs).plan(["app", "libfoo"])
        self.assertEqual(plan.chain, "libfoo : app")

    def test_repo_satisfied_has_no_edge(self):
        repo = make_repo({"libfoo-devel": [("=", ("0", "1.0", "1.or11"))]},
                         sources={"libfoo": {("0", "1.0", "1.or11")}})
        specs = [make_spec("app", ["libfoo-devel >= 1.0"]), make_spec("libfoo", binaries=["libfoo", "libfoo-devel"])]
        plan = build(specs, repo).plan(["app", "libfoo"])
        self.assertEqual(plan.chain, "app")

    def test_repo_satisfied_but_spec_unpublished_makes_edge(self):
        repo = make_repo({"libfoo-devel": [("=", ("0", "1.0", "1.or11"))]})
        specs = [make_spec("app", ["libfoo-devel >= 1.0"], chain_deps=["libfoo"]),
                 make_spec("libfoo", binaries=["libfoo", "libfoo-devel"], version="1.1")]
        plan = build(specs, repo).plan(["app", "libfoo"])
        self.assertEqual(plan.chain, "libfoo : app")

    def test_chain_deps_edge_dropped_when_dep_not_rebuilt(self):
        repo = make_repo({"libfoo-devel": [("=", ("0", "1.0", "1.or11"))]},
                         sources={"libfoo": {("0", "1.1", "1.or11")}})
        specs = [make_spec("app", ["libfoo-devel >= 1.0"], chain_deps=["libfoo"]),
                 make_spec("libfoo", binaries=["libfoo", "libfoo-devel"], version="1.1")]
        plan = build(specs, repo).plan(["app", "libfoo"])
        self.assertEqual(plan.chain, "app")

    def test_version_too_old_in_repo_makes_edge(self):
        repo = make_repo({"libfoo-devel": [("=", ("0", "1.0", "1.or11"))]})
        specs = [make_spec("app", ["libfoo-devel >= 2.0"]),
                 make_spec("libfoo", binaries=["libfoo", "libfoo-devel"], version="2.0")]
        plan = build(specs, repo).plan(["app", "libfoo"])
        self.assertEqual(plan.chain, "libfoo : app")

    def test_seed_pulls_in_provider(self):
        specs = [make_spec("app", ["libfoo-devel"]), make_spec("libfoo", binaries=["libfoo", "libfoo-devel"])]
        plan = build(specs).plan(["app"])
        self.assertEqual(plan.chain, "libfoo : app")

    def test_published_current_is_skipped(self):
        specs = [make_spec("libfoo")]
        repo = make_repo({}, {"libfoo": [("0", "1.0", "1.or11")]})
        plan = build(specs, repo).plan(["libfoo"])
        self.assertEqual(plan.chain, "")
        self.assertIn("libfoo", plan.done)

    def test_spec_newer_than_published_build_rebuilds(self):
        specs = [make_spec("libfoo")]
        repo = make_repo({}, {"libfoo": [("0", "1.0", "1.or11")]})
        planner = build(specs, repo)
        for arch in ("x86_64", "aarch64"):
            planner.repos[arch].build_times[("libfoo", ("0", "1.0", "1.or11"))] = 100
        planner.commit_ts = lambda name: 200
        plan = planner.plan(["libfoo"])
        self.assertEqual(plan.chain, "libfoo")
        self.assertNotIn("libfoo", plan.done)
        self.assertIn("spec changed after the last published build", plan.notes["libfoo"])

    def test_spec_older_than_published_build_stays_done(self):
        specs = [make_spec("libfoo")]
        repo = make_repo({}, {"libfoo": [("0", "1.0", "1.or11")]})
        planner = build(specs, repo)
        for arch in ("x86_64", "aarch64"):
            planner.repos[arch].build_times[("libfoo", ("0", "1.0", "1.or11"))] = 200
        planner.commit_ts = lambda name: 100
        plan = planner.plan(["libfoo"])
        self.assertEqual(plan.chain, "")
        self.assertIn("libfoo", plan.done)

    def test_published_provider_missing_provide_is_rebuilt(self):
        repo = make_repo({"crate(termlib)": [("=", ("0", "1.0", "1.or11"))]},
                         {"rust-termlib": [("0", "1.0", "1.or11")]})
        specs = [make_spec("app", ["(crate(termlib/default) >= 1.0 with crate(termlib/default) < 2.0~)"]),
                 make_spec("rust-termlib", binaries=["rust-termlib-devel", "rust-termlib+default-devel"])]
        plan = build(specs, repo).plan(["app", "rust-termlib"])
        self.assertEqual(plan.chain, "rust-termlib : app")
        self.assertNotIn("rust-termlib", plan.done)
        self.assertIn("lacks provides the current spec generates", plan.notes["rust-termlib"])

    def test_underscore_versioned_crate_matches_base_name(self):
        specs = [make_spec("rust-hash32_0.3", binaries=["rust-hash32_0.3-devel", "rust-hash32_0.3+default-devel"],
                           version="0.3.1")]
        planner = build(specs)
        planner.resolver.refresh(specs[0])
        result = planner.resolver.requirement("(crate(hash32/default) >= 0.3.0 with crate(hash32/default) < 0.4.0~)", "x86_64")
        self.assertEqual(result.owners, {"rust-hash32_0.3"})

    def test_unresolved_blocks_and_cascades(self):
        specs = [make_spec("app", ["libfoo-devel"]), make_spec("top", ["app"], binaries=["top"])]
        specs[0].binaries[0]["name"] = "app"
        plan = build(specs).plan(["app", "top"])
        self.assertEqual(plan.chain, "")
        self.assertIn("app", plan.blocked)
        self.assertTrue(any("nothing provides libfoo-devel" in reason for reason in plan.blocked["app"]))
        self.assertTrue(plan.blocked["top"][0].startswith("blocked prerequisite"))

    def test_blocked_package_does_not_hold_back_others(self):
        specs = [make_spec("good"), make_spec("bad", ["nothing-here"])]
        plan = build(specs).plan(["good", "bad"])
        self.assertEqual(plan.chain, "good")
        self.assertIn("bad", plan.blocked)

    def test_python_dist_provider_by_binary_name(self):
        specs = [make_spec("python-foo", binaries=["python3-foo"]), make_spec("app", ["python3dist(foo) >= 1.0"])]
        plan = build(specs).plan(["app", "python-foo"])
        self.assertEqual(plan.chain, "python-foo : app")

    def test_crate_provider_with_compat_name(self):
        specs = [make_spec("rust-hashbrown0.15", binaries=["rust-hashbrown0.15-devel"], version="0.15.5"),
                 make_spec("rust-app", ["crate(hashbrown) >= 0.15"])]
        plan = build(specs).plan(["rust-app", "rust-hashbrown0.15"])
        self.assertEqual(plan.chain, "rust-hashbrown0.15 : rust-app")

    def test_perl_module_provider(self):
        specs = [make_spec("perl-Foo-Bar", binaries=["perl-Foo-Bar"]), make_spec("perl-Baz", ["perl(Foo::Bar::Deep)"])]
        plan = build(specs).plan(["perl-Baz", "perl-Foo-Bar"])
        self.assertEqual(plan.chain, "perl-Foo-Bar : perl-Baz")

    def test_spec_error_is_reported(self):
        broken = P.Spec("broken")
        broken.error = "line 4: Illegal char"
        plan = build([broken, make_spec("fine")]).plan(["broken", "fine"])
        self.assertEqual(plan.chain, "fine")
        self.assertIn("spec error", plan.blocked["broken"][0])


class CycleTests(unittest.TestCase):
    def setUp(self):
        self.switch = P.has_switch
        P.has_switch = lambda spec: True

    def tearDown(self):
        P.has_switch = self.switch

    def test_bootstrap_without_switch_is_blocked(self):
        P.has_switch = lambda spec: False
        specs = [make_spec("a", ["b"], flags=["bootstrap"]), make_spec("b", ["a"])]
        plan = build(specs, alternates={"a": []}).plan(["a", "b"])
        self.assertIn("oreon_bootstrap", plan.blocked["a"][0])

    def test_bootstrap_lists_package_twice(self):
        specs = [make_spec("a", ["b"], flags=["bootstrap"]), make_spec("b", ["a"])]
        planner = build(specs, alternates={"a": []})
        plan = planner.plan(["a", "b"])
        self.assertEqual(plan.chain, "a : b : a")
        self.assertIn("a", plan.notes)
        self.assertEqual(plan.bootstrap["a"], ["--with", "bootstrap"])

    def test_buildroot_replacement_goes_first_with_bootstrapped_deps(self):
        curl = make_spec("curl", ["libpsl"], binaries=["curl", "libcurl"], flags=["bootstrap"])
        curl.obsoletes = ["libcurl-minimal", "libcurl"]
        specs = [make_spec("rust", ["rust"], flags=["bootstrap"]), make_spec("gnupg2", ["rust"]),
                 make_spec("libpsl", ["gnupg2"], flags=["bootstrap"]), curl, make_spec("x", ["rust"])]
        planner = build(specs, alternates={"rust": [], "libpsl": [], "curl": ["libpsl"]})
        self.assertEqual(planner.replaced("curl"), ["libcurl-minimal"])
        plan = planner.plan(["rust", "gnupg2", "libpsl", "curl", "x"])
        self.assertEqual(plan.chain, "rust : gnupg2 : libpsl : curl : rust : x")
        self.assertEqual(plan.bootstrap, {"rust": ["--with", "bootstrap"]})
        self.assertIn("libcurl-minimal", plan.notes["curl"])

    def test_obsoletes_built_in_tree_is_not_a_replacement(self):
        new = make_spec("new", ["x"])
        new.obsoletes = ["old"]
        plan = build([make_spec("x"), make_spec("old"), new]).plan(["x", "new"])
        self.assertEqual(plan.chain, "x : new")

    def test_plain_early_replacement_is_not_repeated(self):
        audit = make_spec("audit", ["dep"], flags=["bootstrap"])
        audit.obsoletes = ["audit-libs"]
        specs = [make_spec("dep"), audit, make_spec("x", ["audit"])]
        plan = build(specs, alternates={"audit": ["dep"]}).plan(["dep", "audit", "x"])
        self.assertEqual(plan.chain, "dep : audit : x")
        self.assertNotIn("audit", plan.bootstrap)

    def test_replacement_on_bootstrapped_dep_is_not_repeated(self):
        tool = make_spec("tool", ["sig"], flags=["bootstrap"])
        sig = make_spec("sig", ["tool"])
        lib = make_spec("lib", ["tool", "base"], flags=["bootstrap"])
        lib.obsoletes = ["lib-old"]
        other = make_spec("other", ["tool", "lib"], flags=["bootstrap"])
        other.obsoletes = ["other-old"]
        specs = [tool, sig, lib, other, make_spec("base"), make_spec("x", ["lib"])]
        planner = build(specs, alternates={"tool": [], "lib": ["tool"], "other": ["tool", "lib"]})
        plan = planner.plan(["tool", "sig", "lib", "other", "base", "x"])
        self.assertEqual(plan.bootstrap, {"tool": ["--with", "bootstrap"]})
        names = [name for layer in plan.layers for name in layer]
        self.assertEqual(sorted(names), sorted(["tool#boot", "tool", "sig", "lib", "other", "base", "x"]))
        self.assertLess(names.index("lib"), names.index("sig"))
        self.assertLess(names.index("other"), names.index("sig"))

    def stale_setup(self, carried):
        dep = make_spec("dep", flags=["bootstrap"], brs=["base"])
        lib = make_spec("lib", ["dep"], binaries=["lib"], flags=["bootstrap"])
        lib.obsoletes = ["lib-old"]
        other = make_spec("other")
        other.obsoletes = ["other-old"]
        repo = make_repo()
        repo.binaries["lib"] = "lib"
        repo.obsoletes["lib"] = set(carried)
        specs = [make_spec("base", ["dep"]), dep, lib, other, make_spec("x")]
        return build(specs, repo, alternates={"dep": [], "lib": ["dep"]}).plan(["base", "dep", "lib", "other", "x"])

    def test_stale_replacement_leads_the_chain(self):
        plan = self.stale_setup([])
        self.assertEqual(plan.chain, "dep : lib : other : base x : dep")
        self.assertNotIn("lib", plan.bootstrap)
        self.assertEqual(plan.bootstrap["dep"], ["--with", "bootstrap"])

    def test_published_replacement_with_same_obsoletes_is_not_stale(self):
        plan = self.stale_setup(["lib-old"])
        self.assertEqual(plan.chain, "dep other : lib : base x : dep")

    def test_replacements_share_the_first_layer(self):
        a, b = make_spec("a"), make_spec("b")
        a.obsoletes, b.obsoletes = ["a-old"], ["b-old"]
        plan = build([a, b, make_spec("x")]).plan(["a", "b", "x"])
        self.assertEqual(plan.chain, "a b : x")

    def base_side(self):
        base = make_repo({"mod": [("=", ("0", "1.0", "1.or11"), "mod")],
                          "python3.15dist(mod)": [("=", ("0", "1.0", None), "mod")]})
        base.binaries["mod"] = "mod"
        base.base = True
        side = make_repo()
        return P.merge_repos([base, side])

    def test_base_branch_only_provider_waits_for_chain_build(self):
        specs = [make_spec("tool", ["mod"], version="2.0"), make_spec("mod", version="2.0")]
        plan = build(specs, self.base_side()).plan(["tool", "mod"])
        self.assertEqual(plan.chain, "mod : tool")

    def test_base_branch_provider_counts_when_not_in_chain(self):
        specs = [make_spec("tool", ["mod"], version="2.0"), make_spec("mod")]
        plan = build(specs, self.base_side()).plan(["tool"])
        self.assertEqual(plan.chain, "tool")

    def test_base_branch_non_module_provider_counts(self):
        repo = self.base_side()
        del repo.provides["python3.15dist(mod)"]
        specs = [make_spec("tool", ["mod"], version="2.0"), make_spec("mod", version="2.0")]
        self.assertEqual(build(specs, repo).plan(["tool", "mod"]).chain, "mod tool")

    def test_base_branch_interpreter_dependent_provider_waits(self):
        repo = self.base_side()
        del repo.provides["python3.15dist(mod)"]
        repo.provides["python(abi)"] = [("=", ("0", "3.15", None), "python3")]
        repo.requires["mod"] = [("python3", None, None)]
        specs = [make_spec("tool", ["mod"], version="2.0"), make_spec("mod", version="2.0")]
        self.assertEqual(build(specs, repo).plan(["tool", "mod"]).chain, "mod : tool")

    def test_merge_keeps_obsoletes(self):
        a, b = P.Repo(), P.Repo()
        b.obsoletes["x"] = {"y"}
        self.assertEqual(P.merge_repos([a, b]).obsoletes, {"x": {"y"}})

    def test_obsoletes_parser(self):
        raw = "Obsoletes: libcurl-minimal < 9\nObsoletes: a, b >= 1\nObsoletes: %{name}-old\n"
        self.assertEqual(P.obsoleted_names(raw), ["libcurl-minimal", "a", "b"])

    def test_cycle_without_option_is_blocked_not_dropped_silently(self):
        specs = [make_spec("a", ["b"]), make_spec("b", ["a"])]
        plan = build(specs).plan(["a", "b"])
        self.assertEqual(plan.chain, "")
        self.assertIn("dependency cycle", plan.blocked["a"][0])

    def test_bootstrap_does_not_work_if_cycle_stays(self):
        specs = [make_spec("a", ["b"], flags=["bootstrap"]), make_spec("b", ["a"])]
        planner = build(specs, alternates={"a": ["b"]})
        plan = planner.plan(["a", "b"])
        self.assertEqual(plan.chain, "")

    def test_two_package_bootstrap_ring(self):
        specs = [make_spec("a", ["b"], flags=["perl_bootstrap"]), make_spec("b", ["c"], flags=["perl_bootstrap"]),
                 make_spec("c", ["a"])]
        planner = build(specs, alternates={"a": [], "b": []})
        plan = planner.plan(["a", "b", "c"])
        names = [name for layer in plan.chain.split(" : ") for name in layer.split()]
        self.assertTrue(len(plan.blocked) == 0)
        self.assertEqual(sorted(set(names)), ["a", "b", "c"])
        self.assertGreaterEqual(len(names), 4)

    def test_tarjan(self):
        parts = P.tarjan({"a": {"b"}, "b": {"a"}, "c": {"a"}, "d": set()})
        self.assertIn(["a", "b"], parts)
        self.assertEqual(len(parts), 3)


class GroupTests(unittest.TestCase):
    def test_default_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            groups = P.Groups(folder)
            self.assertEqual(groups.of(make_spec("rust-serde")), "rust-crates")
            self.assertEqual(groups.of(make_spec("python-requests")), "python")
            self.assertEqual(groups.of(make_spec("kf6-kio")), "kde")
            self.assertEqual(groups.of(make_spec("whatever")), "misc")

    def test_file_beats_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "python-foo").mkdir()
            (Path(folder) / "python-foo" / "chain.group").write_text("tools\n")
            self.assertEqual(P.Groups(folder).of(make_spec("python-foo")), "tools")

    def test_split_reports_needs(self):
        specs = [make_spec("rust-a", ["libfoo-devel"]), make_spec("libfoo", binaries=["libfoo", "libfoo-devel"])]
        plan = build(specs).plan(["rust-a", "libfoo"])
        group_of = {"rust-a": "rust-crates", "libfoo": "misc"}
        layers, needs = P.split_by_group(plan, group_of, {"rust-crates"})
        self.assertEqual(layers, [["rust-a"]])
        self.assertEqual(needs, {"misc": ["libfoo"]})
        layers, needs = P.split_by_group(plan, group_of, {"rust-crates"}, with_prereqs=True)
        self.assertEqual(P.chain_text(layers), "libfoo : rust-a")


class FileTests(unittest.TestCase):
    def test_files_provides(self):
        text = (
            "%files devel\n%{_libdir}/libfoo.so\n/usr/lib64/pkgconfig/foo.pc\n/usr/lib64/cmake/Foo/FooConfig.cmake\n"
            "%dir /usr/include/foo\n%exclude /usr/lib64/skip.a\n%files\n/usr/lib64/libfoo.so.3\n/usr/bin/foo\n"
            "%changelog\n* x\n")
        found = P.files_provides(text, "foo", "x86_64")
        self.assertIn("pkgconfig(foo)", found["foo-devel"])
        self.assertIn("cmake(Foo)", found["foo-devel"])
        self.assertIn("libfoo.so.3()(64bit)", found["foo"])
        self.assertIn("/usr/bin/foo", found["foo"])
        self.assertNotIn("/usr/lib64/skip.a", found["foo-devel"])

    def test_binary_name(self):
        self.assertEqual(P.binary_name("devel", "foo"), "foo-devel")
        self.assertEqual(P.binary_name("-n bar-libs", "foo"), "bar-libs")
        self.assertEqual(P.binary_name("", "foo"), "foo")
        self.assertEqual(P.binary_name("-f files.list", "foo"), "foo")

    def test_arch_applies(self):
        self.assertFalse(P.arch_applies("ExclusiveArch: x86_64\n", "aarch64"))
        self.assertTrue(P.arch_applies("ExclusiveArch: x86_64 aarch64\n", "aarch64"))
        self.assertFalse(P.arch_applies("ExcludeArch: aarch64\n", "aarch64"))

    def test_spec_flags(self):
        flags = P.spec_flags("%bcond_with bootstrap\n%bcond check 1\n%bcond_without perl_X_enables_y_test\n")
        self.assertIn("bootstrap", flags)
        self.assertIn("check", flags)
        self.assertIn("bcond:perl_X_enables_y_test", flags)
        self.assertEqual(P.alt_args(make_spec("x", flags=flags)),
                         ["--without", "check", "--with", "bootstrap", "--without", "perl_X_enables_y_test"])


PRIMARY = b"""<?xml version="1.0"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">
<package type="rpm"><name>foo-devel</name><arch>x86_64</arch><version epoch="0" ver="1.2" rel="3.or11"/>
<format><rpm:sourcerpm>foo-1.2-3.or11.src.rpm</rpm:sourcerpm>
<rpm:provides><rpm:entry name="foo-devel" flags="EQ" epoch="0" ver="1.2" rel="3.or11"/>
<rpm:entry name="pkgconfig(foo)"/></rpm:provides><file>/usr/bin/foo</file></format></package>
</metadata>"""


class RepoParseTests(unittest.TestCase):
    def test_parse_primary(self):
        repo = P.parse_primary(io.BytesIO(PRIMARY))
        self.assertEqual(repo.sources["foo"], {("0", "1.2", "3.or11")})
        self.assertTrue(repo.satisfies("pkgconfig(foo)", None, None))
        self.assertTrue(repo.satisfies("foo-devel", ">=", ("0", "1.0", "")))
        self.assertTrue(repo.satisfies("/usr/bin/foo", None, None))
        self.assertEqual(repo.binaries["foo-devel"], "foo")

    def test_published(self):
        spec = make_spec("foo", version="1.2", release="3.or11")
        repo = P.parse_primary(io.BytesIO(PRIMARY))
        self.assertTrue(P.published(spec, {"x86_64": repo, "aarch64": repo}))
        self.assertFalse(P.published(make_spec("foo", version="1.3"), {"x86_64": repo, "aarch64": repo}))


class CabalTests(unittest.TestCase):
    def test_constraint_ok(self):
        self.assertFalse(cabal.constraint_ok(">=2.13.1 && <2.19", (2, 19, 0, 0)))
        self.assertTrue(cabal.constraint_ok(">=2.13.1 && <2.19", (2, 14, 3)))
        self.assertTrue(cabal.constraint_ok("==2.11.18", (2, 11, 18)))
        self.assertFalse(cabal.constraint_ok("==2.11.18", (2, 11, 17)))
        self.assertTrue(cabal.constraint_ok("==2.11.*", (2, 11, 18)))
        self.assertFalse(cabal.constraint_ok("==2.11.*", (2, 12, 0)))
        self.assertFalse(cabal.constraint_ok(">= 2.4 && < 2.12", (2, 19, 0, 0)))
        self.assertTrue(cabal.constraint_ok("", (1, 0)))
        self.assertFalse(cabal.constraint_ok("^>=4.16", (5, 0)))

    def test_parse_deps_skips_test_suite(self):
        text = """
library
    build-depends:
        base >=4 && <5
      , QuickCheck >=2.13.1 && <2.19

test-suite t
    type: exitcode-stdio-1.0
    build-depends: hspec

executable e
    build-depends: directory
"""
        deps = cabal.parse_deps(text)
        self.assertEqual(deps["QuickCheck"], ">=2.13.1 && <2.19")
        self.assertNotIn("hspec", deps)
        self.assertEqual(deps["directory"], "")


if __name__ == "__main__":
    unittest.main()


class ChainPreferenceTests(unittest.TestCase):
    def test_repo_satisfied_br_has_no_edge(self):
        repo = make_repo({"python3-jinja2": [("=", ("0", "3.1.6", "10.or11"), "python3-jinja2")]})
        specs = [make_spec("systemd", ["python3-jinja2"]), make_spec("python3-jinja2", version="3.1.7")]
        plan = build(specs, repo).plan(["systemd", "python3-jinja2"])
        self.assertEqual(plan.chain, "python3-jinja2 systemd")

    def test_versioned_br_waits_for_chain_spec(self):
        repo = make_repo({"python3-jinja2": [("=", ("0", "3.1.6", "10.or11"), "python3-jinja2")]})
        specs = [make_spec("systemd", ["python3-jinja2 >= 3.1.7"]), make_spec("python3-jinja2", version="3.1.7")]
        plan = build(specs, repo).plan(["systemd", "python3-jinja2"])
        self.assertEqual(plan.chain, "python3-jinja2 : systemd")

    def test_cycle_without_bootstrap_is_reported(self):
        specs = [make_spec("a", ["b"]), make_spec("b", ["a"])]
        plan = build(specs, make_repo({})).plan(["a", "b"])
        self.assertEqual(plan.chain, "")
        self.assertIn("dependency cycle with no working bootstrap option: a, b", plan.blocked["a"])


class _FakeRepoCli:
    @staticmethod
    def _side_tag_repo_dirs(tag):
        return [tag]

    @staticmethod
    def _repo_url(base, release, tag, arch):
        return "%s/%s/%s/%s" % (base, release, tag, arch)


def test_repo_urls_default_is_stable_plus_side_tag():
    from plancmd import repo_urls
    urls = repo_urls(_FakeRepoCli, "https://r", "or11", ["x86_64"], "", "feat/x")
    assert urls == {"x86_64": ["https://r/or11/stable/x86_64", "https://r/or11/feat/x/x86_64"]}
    assert repo_urls(_FakeRepoCli, "https://r", "or11", ["aarch64"], "testing", "") == {
        "aarch64": ["https://r/or11/testing/aarch64"]}


def test_repo_urls_include_mock_buildroot_for_oreon():
    from plancmd import repo_urls
    urls = repo_urls(_FakeRepoCli, "https://r", "oreon-11-rp1", ["x86_64"], "", "feat/x")
    assert urls["x86_64"][:2] == [
        "https://r/oreon-11-rp1/stable/x86_64",
        "https://r/oreon-11-rp1/feat/x/x86_64",
    ]
    assert urls["x86_64"][2:] == [
        "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os",
        "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64",
    ]


def test_include_stable_flag_and_default():
    import click
    from click.testing import CliRunner
    from plancmd import common

    seen = {}

    @click.command()
    @common
    def cmd(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh):
        seen["branch"] = repo_branch
        seen["stable"] = click.get_current_context().find_root().meta.get("orbscli_include_stable", False)

    runner = CliRunner(env={"ORBSCLI_REPO_BRANCH": None})
    assert runner.invoke(cmd, ["--release", "rel"]).exit_code == 0
    assert seen == {"branch": "stable", "stable": False}
    assert runner.invoke(cmd, ["--release", "rel", "--include-stable"]).exit_code == 0
    assert seen["stable"] is True


def test_runtime_names():
    raw = "Requires: python3\nRequires: python3-markupsafe >= 2.0\nRequires: %{name}-core\nRequires(post): /bin/sh\n"
    assert P.runtime_names(raw) == ["python3", "python3-markupsafe >= 2.0"]


class BuildrootBaseTests(unittest.TestCase):
    def setUp(self):
        self.switch = P.has_switch
        P.has_switch = lambda spec: True

    def tearDown(self):
        P.has_switch = self.switch

    def closure_repo(self):
        repo = P.Repo()
        for owner, provides in {"tool": ["tool", "libnet.so"], "net": ["net", "libnet.so"],
                                "base": ["base"], "virt-cfg": ["cfg"], "extra": ["extra"]}.items():
            repo.binaries[owner] = owner
            for item in provides:
                repo.provides.setdefault(item, []).append((None, None, owner))
        repo.requires["base"] = [("cfg", None, None), ("tool", None, None), ("libnet.so", None, None), ("rpmlib(Foo)", None, None)]
        repo.requires["virt-cfg"] = [("tool", None, None)]
        return repo

    def test_parse_groups_takes_mandatory_and_default(self):
        xml = (b"<comps><group><id>build</id><packagelist>"
               b"<packagereq>a</packagereq><packagereq type='default'>b</packagereq>"
               b"<packagereq type='optional'>c</packagereq></packagelist></group>"
               b"<group><id>other</id><packagelist><packagereq>d</packagereq></packagelist></group></comps>")
        self.assertEqual(P.parse_groups(io.BytesIO(xml)), {"build": ["a", "b"], "other": ["d"]})

    def test_install_closure_follows_requires_and_virtual_names(self):
        self.assertEqual(P.install_closure(self.closure_repo(), ["base"]), {"base", "virt-cfg", "tool"})

    def test_install_closure_resolves_group_name_by_provide(self):
        self.assertEqual(P.install_closure(self.closure_repo(), ["cfg"]), {"virt-cfg", "tool"})

    def base_planner(self, published, specs, alternates=None):
        repo = make_repo(sources={"lib": [published]} if published else {})
        repo.binaries["lib"] = "lib"
        repo.binaries["lib-libs"] = "lib"
        planner = build(specs, repo, alternates=alternates)
        planner.buildroot = {"x86_64": {"lib-libs", "sh"}, "aarch64": {"lib-libs", "sh"}}
        return planner

    def test_newer_spec_updates_buildroot_base(self):
        planner = self.base_planner(("0", "1.0", "0.or11"), [make_spec("lib", binaries=["lib", "lib-libs"])])
        self.assertEqual(planner.buildroot_update("lib"), ["lib-libs"])

    def test_published_spec_does_not_update_buildroot_base(self):
        planner = self.base_planner(("0", "1.0", "1.or11"), [make_spec("lib", binaries=["lib", "lib-libs"])])
        self.assertEqual(planner.buildroot_update("lib"), [])

    def test_spec_outside_closure_does_not_update_buildroot_base(self):
        planner = self.base_planner(None, [make_spec("tool")])
        self.assertEqual(planner.buildroot_update("tool"), [])

    def test_buildroot_update_leads_with_plain_dep(self):
        specs = [make_spec("dep"), make_spec("x", ["dep"]), make_spec("lib", ["dep"], binaries=["lib", "lib-libs"])]
        plan = self.base_planner(("0", "1.0", "0.or11"), specs).plan(["x", "dep", "lib"])
        self.assertEqual(plan.chain, "dep : lib : x")
        self.assertIn("lib-libs", plan.notes["lib"])

    def test_buildroot_update_leads_with_bootstrapped_dep(self):
        specs = [make_spec("dep", ["x"], flags=["bootstrap"]), make_spec("x", ["dep"]),
                 make_spec("lib", ["dep"], binaries=["lib", "lib-libs"], flags=["bootstrap"])]
        planner = self.base_planner(("0", "1.0", "0.or11"), specs, alternates={"dep": [], "lib": ["dep"]})
        plan = planner.plan(["x", "dep", "lib"])
        self.assertEqual(plan.chain.split(" : ")[:2], ["dep", "lib"])
        self.assertEqual(plan.bootstrap["dep"], ["--with", "bootstrap"])

    def test_install_closure_records_depths(self):
        depths = {}
        P.install_closure(self.closure_repo(), ["base"], depths)
        self.assertEqual(depths, {"base": 0, "virt-cfg": 1, "tool": 1})

    def test_base_updaters_run_alone_tools_first(self):
        published = ("0", "1.0", "0.or11")
        repo = make_repo(sources={"zcfg": [published], "lib": [published]})
        for binary in ("zcfg", "lib", "lib-libs"):
            repo.binaries[binary] = binary.split("-")[0]
        specs = [make_spec("lib", binaries=["lib", "lib-libs"]), make_spec("zcfg"), make_spec("a"), make_spec("b")]
        planner = build(specs, repo)
        planner.buildroot = {"x86_64": {"zcfg": 0, "lib-libs": 2}, "aarch64": {"zcfg": 0, "lib-libs": 2}}
        plan = planner.plan(["a", "b", "zcfg", "lib"])
        self.assertEqual(plan.chain, "zcfg : lib : a b")


class BumpedSeedTests(unittest.TestCase):
    def setUp(self):
        repo = make_repo(sources={"bumped": [("0", "1.0", "0.or11")], "same": [("0", "1.0", "1.or11")]})
        self.repos = {"x86_64": repo, "aarch64": repo}
        self.store = MemStore({s.name: s for s in [make_spec("bumped"), make_spec("same"), make_spec("new")]})

    def test_bumped_names_only_newer_than_published(self):
        from plancmd import bumped_names
        self.assertEqual(bumped_names(self.store, self.repos, ["x86_64", "aarch64"], sorted(self.store)), ["bumped"])

    def test_bumped_spec_planned_without_explicit_seed(self):
        from plancmd import bumped_names
        planner = build(list(self.store.values()), self.repos["x86_64"])
        seeds = ["new"] + bumped_names(self.store, self.repos, ["x86_64", "aarch64"], sorted(self.store))
        self.assertEqual(set(planner.plan(seeds).names()), {"new", "bumped"})

    def test_chain_mismatch_reports_both_directions(self):
        from plancmd import chain_mismatch
        names = sorted(self.store)
        arches = ["x86_64", "aarch64"]
        self.assertEqual(chain_mismatch(self.store, self.repos, arches, names, ["new"]), (["bumped"], []))
        self.assertEqual(chain_mismatch(self.store, self.repos, arches, names, ["bumped", "same"]), ([], ["same"]))
        self.assertEqual(chain_mismatch(self.store, self.repos, arches, names, ["bumped", "new"]), ([], []))

    def test_chain_mismatch_allows_requested_rebuilds(self):
        from plancmd import chain_mismatch
        self.assertEqual(chain_mismatch(self.store, self.repos, ["x86_64", "aarch64"], sorted(self.store),
                                        ["bumped", "same"], ["same"]), ([], []))
