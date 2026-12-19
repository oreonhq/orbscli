import unittest

import planner as P


class BootOptions(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(list(P.boot_options([])), [])

    def test_singles_before_pairs(self):
        found = list(P.boot_options(["a", "b", "c"]))
        self.assertEqual(found[:3], [["a"], ["b"], ["c"]])
        self.assertEqual(found[3], ["a", "b"])
        self.assertIn(["b", "c"], found)
        self.assertLess(found.index(["b", "c"]), found.index(["a", "b", "c"]))


class BootDepOk(unittest.TestCase):
    def test_published_outside_graph_is_ok(self):
        class Store:
            def __contains__(self, name):
                return name == "gcc"

            def done(self, name, repos):
                return name == "gcc"

        class Fake:
            done = set()
            force = set()
            specs = Store()
            repos = {}

        fake = Fake()
        self.assertTrue(P.Planner._boot_dep_ok(fake, "gcc", {}))
        self.assertFalse(P.Planner._boot_dep_ok(fake, "missing", {}))

    def test_in_graph_is_ok(self):
        class Fake:
            done = set()
            force = set()
            specs = {}
            repos = {}

        self.assertTrue(P.Planner._boot_dep_ok(Fake(), "foo", {"foo": set()}))

    def test_forced_unpublished_is_not_ok(self):
        class Store:
            def __contains__(self, name):
                return name == "gtk3"

            def done(self, name, repos):
                return False

        class Fake:
            done = set()
            force = {"gtk3"}
            specs = Store()
            repos = {}

        self.assertFalse(P.Planner._boot_dep_ok(Fake(), "gtk3", {}))


if __name__ == "__main__":
    unittest.main()


class SplitAhead(unittest.TestCase):
    def _planner(self, specs, gaps, alt, edge_reqs, satisfied):
        class Store(dict):
            def __contains__(self, name):
                return dict.__contains__(self, name)

            def done(self, name, repos):
                return False

        edges = dict(edge_reqs)
        store = Store(specs)

        class Fake:
            done = set()
            force = set()
            repos = {}
            bootstrap = {}
            edge_reqs = edges
            specs = store
            split_ahead = P.Planner.split_ahead
            force_bootstrap = P.Planner.force_bootstrap
            _boot_dep_ok = P.Planner._boot_dep_ok

            def handler_needs_bootstrap(self, name):
                return name in gaps

            def bootstrap_gap_owners(self, name):
                return set(gaps.get(name, ()))

            def alt_owners(self, name):
                return set(alt.get(name, ()))

            def _boot_satisfies(self, spec, extra, reqs):
                return all(item in satisfied for item in reqs)

        return Fake()

    def test_dependents_use_boot_while_final_waits(self):
        class Spec:
            flags = ("bootstrap",)
            path = "ucx.spec"

        planner = self._planner(
            {"ucx": Spec(), "rocm-hip": Spec(), "openmpi": Spec()},
            {"ucx": {"rocm-hip"}},
            {"ucx": set()},
            {("openmpi", "ucx"): ("ucx-devel",)},
            {"ucx-devel"},
        )
        P.has_switch = lambda spec: True
        P.alt_args = lambda spec: ["--with", "bootstrap"]
        graph = {
            "rocm-hip": set(),
            "ucx": {"rocm-hip"},
            "openmpi": {"ucx"},
        }
        notes, reasons = {}, {}
        planner.split_ahead(graph, reasons, notes)
        self.assertIn("ucx#boot", graph)
        self.assertIn("ucx#boot", graph["openmpi"])
        self.assertNotIn("ucx", graph["openmpi"])
        self.assertIn("rocm-hip", graph["ucx"])
        self.assertIn("ucx#boot", graph["ucx"])
        self.assertEqual(graph["rocm-hip"], set())
        self.assertIn("ucx", planner.bootstrap)
        self.assertTrue(notes.get("ucx"))

    def test_feature_requirer_waits_for_final(self):
        class Spec:
            flags = ("bootstrap",)
            path = "ucx.spec"

        planner = self._planner(
            {"ucx": Spec(), "rocm-hip": Spec(), "openmpi": Spec(), "needsrocm": Spec()},
            {"ucx": {"rocm-hip"}},
            {"ucx": set()},
            {("openmpi", "ucx"): ("ucx-devel",), ("needsrocm", "ucx"): ("ucx-rocm",)},
            {"ucx-devel"},
        )
        P.has_switch = lambda spec: True
        P.alt_args = lambda spec: ["--with", "bootstrap"]
        graph = {
            "rocm-hip": set(),
            "ucx": {"rocm-hip"},
            "openmpi": {"ucx"},
            "needsrocm": {"ucx"},
        }
        planner.split_ahead(graph, {}, {})
        self.assertIn("ucx#boot", graph["openmpi"])
        self.assertIn("ucx", graph["needsrocm"])
        self.assertNotIn("ucx#boot", graph["needsrocm"])


class ChainText(unittest.TestCase):
    def test_delayed_full_build_is_plain_repeat(self):
        text = P.chain_text(
            [["perl-Module-Build#boot", "perl-Devel-Symdump#boot"], ["perl-PAR-Dist"], ["perl-Module-Build"]],
            {"perl-Module-Build": ["--with", "bootstrap"], "perl-Devel-Symdump": ["--with", "bootstrap"]},
        )
        self.assertEqual(
            text,
            "perl-Module-Build perl-Devel-Symdump : perl-PAR-Dist : perl-Module-Build",
        )

    def test_recovers_delayed_repeat_when_suffix_was_stripped(self):
        text = P.chain_text(
            [["perl-Module-Build", "other"], ["perl-PAR-Dist"], ["perl-Module-Build"]],
            {"perl-Module-Build": ["--with", "bootstrap"]},
        )
        self.assertEqual(text, "perl-Module-Build other : perl-PAR-Dist : perl-Module-Build")

    def test_does_not_mark_plain_rebuilds(self):
        text = P.chain_text([["gtk4"], ["mpv"], ["gtk4"]], {})
        self.assertEqual(text, "gtk4 : mpv : gtk4")

    def test_marks_when_full_build_is_next_layer(self):
        text = P.chain_text(
            [["pkg#boot"], ["pkg"]],
            {"pkg": ["--with", "bootstrap"]},
        )
        self.assertEqual(text, "pkg#boot")
        layers, boots = P.parse_manual_chain(text)
        self.assertEqual(layers, [["pkg"], ["pkg"]])
        self.assertEqual(boots, {0: {"pkg"}})

    def test_marks_when_next_layer_is_exactly_the_full_builds(self):
        text = P.chain_text(
            [["a#boot", "b#boot"], ["a", "b"]],
            {"a": ["--with", "bootstrap"], "b": ["--with", "bootstrap"]},
        )
        self.assertEqual(text, "a#boot b#boot")

    def test_parse_rejects_boot_plus_later_full(self):
        with self.assertRaises(ValueError) as caught:
            P.parse_manual_chain("gtk3#boot : colord : gtk3")
        self.assertEqual(str(caught.exception), "gtk3#boot already includes the full build")


class PublishedNvr(unittest.TestCase):
    def test_nvr_published_follows_store_done(self):
        class Store:
            def __contains__(self, name):
                return name == "gcc"

            def done(self, name, repos):
                return name == "gcc"

        class Fake:
            specs = Store()
            repos = {"x86_64": object(), "aarch64": object()}

        self.assertTrue(P.Planner.nvr_published(Fake(), "gcc"))
        self.assertFalse(P.Planner.nvr_published(Fake(), "glibc"))

    def test_handler_skips_bootstrap_when_nvr_is_published(self):
        class Store:
            def __contains__(self, name):
                return name == "gcc"

            def done(self, name, repos):
                return True

            def __getitem__(self, name):
                raise AssertionError("published nvr must not inspect the spec for bootstrap")

        class Fake:
            specs = Store()
            repos = {"x86_64": object(), "aarch64": object()}
            nvr_published = P.Planner.nvr_published

        self.assertFalse(P.Planner.handler_needs_bootstrap(Fake(), "gcc"))

    def test_split_ahead_leaves_a_published_nvr_as_one_full_build(self):
        class Spec:
            flags = ("bootstrap",)
            path = "gcc.spec"

        class Store(dict):
            def __contains__(self, name):
                return dict.__contains__(self, name)

            def done(self, name, repos):
                return name == "gcc"

        class Fake:
            done = set()
            force = set()
            repos = {}
            bootstrap = {}
            edge_reqs = {("emacs", "gcc"): ("libgccjit-devel",), ("zvbi", "gcc"): ("gcc",)}
            specs = Store({"gcc": Spec(), "emacs": Spec(), "zvbi": Spec()})
            split_ahead = P.Planner.split_ahead
            force_bootstrap = P.Planner.force_bootstrap
            nvr_published = P.Planner.nvr_published
            _boot_dep_ok = P.Planner._boot_dep_ok

            def handler_needs_bootstrap(self, name):
                if self.nvr_published(name):
                    return False
                return name == "gcc"

            def bootstrap_gap_owners(self, name):
                return {"some-dep"} if name == "gcc" else set()

            def alt_owners(self, name):
                return set()

            def _boot_satisfies(self, spec, extra, reqs):
                return "gcc" in reqs

        planner = Fake()
        P.has_switch = lambda spec: True
        P.alt_args = lambda spec: ["--with", "bootstrap"]
        graph = {
            "some-dep": set(),
            "gcc": {"some-dep"},
            "zvbi": {"gcc"},
            "emacs": {"gcc"},
        }
        planner.split_ahead(graph, {}, {})
        self.assertNotIn("gcc#boot", graph)
        self.assertEqual(graph["gcc"], {"some-dep"})
        self.assertEqual(graph["zvbi"], {"gcc"})
        self.assertEqual(graph["emacs"], {"gcc"})
        self.assertNotIn("gcc", planner.bootstrap)

    def test_chain_br_keeps_unserved_published_provider(self):
        class Store(dict):
            def done(self, name, repos):
                return name == "gcc"

        class Spec:
            name = "emacs"
            arches = ("x86_64", "aarch64")

        class Resolver:
            def spec_providers(self, atom, op, want):
                if atom in {"gcc", "libgccjit-devel"}:
                    return {"gcc"}
                return set()

            def served(self, repo, atom, op, want):
                return atom == "gcc"

        class Fake:
            specs = Store({"emacs": Spec(), "gcc": object()})
            repos = {"x86_64": object(), "aarch64": object()}
            arches = ("x86_64", "aarch64")
            resolver = Resolver()
            dynamic_cache = {}
            nvr_published = P.Planner.nvr_published
            chain_br_providers = P.Planner.chain_br_providers

            def own_requirements(self, spec, dynamic=None):
                return {arch: ["gcc", "libgccjit-devel"] for arch in spec.arches}

        found = P.Planner.chain_br_providers(Fake(), "emacs", {"emacs": set(), "gcc": set()})
        self.assertEqual(found, {"gcc"})

    def test_chain_br_skips_served_published_provider(self):
        class Store(dict):
            def done(self, name, repos):
                return name == "gcc"

        class Spec:
            name = "zvbi"
            arches = ("x86_64", "aarch64")

        class Resolver:
            def spec_providers(self, atom, op, want):
                return {"gcc"} if atom == "gcc" else set()

            def served(self, repo, atom, op, want):
                return atom == "gcc"

        class Fake:
            specs = Store({"zvbi": Spec(), "gcc": object()})
            repos = {"x86_64": object(), "aarch64": object()}
            arches = ("x86_64", "aarch64")
            resolver = Resolver()
            dynamic_cache = {}
            nvr_published = P.Planner.nvr_published
            chain_br_providers = P.Planner.chain_br_providers

            def own_requirements(self, spec, dynamic=None):
                return {arch: ["gcc"] for arch in spec.arches}

        found = P.Planner.chain_br_providers(Fake(), "zvbi", {"zvbi": set(), "gcc": set()})
        self.assertEqual(found, set())


class PublishedBootstrap(unittest.TestCase):
    def _planner(self, published_provides):
        class Light:
            flags = ["bootstrap"]

        class Spec:
            name = "glib2"
            error = None
            evr = ("0", "2.90.1", "2.or11")
            arches = ("x86_64",)

        class Repo:
            provides = published_provides

        class Store:
            light = {"glib2": Light()}

            def load(self, name):
                return Spec()

        class Fake:
            specs = Store()
            repos = {"x86_64": Repo()}
            published_bootstrap = P.Planner.published_bootstrap

            def _boot_records(self, spec, extra, arch=None):
                names = ["glib2", "glib2-devel"] if extra else ["glib2", "glib2-devel", "glib2-doc"]
                return [{"name": name} for name in names]

        return Fake()

    def test_missing_full_only_package_at_current_nvr(self):
        evr = ("0", "2.90.1", "2.or11")
        old = ("0", "2.90.1", "1.or11")
        fake = self._planner({"glib2-doc": [("=", old, "glib2-doc")]})
        self.assertTrue(fake.published_bootstrap("glib2"))
        fake = self._planner({"glib2-doc": [("=", evr, "glib2-doc")]})
        self.assertFalse(fake.published_bootstrap("glib2"))

    def test_forced_provider_still_orders_consumers(self):
        class Store(dict):
            def done(self, name, repos):
                return True

        class Spec:
            name = "emacs"
            arches = ("x86_64",)

        class Resolver:
            def spec_providers(self, atom, op, want):
                return set()

            def served(self, repo, atom, op, want):
                return True

        class Fake:
            specs = Store({"emacs": Spec(), "glib2": object()})
            repos = {"x86_64": type("Repo", (), {"provides": {"pkgconfig(gio-2.0)": [("=", ("0", "1", "1"), "glib2-devel")]},
                                                 "binaries": {"glib2-devel": "glib2"}})()}
            arches = ("x86_64",)
            force = {"glib2"}
            resolver = Resolver()
            dynamic_cache = {}

            def own_requirements(self, spec, dynamic=None):
                return {"x86_64": ["pkgconfig(gio-2.0)"]}

        found = P.Planner.chain_br_providers(Fake(), "emacs", {"emacs": set(), "glib2": set()})
        self.assertEqual(found, {"glib2"})
