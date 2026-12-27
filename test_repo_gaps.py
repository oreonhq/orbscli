import threading
from pathlib import Path
import unittest

import planner as P


class FakeResolver:
    file_gap_cache = {}
    base_check = {}
    buildroot = {}

    def __init__(self, repo, providers, specs=None):
        self.repos = {"x86_64": repo}
        self._providers = providers
        self.specs = specs or {}
        self.chain = set()
        self._unserved_lock = threading.Lock()

    unserved_index = P.Resolver.unserved_index

    def served(self, repo, name, op, want):
        return bool(P.repo_entries(repo, name, op, want))

    def spec_providers(self, name, op, want):
        found = set()
        for key in P.provide_keys(name):
            found.update(self._providers.get(key, ()))
        return found

    file_gaps = P.Resolver.file_gaps
    _published_anywhere = P.Resolver._published_anywhere
    _source_bins = P.Resolver._source_bins

    repo_br_gaps = P.Resolver.repo_br_gaps


class LayerItem(unittest.TestCase):
    def test_published_owner_does_not_cover_a_missing_provide(self):
        class Res:
            def requirement(self, text, arch):
                return P.Resolution(False, {"gcc"}, set())

        class Specs:
            def done(self, name, repos):
                return True

        class Planner:
            resolver = Res()
            specs = Specs()

        self.assertFalse(P._layer_item_ok(Planner(), "libquadmath-devel", "aarch64", set()))

    def test_repo_provide_with_no_owner_is_enough(self):
        class Res:
            def requirement(self, text, arch):
                return P.Resolution()

        class Planner:
            resolver = Res()
            specs = None

        self.assertTrue(P._layer_item_ok(Planner(), "libquadmath-devel", "x86_64", set()))


class RepoBrGaps(unittest.TestCase):
    def test_installable_provider_is_enough(self):
        repo = P.Repo()
        repo.provides["elfutils-libelf-devel"] = [("=", ("0", "0.197", "1"), "elfutils-libelf-devel")]
        repo.requires["elfutils-libelf-devel"] = [("pkgconfig(libzstd)", None, None)]
        repo.provides["pkgconfig(libzstd)"] = [
            ("=", ("0", "1.5.7", ""), "libzstd-devel"),
            ("=", ("0", "1.5.7", ""), "zstd-devel"),
        ]
        repo.requires["libzstd-devel"] = [("libzstd.so.1()(64bit)", None, None)]
        repo.provides["libzstd.so.1()(64bit)"] = [(None, None, "libzstd")]
        repo.requires["zstd-devel"] = [("zstd(x86-64)", "=", ("0", "1.5.7", "1.or11"))]
        repo.provides["zstd"] = [("=", ("0", "1.5.7", "2.or11"), "zstd")]
        resolver = FakeResolver(repo, {"zstd": ["zstd"], "pkgconfig(libzstd)": ["zstd"]})
        owners, missing, gap_reqs = resolver.repo_br_gaps("elfutils-libelf-devel", None, None, "x86_64")
        self.assertEqual(owners, set())
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {})

    def test_gap_uses_the_missing_require(self):
        repo = P.Repo()
        repo.provides["elfutils-libelf-devel"] = [("=", ("0", "0.197", "1"), "elfutils-libelf-devel")]
        repo.requires["elfutils-libelf-devel"] = [("pkgconfig(libzstd)", None, None)]
        resolver = FakeResolver(repo, {"pkgconfig(libzstd)": ["zstd"]})
        owners, missing, gap_reqs = resolver.repo_br_gaps("elfutils-libelf-devel", None, None, "x86_64")
        self.assertEqual(owners, {"zstd"})
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {"zstd": {"pkgconfig(libzstd)"}})


    def test_unserved_runtime_require_is_reported(self):
        repo = P.Repo()
        repo.provides["git"] = [("=", ("0", "2.56.1", "1"), "git")]
        repo.requires["git"] = [("perl-Git", "=", ("0", "2.56.1", "1"))]
        repo.provides["perl-Git"] = [("=", ("0", "2.56.1", "1"), "perl-Git")]
        repo.requires["perl-Git"] = [("perl(Error)", None, None)]
        repo.binaries = {"git": "git", "perl-Git": "git"}
        resolver = FakeResolver(repo, {})
        owners, missing, gap_reqs = resolver.repo_br_gaps("git", None, None, "x86_64")
        self.assertEqual(owners, set())
        self.assertEqual(missing, {"perl(Error)"})
        self.assertEqual(gap_reqs, {})
        resolver.chain = set()
        got = resolver.atom("git", "x86_64") if hasattr(resolver, "atom") else None
        # FakeResolver has no atom; use the real method
        resolver.atom = P.Resolver.atom.__get__(resolver, FakeResolver)
        resolver.spec_runtime = lambda *a, **k: set()
        resolver.base_only = lambda *a, **k: False
        got = resolver.atom("git", "x86_64")
        self.assertEqual(got.unresolved, {"perl(Error)"})
        self.assertFalse(got.repo_ok)
        self.assertEqual(got.owners, set())

    def test_broken_provider_source_is_pulled(self):
        repo = P.Repo()
        repo.provides["git"] = [("=", ("0", "2.56.1", "1"), "git")]
        repo.requires["git"] = [("perl-Git", "=", ("0", "2.56.1", "1"))]
        repo.provides["perl-Git"] = [("=", ("0", "2.56.1", "1"), "perl-Git")]
        repo.requires["perl-Git"] = [("perl(Error)", None, None)]
        repo.binaries = {"git": "git", "perl-Git": "git"}
        resolver = FakeResolver(repo, {"perl(Error)": ["git"]}, specs={"git": object()})
        owners, missing, gap_reqs = resolver.repo_br_gaps("git", None, None, "x86_64")
        self.assertEqual(owners, {"git"})
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {"git": {"perl(Error)"}})

    def test_version_only_mismatch_is_not_a_gap(self):
        repo = P.Repo()
        repo.provides["curl"] = [("=", ("0", "8.23.0", "2.or11"), "curl")]
        repo.provides["curl(aarch-64)"] = [("=", ("0", "8.23.0", "2.or11"), "curl")]
        repo.requires["git"] = [("curl(aarch-64)", "=", ("0", "8.16.0", "1.or11"))]
        repo.provides["git"] = [("=", ("0", "2.56.1", "1"), "git")]
        repo.binaries = {"git": "git", "curl": "curl"}
        resolver = FakeResolver(repo, {})
        owners, missing, gap_reqs = resolver.repo_br_gaps("git", None, None, "x86_64")
        self.assertEqual(owners, set())
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {})




    def test_rich_require_pulls_the_in_tree_provider(self):
        repo = P.Repo()
        repo.provides["dbus"] = [("=", ("0", "1.16.4", "1.or11"), "dbus")]
        repo.requires["dbus"] = [("(dbus-broker >= 16-4 if systemd)", None, None)]
        repo.provides["systemd"] = [("=", ("0", "262.2", "2.or11"), "systemd")]
        resolver = FakeResolver(repo, {"dbus-broker": ["dbus-broker"]}, specs={"dbus-broker": object()})
        owners, missing, gap_reqs = resolver.repo_br_gaps("dbus", None, None, "x86_64")
        self.assertEqual(owners, {"dbus-broker"})
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {"dbus-broker": {"dbus-broker >= 16-4"}})

    def test_rich_require_with_an_unsatisfied_condition_pulls_nothing(self):
        repo = P.Repo()
        repo.provides["dbus"] = [("=", ("0", "1.16.4", "1.or11"), "dbus")]
        repo.requires["dbus"] = [("(dbus-broker >= 16-4 if openmoko)", None, None)]
        resolver = FakeResolver(repo, {"dbus-broker": ["dbus-broker"]}, specs={"dbus-broker": object()})
        owners, missing, gap_reqs = resolver.repo_br_gaps("dbus", None, None, "x86_64")
        self.assertEqual(owners, set())
        self.assertEqual(missing, set())
        self.assertEqual(gap_reqs, {})

    def test_rich_require_with_an_else_branch(self):
        repo = P.Repo()
        repo.provides["tool"] = [("=", ("0", "1", "1"), "tool")]
        repo.requires["tool"] = [("(a-helper if extra else b-helper)", None, None)]
        resolver = FakeResolver(repo, {"b-helper": ["b-helper"]}, specs={"b-helper": object()})
        owners, missing, gap_reqs = resolver.repo_br_gaps("tool", None, None, "x86_64")
        self.assertEqual(owners, {"b-helper"})
        self.assertEqual(missing, set())

    def test_deep_served_chain_still_reports_the_hole(self):
        repo = P.Repo()
        repo.provides["qt"] = [("=", ("0", "6", "1"), "qt")]
        repo.requires["qt"] = [("gtk", None, None)]
        repo.provides["gtk"] = [("=", ("0", "3", "1"), "gtk")]
        repo.requires["gtk"] = [("atspi", None, None)]
        repo.provides["atspi"] = [("=", ("0", "2", "1"), "atspi")]
        repo.requires["atspi"] = [("dbus", None, None)]
        repo.provides["dbus"] = [("=", ("0", "1", "1"), "dbus")]
        repo.requires["dbus"] = [("(dbus-broker >= 16-4 if systemd)", None, None)]
        repo.provides["systemd"] = [("=", ("0", "262", "1"), "systemd")]
        resolver = FakeResolver(repo, {"dbus-broker": ["dbus-broker"]}, specs={"dbus-broker": object()})
        owners, missing, gap_reqs = resolver.repo_br_gaps("qt", None, None, "x86_64")
        self.assertEqual(owners, {"dbus-broker"})
        self.assertEqual(missing, set())

class IsaProvides(unittest.TestCase):
    def test_bare_name_does_not_match_an_isa_provide(self):
        self.assertEqual(P.provide_keys("g++"), ("g++",))
        self.assertEqual(P.provide_keys("g++(x86-64)"), ("g++(x86-64)", "g++"))
        repo = P.Repo()
        repo.provides["g++(x86-64)"] = [("=", ("0", "16.2.0", "14"), "gcc-c++")]
        self.assertEqual(P.repo_entries(repo, "g++"), [])
        self.assertTrue(P.repo_entries(repo, "g++(x86-64)"))

    def test_isa_name_matches_a_bare_provide(self):
        repo = P.Repo()
        repo.provides["gcc-c++"] = [("=", ("0", "16.2.0", "14"), "gcc-c++")]
        self.assertTrue(P.repo_entries(repo, "gcc-c++"))
        self.assertTrue(P.repo_entries(repo, "gcc-c++(x86-64)"))

    def test_atom_reports_bare_gxx_as_unmet(self):
        repo = P.Repo()
        repo.provides["g++(x86-64)"] = [("=", ("0", "16.2.0", "14"), "gcc-c++")]
        repo.provides["gcc-c++"] = [("=", ("0", "16.2.0", "14"), "gcc-c++")]
        repo.provides["gcc-c++(x86-64)"] = [("=", ("0", "16.2.0", "14"), "gcc-c++")]
        resolver = P.Resolver({}, {"x86_64": repo}, ["x86_64"])
        resolver.chain = set()
        got = resolver.atom("g++", "x86_64")
        self.assertEqual(got.unresolved, {"g++"})
        self.assertFalse(got.repo_ok)
        got = resolver.atom("gcc-c++", "x86_64")
        self.assertFalse(got.unresolved)
        self.assertTrue(got.repo_ok)

    def test_in_tree_isa_provide_does_not_cover_the_bare_name(self):
        class Spec:
            name = "gcc"
            error = None
            binaries = [{
                "name": "gcc-c++",
                "evr": ("0", "16.2.0", "14"),
                "provides": [("g++(x86-64)", "=", "16.2.0-14")],
                "files": [],
                "requires": [],
            }]
        resolver = P.Resolver({"gcc": Spec()}, {"x86_64": P.Repo()}, ["x86_64"])
        self.assertEqual(resolver.spec_providers("g++", None, None), set())
        self.assertEqual(resolver.spec_providers("g++(x86-64)", None, None), {"gcc"})
        self.assertEqual(resolver.spec_providers("gcc-c++", None, None), {"gcc"})
        self.assertEqual(resolver.spec_providers("gcc-c++(x86-64)", None, None), {"gcc"})



class IsaScanProvides(unittest.TestCase):
    def test_isa_provide_is_not_a_bare_name(self):
        import tempfile
        import scan as S
        raw = (
            "Name: cmocka\nVersion: 1\nRelease: 1\nSummary: t\nLicense: MIT\n"
            "%package devel\nSummary: d\n"
            "Provides: libcmocka-devel%{?_isa} = %{version}-%{release}\n"
            "%description\n.\n%description devel\n.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "cmocka"
            pkg.mkdir()
            (pkg / "cmocka.spec").write_text(raw)
            S.HOST = dict(S.FIXED)
            data = S.scan_spec(root, "cmocka")
        if isinstance(data, dict):
            binaries = data.get("binaries") or data.get("spec", {}).get("binaries")
        else:
            binaries = data.binaries
        names = []
        for item in binaries or []:
            for entry in item.get("provides") or []:
                names.append(entry[0] if not isinstance(entry, str) else entry)
        self.assertIn("libcmocka-devel(x86-64)", names)
        self.assertIn("libcmocka-devel(aarch-64)", names)
        self.assertNotIn("libcmocka-devel", names)


class BaseOnlyModules(unittest.TestCase):
    def test_interpreter_subpackages_are_not_base_only_modules(self):
        repo = P.Repo()
        repo.binaries = {
            "python3": "python3.15",
            "python3-devel": "python3.15",
            "python3-foo": "python-foo",
        }
        repo.base_bins = {"python3", "python3-devel", "python3-foo"}
        repo.provides["python(abi)"] = [("=", ("0", "3.15", ""), "python3")]
        repo.provides["python3-devel"] = [("=", ("0", "3.15.2", "2.or11"), "python3-devel")]
        repo.provides["python3-foo"] = [("=", ("0", "1.0", "1.or11"), "python3-foo")]
        repo.provides["python3.15dist(foo)"] = [("=", ("0", "1.0", ""), "python3-foo")]
        repo.requires["python3-devel"] = [("python3", "=", ("0", "3.15.2", "2.or11"))]
        repo.requires["python3-foo"] = [("python(abi)", "=", ("0", "3.15", ""))]
        resolver = P.Resolver({}, {"x86_64": repo}, ["x86_64"])
        self.assertFalse(resolver.base_only(repo, "python3-devel", None, None))
        self.assertTrue(resolver.base_only(repo, "python3-foo", None, None))


if __name__ == "__main__":
    unittest.main()

