from pathlib import Path
import unittest

import planner as P


class FakeResolver:
    def __init__(self, repo, providers):
        self.repos = {"x86_64": repo}
        self._providers = providers

    def served(self, repo, name, op, want):
        return bool(P.repo_entries(repo, name, op, want))

    def spec_providers(self, name, op, want):
        found = set()
        for key in P.provide_keys(name):
            found.update(self._providers.get(key, ()))
        return found

    repo_br_gaps = P.Resolver.repo_br_gaps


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


if __name__ == "__main__":
    unittest.main()
