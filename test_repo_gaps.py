import unittest

import planner as P


class FakeResolver:
    def __init__(self, repo, providers):
        self.repos = {"x86_64": repo}
        self._providers = providers

    def served(self, repo, name, op, want):
        return bool(P.repo_entries(repo, name, op, want))

    def spec_providers(self, name, op, want):
        return set(self._providers.get(name, ()))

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


if __name__ == "__main__":
    unittest.main()
