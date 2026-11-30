import unittest

import click

import plancmd


class PackagesByRelease(unittest.TestCase):
    def test_maps_release_and_package(self):
        found = plancmd.packages_by_release([
            ".gitignore",
            "groups/oreon-11-rp1",
            "oreon-11-rp1/boost/boost.spec",
            "oreon-11-rp1/boost/boost-1.90-system.patch",
            "oreon-11-rp1/icu/icu.spec",
            "oreon-10/acl/acl.spec",
        ])
        self.assertEqual(sorted(found), ["oreon-10", "oreon-11-rp1"])
        self.assertEqual(found["oreon-11-rp1"], ["boost", "icu"])
        self.assertEqual(found["oreon-10"], ["acl"])

    def test_skips_groups_and_short_paths(self):
        found = plancmd.packages_by_release([
            "README.md",
            "groups/oreon-11-rp1/extra",
            ".github/workflows/cla.yml",
        ])
        self.assertEqual(found, {})


class ChoosePrRelease(unittest.TestCase):
    def test_infers_single_release(self):
        release, names = plancmd.choose_pr_release({"oreon-11-rp1": ["boost", "icu"]}, None, 457)
        self.assertEqual(release, "oreon-11-rp1")
        self.assertEqual(names, ["boost", "icu"])

    def test_requires_release_when_more_than_one(self):
        by_release = {"oreon-10": ["acl"], "oreon-11-rp1": ["boost"]}
        with self.assertRaises(click.UsageError) as raised:
            plancmd.choose_pr_release(by_release, None, 444)
        self.assertIn("oreon-10", str(raised.exception))
        self.assertIn("oreon-11-rp1", str(raised.exception))
        self.assertIn("--release", str(raised.exception))

    def test_filters_to_requested_release(self):
        by_release = {"oreon-10": ["acl"], "oreon-11-rp1": ["boost"]}
        release, names = plancmd.choose_pr_release(by_release, "oreon-10", 444)
        self.assertEqual(release, "oreon-10")
        self.assertEqual(names, ["acl"])

    def test_unknown_release(self):
        with self.assertRaises(click.ClickException) as raised:
            plancmd.choose_pr_release({"oreon-11-rp1": ["boost"]}, "oreon-10", 457)
        self.assertIn("oreon-10", str(raised.exception))
        self.assertIn("oreon-11-rp1", str(raised.exception))

    def test_no_packages(self):
        with self.assertRaises(click.ClickException) as raised:
            plancmd.choose_pr_release({}, None, 455)
        self.assertIn("does not change any packages", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
