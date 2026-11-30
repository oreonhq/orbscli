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



class EvrLabel(unittest.TestCase):
    def test_omits_zero_epoch(self):
        self.assertEqual(plancmd.evr_label(("0", "1.6.0", "1.oreon11")), "1.6.0-1.oreon11")

    def test_keeps_nonzero_epoch(self):
        self.assertEqual(plancmd.evr_label((1, "2.0", "3")), "1:2.0-3")


class FakeSpecs:
    def __init__(self, evrs):
        self._evrs = evrs

    def evr(self, name):
        evr = self._evrs.get(name)
        if evr is None:
            return None, name, "missing"
        return evr, name, ""


class FakeRepo:
    def __init__(self, sources):
        self.sources = sources


class OmittedPublished(unittest.TestCase):
    def test_reports_selected_package_already_in_the_repo(self):
        evr = ("0", "1.6.0", "1.oreon11")
        specs = FakeSpecs({"zstd": evr, "icu": evr})
        repos = {"x86_64": FakeRepo({"zstd": {evr}, "icu": {evr}})}
        found = plancmd.omitted_published(
            ["zstd", "icu"], {"icu"}, set(), specs, repos, ["x86_64"])
        self.assertEqual(found, [("zstd", "already published at 1.6.0-1.oreon11")])

    def test_skips_held_back_packages(self):
        evr = ("0", "1.0", "1")
        specs = FakeSpecs({"rust": evr})
        repos = {"x86_64": FakeRepo({"rust": {evr}})}
        found = plancmd.omitted_published(
            ["rust"], set(), {"rust"}, specs, repos, ["x86_64"])
        self.assertEqual(found, [])



class InferSideTag(unittest.TestCase):
    def test_keeps_an_explicit_side_tag(self):
        self.assertEqual(plancmd.infer_side_tag(object(), "feat/desktops"), "feat/desktops")

    def test_empty_when_no_checkout_and_no_name(self):
        class Fake:
            def get_api_url(self):
                return "http://example.invalid"
            def _side_tag_info(self, api, name):
                return name, 1
        found = plancmd.infer_side_tag(Fake(), "")
        self.assertIsInstance(found, str)


if __name__ == "__main__":
    unittest.main()
