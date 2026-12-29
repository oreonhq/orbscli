import fnmatch
import unittest

import planner as P


class StemMatch(unittest.TestCase):
    def test_soundtouch_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match(P._stems("soundtouch-devel"), P._norm("soundtouch")))

    def test_libunibreak_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match(P._stems("libunibreak-devel"), P._norm("libunibreak")))

    def test_flac_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match(P._stems("flac-devel"), P._norm("flac")))

    def test_unrelated_devel_does_not_match(self):
        self.assertFalse(P._stem_match(P._stems("zlib-devel"), P._norm("soundtouch")))

    def test_seatd_devel_matches_libseat(self):
        self.assertTrue(P._stem_match(P._stems("seatd-devel"), P._norm("libseat")))


class _BinSpec:
    def __init__(self, name, provides, files):
        self.name = name
        self.error = None
        self.flags = []
        self.binaries = [{
            "name": name,
            "evr": ("0", "1", "1"),
            "provides": provides,
            "files": files,
        }]


class ModuleGlobs(unittest.TestCase):
    def test_prefix_glob_does_not_take_a_module_another_spec_ships(self):
        base = _BinSpec("qt6-qtbase", [("pkgconfig(Qt6Core)", "=", "6.11.2")], [
            "glob:pkgconfig(Qt6*)@qt6-qtbase-devel",
            "glob:cmake(Qt6*)@qt6-qtbase-devel",
        ])
        tools = _BinSpec("qt6-qttools", [], ["cmake(Qt6Linguist)"])
        resolver = P.Resolver({"qt6-qtbase": base, "qt6-qttools": tools}, {}, ["x86_64"])
        self.assertEqual(resolver.spec_providers("pkgconfig(Qt6Linguist)", None, None), {"qt6-qttools"})
        self.assertEqual(resolver.spec_providers("cmake(Qt6Core)", None, None), {"qt6-qtbase"})
        self.assertEqual(resolver.spec_providers("pkgconfig(Qt6Core)", None, None), {"qt6-qtbase"})

    def test_published_owner_outranks_other_glob_guesses(self):
        glvnd = _BinSpec("libglvnd", [], ["glob:pkgconfig(gl*)@libglvnd-devel"])
        glycin = _BinSpec("glycin", [], ["glob:pkgconfig(*)@glycin-devel"])
        repo = type("R", (), {})()
        repo.provides = {"pkgconfig(gl)": [("=", ("0", "1.7.0", ""), "libglvnd-devel")]}
        repo.binaries = {"libglvnd-devel": "libglvnd"}
        repo.requires = {}
        specs = {"libglvnd": glvnd, "glycin": glycin}
        self.assertEqual(P.Resolver(specs, {}, ["x86_64"]).spec_providers("pkgconfig(gl)", None, None), {"libglvnd", "glycin"})
        resolver = P.Resolver(specs, {"x86_64": repo}, ["x86_64"])
        self.assertEqual(resolver.spec_providers("pkgconfig(gl)", None, None), {"libglvnd"})


class FilesProvides(unittest.TestCase):
    def test_qt6_cmake_glob_yields_prefix_glob(self):
        found = P.files_provides("%files devel\n%{_libdir}/cmake/Qt6*/\n", "qt6-qtbase", "x86_64")
        keys = set().union(*found.values()) if found else set()
        self.assertTrue(any(item.startswith("glob:cmake(Qt6*)") for item in keys))

    def test_literal_config_cmake_yields_cmake_and_lower(self):
        found = P.files_provides("%files devel\n/usr/lib64/cmake/Qt6Qml/Qt6QmlConfig.cmake\n", "qt6-qtdeclarative", "x86_64")
        keys = set().union(*found.values()) if found else set()
        self.assertIn("cmake(Qt6Qml)", keys)
        self.assertIn("cmake(qt6qml)", keys)

    def test_bare_pc_glob_is_registered(self):
        found = P.files_provides("%files devel\n%{_libdir}/pkgconfig/*.pc\n", "soundtouch", "x86_64")
        keys = set().union(*found.values()) if found else set()
        self.assertTrue(any(item.startswith("glob:pkgconfig(*)") for item in keys))

    def test_qt6_glob_does_not_match_kf6(self):
        self.assertFalse(fnmatch.fnmatchcase("KF6CoreAddons".lower(), "Qt6*".lower()))

    def test_name_macro_pc_is_expanded(self):
        found = P.files_provides("%files devel\n%{_libdir}/pkgconfig/%{name}.pc\n", "zimg", "x86_64")
        keys = set().union(*found.values()) if found else set()
        self.assertIn("pkgconfig(zimg)", keys)

    def test_question_mark_pc_glob_matches_amrnb(self):
        found = P.files_provides("%files devel\n%{_libdir}/pkgconfig/opencore-amr??.pc\n", "opencore-amr", "x86_64")
        keys = set().union(*found.values()) if found else set()
        self.assertIn("glob:pkgconfig(opencore-amr??)@opencore-amr-devel", keys)
        self.assertTrue(fnmatch.fnmatchcase("opencore-amrnb", "opencore-amr??"))

    def test_filelist_devel_adds_pkgconfig_and_cmake_globs(self):
        found = P.files_provides(
            "%files -f %{_builddir}/%{name}.files\n\n%files devel -f %{_builddir}/%{name}-devel.files\n",
            "hyprutils", "x86_64")
        self.assertIn("glob:pkgconfig(*)@hyprutils-devel", found["hyprutils-devel"])
        self.assertIn("glob:cmake(*)@hyprutils-devel", found["hyprutils-devel"])
        main = found.get("hyprutils", set())
        self.assertFalse(any(item.startswith(("glob:pkgconfig", "glob:cmake")) for item in main))

    def test_filelist_without_devel_adds_globs_to_main(self):
        found = P.files_provides(
            "%files -f %{_builddir}/%{name}.files\n",
            "tomlplusplus", "x86_64")
        self.assertIn("glob:pkgconfig(*)@tomlplusplus", found["tomlplusplus"])
        self.assertIn("glob:cmake(*)@tomlplusplus", found["tomlplusplus"])


if __name__ == "__main__":
    unittest.main()
