import fnmatch
import unittest

import planner as P


class StemMatch(unittest.TestCase):
    def test_soundtouch_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match("soundtouch-devel", "soundtouch"))

    def test_libunibreak_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match("libunibreak-devel", "libunibreak"))

    def test_flac_devel_matches_pkgconfig_name(self):
        self.assertTrue(P._stem_match("flac-devel", "flac"))

    def test_unrelated_devel_does_not_match(self):
        self.assertFalse(P._stem_match("zlib-devel", "soundtouch"))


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


if __name__ == "__main__":
    unittest.main()
