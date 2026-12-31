import io
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

import orbscli
import planner as P
import soname_sources as U
import sonames as S

W = "()(64bit)"


def metadata(packages):
    rows = []
    for binary, source, version, rel, given, used in packages:
        rows.append(
            '<package><name>%s</name><version epoch="0" ver="%s" rel="%s"/><format><rpm:sourcerpm>%s-%s-%s.src.rpm</rpm:sourcerpm>'
            "<rpm:provides>%s</rpm:provides><rpm:requires>%s</rpm:requires></format></package>" % (
                binary, version, rel, source, version, rel,
                "".join("<rpm:entry name=%s/>" % quoteattr(c) for c in given),
                "".join("<rpm:entry name=%s/>" % quoteattr(c) for c in used)))
    xml = '<metadata xmlns="%s" xmlns:rpm="%s">%s</metadata>' % (P._NS["c"], P._NS["r"], "".join(rows))
    return P.parse_primary(io.BytesIO(xml.encode()))


def pkg(name, version="1.0", given=(), used=(), source=None, rel="1"):
    return (name, source or name, version, rel, list(given), list(used))


def tarball(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, body in files.items():
            data = body.encode()
            info = tarfile.TarInfo("top/" + name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def cmake(**libs):
    body = "cmake_minimum_required(VERSION 3.10)\nproject(demo C)\n"
    for lib, so in libs.items():
        body += "add_library(%s SHARED a.c)\nset_target_properties(%s PROPERTIES SOVERSION %s VERSION %s.0.0)\n" % (lib, lib, so, so)
    return {"CMakeLists.txt": body}


def meson(lib, so):
    return {"meson.build": "project('demo', 'c', version : '1.0')\nshared_library('%s', 'a.c', soversion : '%s')\n" % (lib, so)}


def libtool(lib, info):
    return {"configure.ac": "AC_INIT([demo],[1.0])\nLT_INIT\nAC_OUTPUT\n",
            "Makefile.am": "lib_LTLIBRARIES = lib%s.la\nlib%s_la_LDFLAGS = -version-info %s\n" % (lib, lib, info)}


class FakeCli:
    def __init__(self):
        self.files = {}

    def _genbr_http(self):
        return None

    def _fetch_source_archive(self, _client, url, dest):
        if url not in self.files:
            return None
        Path(dest).write_bytes(self.files[url])
        return (dest, "")


class FakeTool:
    def __init__(self, root):
        self.cli = FakeCli()
        self.cache_dir = Path(root) / "cache"

    def expanded(self, _arch, path, _extra=()):
        return Path(path).read_text()


class FakeStore(dict):
    def load(self, name):
        return self[name]

    peek = load

    def evr(self, name):
        return self[name].evr, self[name].rpm_name, ""

    def prefetch(self, _names, _jobs):
        pass


def spec_text(name, version, files=("lib*.so.*",), build="%cmake", extra=""):
    listing = "".join("/usr/lib64/%s\n" % f for f in files)
    return "Name: %s\nVersion: %s\nSource0: https://example.org/%s-%s.tar.gz\n%s\n%%build\n%s\n\n%%files\n%s" % (
        name, version, name, version, extra, build, listing)


LLVM_GLOBALS = "%global maj_ver 23\n%global min_ver 1\n%global so_suffix %{maj_ver}.%{min_ver}\n"


class Base(unittest.TestCase):
    arch = "x86_64"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.tool = FakeTool(self.root)
        self.store = FakeStore()

    def spec(self, name, version="1.0", rel="1", raw=None, **kw):
        path = self.root / name / (name + ".spec")
        path.parent.mkdir(exist_ok=True)
        path.write_text(raw if raw is not None else spec_text(name, version, **kw))
        self.store[name] = P.Spec(name=name, path=str(path), evr=("0", version, rel), arches=[self.arch], rpm_name=name)

    def tree(self, name, version, files):
        self.tool.cli.files["https://example.org/%s-%s.tar.gz" % (name, version)] = tarball(files)

    def check(self, packages, chain):
        c = S.Checker(self.tool, self.store, {self.arch: metadata(packages)}, [self.arch])
        c.detect(chain)
        return c


class Matcher(unittest.TestCase):
    def test_exact(self):
        caps = {"libLLVM.so.23.1" + W}
        self.assertTrue(orbscli._repo_has_atom("libLLVM.so.23.1" + W, caps))
        self.assertFalse(orbscli._repo_has_atom("libLLVM.so.22.1" + W, caps))
        self.assertFalse(hasattr(orbscli, "_dso_family_in_repo"))

    def test_width(self):
        self.assertFalse(orbscli._repo_has_atom("libfoo.so.1()", {"libfoo.so.1" + W}))
        self.assertFalse(orbscli._repo_has_atom("libfoo.so.1()", {"libfoo.so.1()(32bit)"}))
        self.assertFalse(orbscli._repo_has_atom("libfoo.so.1" + W, {"libfoo.so.1()"}))
        self.assertTrue(orbscli._repo_has_atom("libfoo.so.1()", {"libfoo.so.1()"}))
        self.assertEqual(S.split_cap("libfoo.so.1()"), ("libfoo", "1", ""))
        self.assertIsNone(S.split_cap("libfoo.so.1.debug" + W))

    def test_repo_exact(self):
        repo = metadata([pkg("foo", given=["libfoo.so.2" + W])])
        self.assertFalse(repo.satisfies("libfoo.so.1" + W, "", None))


class Detection(Base):
    def llvm(self, consumer_rel="2"):
        files = ["libLLVM.so.23.1", "libclang.so.23*", "liblldCommon.so.*"]
        self.spec("llvm", "23.1.0", files=files, extra=LLVM_GLOBALS)
        self.spec("mesa", "25.0", consumer_rel)
        self.spec("lld-user", "2.0", "2")
        self.spec("clangd-user", "3.0", "2")
        return [pkg("llvm-libs", "22.1.8", ["libLLVM.so.22.1" + W, "libclang.so.22.1" + W, "liblldCommon.so.22.1" + W], source="llvm"),
                pkg("clang", "22.1.8", used=["libLLVM.so.22.1" + W], source="llvm"),
                pkg("mesa", "25.0", used=["libLLVM.so.22.1" + W]),
                pkg("lld-user", "2.0", used=["liblldCommon.so.22.1" + W]),
                pkg("clangd-user", "3.0", used=["libclang.so.22.1" + W])]

    def test_llvm_major(self):
        data = self.llvm()
        c = self.check(data, ["llvm"])
        self.assertEqual({ch.cap: (ch.new, ch.consumers) for ch in c.changes}, {
            "libLLVM.so.22.1" + W: ("libLLVM.so.23.1" + W, ("mesa",)),
            "libclang.so.22.1" + W: ("libclang.so.23.1" + W, ("clangd-user",)),
            "liblldCommon.so.22.1" + W: ("liblldCommon.so.23.1" + W, ("lld-user",))})
        with self.assertRaises(P.HardStop) as stop:
            c.verify([["llvm"]])
        self.assertIn("llvm removes libLLVM.so.22.1" + W, str(stop.exception))
        self.assertIn("not in the chain: mesa", str(stop.exception))

    def test_llvm_consumers_rebuilt(self):
        data = self.llvm()
        chain = ["llvm", "mesa", "lld-user", "clangd-user"]
        c = self.check(data, chain)
        graph = {n: set() for n in chain}
        c.order(graph)
        self.assertEqual(graph["mesa"], {"llvm"})
        c.verify([["llvm"], chain[1:]])
        with self.assertRaises(P.HardStop):
            c.verify([chain[1:], ["llvm"]])

    def test_no_release_bump(self):
        c = self.check(self.llvm("1"), ["llvm", "lld-user", "clangd-user"])
        self.assertIn("without a Release bump: mesa", "\n".join(c.problems([["llvm"], ["lld-user", "clangd-user"]], {"mesa"})))
        self.assertIn("need a Release bump: mesa", "\n".join(c.problems([["llvm"], ["lld-user", "clangd-user"]])))

    def test_published_bootstrap_awaits_full_build(self):
        c = self.check(self.llvm("1"), ["llvm", "lld-user", "clangd-user"])
        chain = [["llvm"], ["mesa", "lld-user", "clangd-user"]]
        self.assertIn("without a Release bump: mesa", "\n".join(c.problems(chain, {"mesa"})))
        c.unfinished = {"mesa"}
        self.assertEqual(c.problems(chain, {"mesa"}), [])

    def test_opt_in_additions(self):
        c = self.check(self.llvm("1"), ["llvm"])
        self.assertEqual(c.additions(), [])
        c.add = True
        self.assertEqual(c.additions(), ["clangd-user", "lld-user"])

    def test_point_release(self):
        self.spec("llvm", "23.1.8", files=["libLLVM.so.23.1", "liblldCommon.so.*"], extra=LLVM_GLOBALS)
        self.spec("mesa")
        c = self.check([pkg("llvm", "23.1.7", ["libLLVM.so.23.1" + W, "liblldCommon.so.23.1" + W]),
                        pkg("mesa", used=["libLLVM.so.23.1" + W, "liblldCommon.so.23.1" + W])], ["llvm"])
        self.assertEqual(c.changes, [])
        self.assertEqual(c.unknown(), [])

    def upstream_case(self, build, make, before, after):
        self.spec("foo", "2.1", files=["libfoo.so.*"], build=build)
        self.spec("user")
        self.tree("foo", "2.0", make("foo", before))
        self.tree("foo", "2.1", make("foo", after))
        return self.check([pkg("foo", "2.0", ["libfoo.so.3" + W]), pkg("user", used=["libfoo.so.3" + W])], ["foo"])

    def systems(self):
        return [("%cmake", lambda l, s: cmake(**{l: s}), "3", "4"), ("%meson", meson, "3", "4"),
                ("./configure --prefix=/usr", libtool, "3:0:0", "4:0:0")]

    def test_glob_unchanged(self):
        for build, make, a, _b in self.systems():
            with self.subTest(build):
                shutil.rmtree(self.tool.cache_dir, ignore_errors=True)
                c = self.upstream_case(build, make, a, a)
                self.assertEqual(c.changes, [])
                self.assertEqual(c.unknown(), [])

    def test_glob_changed(self):
        for build, make, a, b in self.systems():
            with self.subTest(build):
                shutil.rmtree(self.tool.cache_dir, ignore_errors=True)
                c = self.upstream_case(build, make, a, b)
                self.assertEqual([ch.new for ch in c.changes], ["libfoo.so.4" + W])

    def test_unconfirmed_is_unknown(self):
        c = self.upstream_case("%cmake", lambda l, s: cmake(**{l: s}), "7", "8")
        self.assertEqual(c.changes, [])
        self.assertEqual(len(c.unknown()), 1)
        c.verify([["foo"]])

    def test_unreadable_is_unknown(self):
        self.spec("foo", "2.1", files=["libfoo.so.*"])
        c = self.check([pkg("foo", "2.0", ["libfoo.so.3" + W]), pkg("user", used=["libfoo.so.3" + W])], ["foo"])
        self.assertEqual(c.changes, [])
        self.assertIn("soname unknown", c.unknown()[0])

    def compat_data(self):
        self.spec("foo", "2.0", files=["libfoo.so.2*"])
        self.spec("user")
        return [pkg("foo", "1.0", ["libfoo.so.1" + W]), pkg("user", used=["libfoo.so.1" + W])]

    def test_compat_published(self):
        data = self.compat_data()
        self.assertEqual(len(self.check(data, ["foo"]).changes), 1)
        self.spec("compat-foo", "1.0")
        self.assertEqual(self.check(data + [pkg("compat-foo", "1.0", ["libfoo.so.1" + W])], ["foo"]).changes, [])

    def test_compat_in_tree(self):
        data = self.compat_data()
        self.spec("compat-foo", "1.0", files=["libfoo.so.1.*"])
        self.assertEqual(self.check(data, ["foo", "compat-foo"]).changes, [])

    def test_widths_separate(self):
        data = self.compat_data() + [pkg("compat-foo", "1.0", ["libfoo.so.1()"]), pkg("narrow", used=["libfoo.so.1()"])]
        c = self.check(data, ["foo"])
        self.assertEqual([(ch.cap, ch.consumers) for ch in c.changes], [("libfoo.so.1" + W, ("user",))])

    def test_one_of_several(self):
        self.spec("foo", "2.1", files=["lib*.so.*"])
        self.spec("a")
        self.spec("b")
        self.tree("foo", "2.0", cmake(foo=1, bar=5))
        self.tree("foo", "2.1", cmake(foo=1, bar=6))
        c = self.check([pkg("foo", "2.0", ["libfoo.so.1" + W, "libbar.so.5" + W]), pkg("a", used=["libfoo.so.1" + W]),
                        pkg("b", used=["libbar.so.5" + W])], ["foo"])
        self.assertEqual([(ch.cap, ch.consumers) for ch in c.changes], [("libbar.so.5" + W, ("b",))])

    def test_side_tag_replaces_stable(self):
        self.spec("foo", "2.1", files=["libfoo.so.2*"])
        stable = metadata([pkg("foo", "1.0", ["libfoo.so.1" + W]), pkg("user", used=["libfoo.so.1" + W])])
        stable.base = True
        side = metadata([pkg("foo", "2.0", ["libfoo.so.2" + W]), pkg("user", rel="2", used=["libfoo.so.2" + W])])
        pub = S.Published(P.merge_repos([stable, side]))
        self.assertEqual(list(pub.provides["foo"]), ["libfoo.so.2" + W])
        self.assertEqual(pub.consumers("foo", "libfoo.so.2" + W), {"user"})

    def test_symbol_versions_fold(self):
        pub = S.Published(metadata([pkg("foo", given=["libfoo.so.1" + W, "libfoo.so.1" + W + "(FOO_1)"]),
                                    pkg("user", used=["libfoo.so.1" + W + "(FOO_1)"])]))
        self.assertEqual(list(pub.provides["foo"]), ["libfoo.so.1" + W])
        self.assertEqual(pub.consumers("foo", "libfoo.so.1" + W), {"user"})

    def test_autosplit_entries(self):
        ev = S.Evidence("%install\noreon-build autosplit -- \\\n  libs:/usr/lib64/libfoo.so.2* \\\n  devel:/usr/lib64/libfoo.so\n")
        self.assertEqual(S.judge_spec(ev, "libfoo.so.1" + W, "5.0", "6.0")[:2], (S.REMOVED, "libfoo.so.2" + W))

    def test_declared(self):
        ev = S.Evidence("Provides: libfoo.so.2" + W + "\n")
        self.assertEqual(S.judge_spec(ev, "libfoo.so.1" + W, "5.0", "6.0")[:2], (S.REMOVED, "libfoo.so.2" + W))

    def test_previous_urls(self):
        self.assertEqual(S.previous_urls("https://e.org/1.93.0/b_1_93_0.zip", "1.93.0", "1.90.0"), ["https://e.org/1.90.0/b_1_90_0.zip"])


class NarrowDetection(Base):
    arch = "i686"

    def test_narrow(self):
        self.spec("foo", "2.0", files=["libfoo.so.2*"])
        self.spec("user")
        c = self.check([pkg("foo", "1.0", ["libfoo.so.1()"]), pkg("user", used=["libfoo.so.1()"]),
                        pkg("other", "1.0", ["libfoo.so.1" + W])], ["foo"])
        self.assertEqual([ch.new for ch in c.changes], ["libfoo.so.2()"])
        self.assertIsNone(U.single([""]))


if __name__ == "__main__":
    unittest.main()
