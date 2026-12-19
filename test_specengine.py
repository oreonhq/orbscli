import tempfile
import unittest
from pathlib import Path

try:
    from . import specengine as E
except ImportError:
    import specengine as E

SPEC = """Name: demo
Version: 1.2
Release: 3%{?dist}
Summary: demo
License: MIT
BuildRequires: gcc
BuildRequires: make >= 4
%description
demo
%package devel
Summary: devel
Requires: %{name} = %{version}-%{release}
%description devel
devel
%files
"""


class OperationTests(unittest.TestCase):
    def test_splits_flags(self):
        target, ops = E.operations(["--target", "x86_64-redhat-linux", "--define", "a b c", "--undefine", "fedora",
                                    "--load", "/x/macros", "--with", "bootstrap", "--without", "docs"])
        self.assertEqual(target, "x86_64-redhat-linux")
        self.assertEqual(ops, (("define", "a", "b c"), ("undefine", "fedora"), ("load", "/x/macros"),
                               ("define", "_with_bootstrap", "--with-bootstrap"),
                               ("define", "_without_docs", "--without-docs")))

    def test_unknown_flag(self):
        with self.assertRaises(E.EngineError):
            E.operations(["--nope", "x"])


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.spec = Path(self.directory.name) / "demo.spec"
        self.spec.write_text(SPEC)
        self.engine = E.Engine(2)

    def tearDown(self):
        self.engine.close()
        self.directory.cleanup()

    def test_srpm_head(self):
        text = self.engine.query("x86_64-redhat-linux", (("define", "dist", ".or11"),), self.spec, "srpm",
                                 "%{NAME}\t%{VERSION}\t%{RELEASE}")
        self.assertEqual(text, "demo\t1.2\t3.or11")

    def test_binaries(self):
        text = self.engine.query("x86_64-redhat-linux", (), self.spec, "binaries", "%{NAME}\n")
        self.assertEqual(text, "demo\ndemo-devel\n")

    def test_buildrequires(self):
        text = self.engine.query("x86_64-redhat-linux", (), self.spec, "buildrequires")
        self.assertEqual(text.splitlines(), ["gcc", "make >= 4"])

    def test_expand_uses_macros(self):
        text = self.engine.query("x86_64-redhat-linux", (("define", "dist", ".zz"),), self.spec, "expand")
        self.assertIn("Release: 3.zz", text)

    def test_with_flag_reaches_spec(self):
        self.spec.write_text(SPEC.replace("BuildRequires: gcc", "%bcond_with boot\n%if %{with boot}\nBuildRequires: gcc\n%endif"))
        none = self.engine.query("x86_64-redhat-linux", (), self.spec, "buildrequires")
        some = self.engine.query("x86_64-redhat-linux", E.operations(["--with", "boot"])[1], self.spec,
                                 "buildrequires")
        self.assertEqual(none.splitlines(), ["make >= 4"])
        self.assertEqual(some.splitlines(), ["gcc", "make >= 4"])

    def test_failure_message(self):
        self.spec.write_text("Name: demo\n%bogus\n")
        with self.assertRaises(E.EngineError):
            self.engine.query("x86_64-redhat-linux", (), self.spec, "expand")


if __name__ == "__main__":
    unittest.main()
