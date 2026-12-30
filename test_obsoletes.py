import io
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

import planner as P

FLAGS = {v: k for k, v in P._FLAGS.items()}


def entry(text):
    name, op, want = P.split_atom(text)
    if not op:
        return "<rpm:entry name=%s/>" % quoteattr(name)
    return '<rpm:entry name=%s flags="%s" epoch="%s" ver="%s" rel="%s"/>' % (quoteattr(name), FLAGS[op], *want)


def pkg(name, version="1.0", source=None, needs=(), gives=(), obsoletes=()):
    deps = "".join("<rpm:%s>%s</rpm:%s>" % (tag, "".join(map(entry, items)), tag)
                   for tag, items in (("provides", gives), ("requires", needs), ("obsoletes", obsoletes)))
    return ('<package><name>%s</name><version epoch="0" ver="%s" rel="1"/><format>'
            "<rpm:sourcerpm>%s-%s-1.src.rpm</rpm:sourcerpm>%s</format></package>" % (name, version, source or name, version, deps))


def repo(packages):
    xml = '<metadata xmlns="%s" xmlns:rpm="%s">%s</metadata>' % (P._NS["c"], P._NS["r"], "".join(packages))
    return P.parse_primary(io.BytesIO(xml.encode()))


def merged(stable, side):
    base = repo(stable)
    base.base = True
    return P.merge_repos([base, repo(side)])


class Tool:
    def __init__(self, rows):
        self.rows = rows

    def query(self, arch, path, kind, fmt, extra=()):
        return "".join("%s\x1f%s\x1c%s\x1c%s\x1d\x1e" % row for row in self.rows.get(Path(path).stem, ()))


class Planner:
    def __init__(self, data, specs, tool=None):
        self.repos = {"x86_64": data}
        self.specs = specs
        self.tool = tool
        self.resolver = P.Resolver(specs, self.repos, ["x86_64"])

    def own_requirements(self, spec):
        return spec.brs


def spec(name, brs=(), version="1.0", binary=None, gives=(), path=""):
    evr = ("0", version, "1")
    return P.Spec(name=name, path=path, evr=evr, arches=["x86_64"], rpm_name=name, brs={"x86_64": list(brs)},
                  binaries=[{"name": binary or name, "evr": list(evr), "provides": [list(g) for g in gives],
                             "files": [], "requires": []}])


def failures(data, wanted="old-devel", layers=(("app",),), extra=(), tool=None):
    specs = {"app": spec("app", [wanted])}
    specs.update({s.name: s for s in extra})
    return [row[3] for row in P.published_closure_failures(Planner(data, specs, tool), [list(l) for l in layers], 2)]


def pick(data, wanted):
    name, op, want = P.split_atom(wanted)
    return P._closure_pick(data, P.repo_entries(data, name, op, want), name, P.Obsoleted(data))


class Obsoletes(unittest.TestCase):
    def test_ranges_survive_merging(self):
        data = merged([pkg("a")], [pkg("b", "2.0", obsoletes=["a < 2.0-1"])])
        self.assertEqual(data.obsoletes_evr[("b", ("0", "2.0", "1"))], [("a", "<", ("0", "2.0", "1"))])
        self.assertEqual(data.obsoletes["b"], {"a"})

    def test_renamed_devel_in_side_tag(self):
        data = merged([pkg("curl", "8.16"), pkg("curl-devel", "8.16", "curl", needs=["curl = 8.15-1"])],
                      [pkg("curl", "8.24"), pkg("libcurl-devel", "8.24", "curl", needs=["curl = 8.24-1"],
                                                gives=["curl-devel = 8.24-1", "curl-devel(x86-64) = 8.24-1"],
                                                obsoletes=["curl-devel < 8.24-1"])])
        self.assertEqual(pick(data, "curl-devel"), ("libcurl-devel", ("0", "8.24", "1")))
        self.assertEqual(pick(data, "curl-devel(x86-64)"), ("libcurl-devel", ("0", "8.24", "1")))
        self.assertEqual(failures(data, "curl-devel"), [])

    def test_leftover_binary_cannot_obsolete_its_replacement(self):
        data = repo([pkg("curl-devel", "8.16", "curl", needs=["missing"], obsoletes=["libcurl-devel < 9"]),
                     pkg("libcurl-devel", "8.23", "curl", gives=["curl-devel = 8.23-1"], obsoletes=["curl-devel < 8.23-1"])])
        self.assertEqual(pick(data, "curl-devel")[0], "libcurl-devel")
        self.assertEqual(failures(data, "curl-devel"), [])

    def test_mutual_obsoletes_prefer_the_side_tag(self):
        data = merged([pkg("old-devel", "5.0", needs=["missing"], obsoletes=["new-devel"])],
                      [pkg("new-devel", "1.0", gives=["old-devel"], obsoletes=["old-devel"])])
        self.assertEqual(pick(data, "old-devel")[0], "new-devel")
        self.assertNotIn(("new-devel", ("0", "1.0", "1")), P.Obsoleted(data))

    def test_range_that_does_not_match_keeps_the_stop(self):
        data = merged([pkg("old-devel", "2.0", needs=["missing"])],
                      [pkg("new-devel", "3.0", gives=["old-devel"], obsoletes=["old-devel < 2.0"])])
        self.assertEqual(pick(data, "old-devel")[0], "old-devel")
        self.assertIn("pulls in old-devel", failures(data)[0])

    def test_broken_replacement_still_stops(self):
        data = merged([pkg("old-devel")], [pkg("new-devel", "2.0", needs=["missing"], gives=["old-devel"], obsoletes=["old-devel"])])
        self.assertIn("pulls in new-devel", failures(data)[0])

    def test_only_provider_is_still_checked(self):
        data = merged([pkg("old-devel", needs=["missing"])], [pkg("other", obsoletes=["old-devel"])])
        self.assertIn("pulls in old-devel", failures(data)[0])

    def test_self_obsoletes_are_ignored(self):
        data = repo([pkg("a", "2.0", obsoletes=["a < 3"])])
        self.assertEqual(P.Obsoleted(data).gone, {})

    def test_transitive_requirement(self):
        data = merged([pkg("top", needs=["old-devel"]), pkg("old-devel", needs=["missing"])],
                      [pkg("new-devel", "2.0", gives=["old-devel"], obsoletes=["old-devel < 2"])])
        self.assertEqual(failures(data, "top"), [])


class Choice(unittest.TestCase):
    def test_name_match_wins_over_newer(self):
        data = repo([pkg("cap", "1.0"), pkg("other", "9.0", gives=["cap", "cap(x86-64)"])])
        self.assertEqual(pick(data, "cap")[0], "cap")
        self.assertEqual(pick(data, "cap(x86-64)")[0], "cap")

    def test_newest_provider(self):
        data = repo([pkg("a", "1.0", gives=["cap"]), pkg("b", "10.0", gives=["cap"]), pkg("c", "9.0", gives=["cap"])])
        self.assertEqual(pick(data, "cap")[0], "b")

    def test_newest_obsoleted_provider_is_passed_over(self):
        data = repo([pkg("a", "1.0", gives=["cap"]), pkg("b", "10.0", gives=["cap"]), pkg("c", "2.0", gives=["cap"], obsoletes=["b"])])
        self.assertEqual(pick(data, "cap")[0], "c")

    def test_equal_versions_keep_name_order(self):
        data = repo([pkg("b", gives=["cap"]), pkg("a", gives=["cap"])])
        self.assertEqual(pick(data, "cap")[0], "a")


class Planned(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "next.spec"
        path.write_text("Name: next\nObsoletes: old-devel < %{version}\n")
        self.data = repo([pkg("old-devel", "1.0", needs=["missing"])])
        self.next = spec("next", version="2.0", binary="new-devel", gives=[("old-devel", "=", "2.0-1")], path=str(path))

    def run_with(self, limit, layers=(("next",), ("app",))):
        return failures(self.data, layers=layers, extra=[self.next], tool=Tool({"next": [("new-devel", "old-devel", "<", limit)]}))

    def test_earlier_build_obsoletes(self):
        self.assertEqual(self.run_with("2.0"), [])

    def test_later_build_does_not_count(self):
        self.assertIn("pulls in old-devel", self.run_with("2.0", (("app",), ("next",)))[0])

    def test_range_is_respected(self):
        self.assertIn("pulls in old-devel", self.run_with("0.5")[0])
