import unittest

import planner as P


class BootOptions(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(list(P.boot_options([])), [])

    def test_singles_before_pairs(self):
        found = list(P.boot_options(["a", "b", "c"]))
        self.assertEqual(found[:3], [["a"], ["b"], ["c"]])
        self.assertEqual(found[3], ["a", "b"])
        self.assertIn(["b", "c"], found)
        self.assertLess(found.index(["b", "c"]), found.index(["a", "b", "c"]))


class BootDepOk(unittest.TestCase):
    def test_published_outside_graph_is_ok(self):
        class Store:
            def __contains__(self, name):
                return name == "gcc"

            def done(self, name, repos):
                return name == "gcc"

        class Fake:
            done = set()
            force = set()
            specs = Store()
            repos = {}

        fake = Fake()
        self.assertTrue(P.Planner._boot_dep_ok(fake, "gcc", {}))
        self.assertFalse(P.Planner._boot_dep_ok(fake, "missing", {}))

    def test_in_graph_is_ok(self):
        class Fake:
            done = set()
            force = set()
            specs = {}
            repos = {}

        self.assertTrue(P.Planner._boot_dep_ok(Fake(), "foo", {"foo": set()}))

    def test_forced_unpublished_is_not_ok(self):
        class Store:
            def __contains__(self, name):
                return name == "gtk3"

            def done(self, name, repos):
                return False

        class Fake:
            done = set()
            force = {"gtk3"}
            specs = Store()
            repos = {}

        self.assertFalse(P.Planner._boot_dep_ok(Fake(), "gtk3", {}))


if __name__ == "__main__":
    unittest.main()
