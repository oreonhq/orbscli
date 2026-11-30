import unittest

import planner as P


class SplitReplacements(unittest.TestCase):
    def _planner(self, updates, provides, brs):
        class Store(dict):
            def done(self, name, repos):
                return False

        class Resolver:
            def __init__(self):
                self.chain = set(provides)

            def spec_providers(self, atom, op, want):
                return set(provides.get(atom, ()))

        class Fake:
            done = set()
            bootstrap = {}
            specs = Store()
            resolver = Resolver()
            replaced = lambda self, name: []
            stale_replacement = lambda self, name: False
            buildroot_update = lambda self, name: updates.get(name, [])
            lead_reason = P.Planner.lead_reason
            chain_br_providers = P.Planner.chain_br_providers
            split_replacements = P.Planner.split_replacements
            early_node = P.Planner.early_node
            early_deps = P.Planner.early_deps
            plain_early = P.Planner.plain_early
            handler_needs_bootstrap = lambda self, name: False
            alt_owners = lambda self, name: None

            def own_requirements(self, spec, extra=(), dynamic=None):
                return {"x86_64": list(brs.get(spec.name, ()))}

        fake = Fake()
        for name in set(updates) | {item for owners in provides.values() for item in owners}:
            spec = type("Spec", (), {
                "name": name,
                "obsoletes": (),
                "binaries": (),
                "path": None,
                "arches": ("x86_64",),
                "flags": (),
                "brs": {"x86_64": brs.get(name, ())},
            })()
            fake.specs[name] = spec
        return fake

    def test_base_package_waits_for_in_chain_buildrequires(self):
        planner = self._planner(
            {"tzdata": ["tzdata"], "kernel-headers": ["kernel-headers"]},
            {"java-25-openjdk-devel": {"java-25-openjdk"}},
            {"tzdata": ["java-25-openjdk-devel"], "kernel-headers": ["make"]},
        )
        graph = {
            "tzdata": set(),
            "java-25-openjdk": set(),
            "kernel-headers": set(),
            "glibc": set(),
        }
        notes, reasons = {}, {}
        planner.split_replacements(graph, reasons, notes)
        self.assertIn("java-25-openjdk", graph["tzdata"])
        self.assertNotIn("tzdata", graph["java-25-openjdk"])
        self.assertIn("tzdata", graph["glibc"])
        self.assertIn("kernel-headers", graph["glibc"])
        self.assertNotIn("java-25-openjdk", graph["kernel-headers"])
        self.assertNotIn("tzdata", graph["kernel-headers"])
        index = {name: i for i, layer in enumerate(self._layers(graph)) for name in layer}
        self.assertLessEqual(index["kernel-headers"], index["java-25-openjdk"])
        self.assertLess(index["java-25-openjdk"], index["tzdata"])
        self.assertLess(index["tzdata"], index["glibc"])

    def test_base_package_waits_when_provider_cannot_go_first(self):
        planner = self._planner(
            {"tzdata": ["tzdata"]},
            {"java-25-openjdk-devel": {"java-25-openjdk"}},
            {"tzdata": ["java-25-openjdk-devel"], "java-25-openjdk": ["tool"]},
        )
        graph = {
            "tzdata": set(),
            "java-25-openjdk": {"tool"},
            "tool": set(),
            "glibc": set(),
        }
        notes, reasons = {}, {"tool": ["held"]}
        planner.split_replacements(graph, reasons, notes)
        self.assertIn("java-25-openjdk", graph["tzdata"])
        self.assertNotIn("tzdata", graph["java-25-openjdk"])
        self.assertIn("tzdata", graph["glibc"])
        self.assertNotIn("tzdata", graph["tool"])
        index = {name: i for i, layer in enumerate(self._layers(graph)) for name in layer}
        self.assertLess(index["java-25-openjdk"], index["tzdata"])
        self.assertLess(index["tzdata"], index["glibc"])

    def _layers(self, graph):
        remaining = set(graph)
        layers = []
        while remaining:
            ready = sorted(name for name in remaining if graph[name] <= set(graph) - remaining)
            if not ready:
                raise AssertionError("cycle left in " + ", ".join(sorted(remaining)))
            layers.append(ready)
            remaining -= set(ready)
        return layers


if __name__ == "__main__":
    unittest.main()
