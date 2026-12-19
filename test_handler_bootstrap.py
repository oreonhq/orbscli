import unittest

import planner as P


class HandlerNeedsBootstrap(unittest.TestCase):
    def test_bootstrap_when_gated_require_is_in_the_chain(self):
        class Repo:
            provides = {}
            requires = {}
            binaries = {}
            sources = {}

        class Resolver:
            chain = {"java-25-openjdk"}

            def served(self, repo, name, op, want):
                return name == "java-25-openjdk-devel"

            def repo_br_gaps(self, name, op, want, arch):
                return set(), set(), {}

            def spec_providers(self, name, op, want):
                return {"java-25-openjdk"} if name == "java-25-openjdk-devel" else set()

        class Handler:
            @staticmethod
            def gated_requires(full, boot):
                return [item for item in full if item not in boot]

        class Fake:
            repos = {"x86_64": Repo()}
            resolver = Resolver()
            handler_needs_bootstrap = P.Planner.handler_needs_bootstrap
            with_dynamic = P.Planner.with_dynamic

            def gated_dynamic(self, spec, arch):
                return [], []

            def own_requirements(self, spec, extra=(), dynamic=None):
                if extra:
                    return {"x86_64": ["make", "gcc"]}
                return {"x86_64": ["make", "gcc", "java-25-openjdk-devel"]}

            def bootstrap_changes(self, spec):
                return True

        class Spec:
            name = "tzdata"
            arches = ("x86_64",)
            flags = ("bootstrap",)

        fake = Fake()
        fake.specs = {"tzdata": Spec()}
        orig = P._handler
        P._handler = lambda spec: Handler
        try:
            self.assertTrue(fake.handler_needs_bootstrap("tzdata"))
            fake.resolver.chain = set()
            self.assertFalse(fake.handler_needs_bootstrap("tzdata"))
        finally:
            P._handler = orig


if __name__ == "__main__":
    unittest.main()
