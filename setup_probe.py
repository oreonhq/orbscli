import json
import os
import platform
import runpy
import sys

MARK = "ORBSCLI_SETUP_RESULT "


class Captured(Exception):
    pass


class Version(tuple):
    major = property(lambda self: self[0])
    minor = property(lambda self: self[1])
    micro = property(lambda self: self[2])
    releaselevel = property(lambda self: self[3])
    serial = property(lambda self: self[4])


def lines(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip() and not line.strip().startswith("#")]
    return [str(item) for item in value]


def main():
    machine, full_version = sys.argv[1], sys.argv[2]
    platform.machine = lambda: machine
    if full_version:
        parts = [int(part) for part in full_version.split(".")[:3]]
        parts += [0] * (3 - len(parts))
        sys.version_info = Version((*parts, "final", 0))
        sys.version = full_version + sys.version[sys.version.index(" "):]
        platform.python_version = lambda: full_version
    sys.argv = ["setup.py", "egg_info"]
    sys.path.insert(0, os.getcwd())

    import setuptools
    from setuptools.dist import Distribution

    Distribution.fetch_build_eggs = lambda self, requires: []
    result = {}

    def capture(**attrs):
        scm = attrs.pop("use_scm_version", None)
        declared = lines(attrs.pop("setup_requires", None))
        dist = Distribution(attrs)
        dist.parse_config_files()
        dist.finalize_options()
        meta = dist.metadata
        extras = {key: lines(value) for key, value in (dist.extras_require or {}).items()}
        result.update(
            name=meta.name,
            version=str(meta.version) if meta.version is not None else None,
            install_requires=lines(dist.install_requires),
            setup_requires=declared + lines(getattr(dist, "setup_requires", None)),
            extras_require=extras,
            use_scm_version=bool(scm) or bool(getattr(dist, "use_scm_version", None)),
        )
        raise Captured

    setuptools.setup = capture
    import distutils.core
    distutils.core.setup = capture
    try:
        import setuptools._distutils.core as core
        core.setup = capture
    except ImportError:
        pass

    try:
        if os.path.isfile("setup.py"):
            runpy.run_path("setup.py", run_name="__main__")
        else:
            capture()
    except Captured:
        pass
    except SystemExit:
        pass
    if not result:
        print("setup.py never called setup()", file=sys.stderr)
        sys.exit(3)
    print(MARK + json.dumps(result))


main()
