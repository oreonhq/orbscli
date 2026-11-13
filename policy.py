# Copyright (C) 2026 Oreon HQ
# SPDX-License-Identifier: GPL-3.0-or-later

"""Packaging rules that do not need a model.

groups/<release> is the ownership list for that release.
lint and commit-check enforce the spec rules.
why reads a chain log and drops the lines that look like errors but are not.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import click

COPYRIGHT = "# Copyright (C) 2026 Oreon HQ\n# SPDX-License-Identifier: GPL-2.0-or-later\n"
COMMIT_RE = re.compile(r"^([A-Za-z0-9_.+-]+): (\S.*)$")
LOOKASIDE_RE = re.compile(r"(?i)(fedoraproject\.org|src\.fedoraproject\.org|download\.fedoraproject)")
NOISE_RE = re.compile(
    r"("
    r"Performing Test .* - Failed"
    r"|argument unused during compilation"
    r"|unknown warning option"
    r"|^\d+ warning generated"
    r"|Werror="
    r"|RPM build warnings"
    r"|source_date_epoch_from_changelog"
    r")"
)
REAL_RE = re.compile(
    r"("
    r"(?<![\w-])error:"
    r"|fatal error:"
    r"|Bad exit status"
    r"|No space left on device"
    r"|command not found"
    r"|No module named"
    r"|File must begin with"
    r"|Could not open %files"
    r"|Nothing provides"
    r"|conflicts with"
    r"|ninja: build stopped"
    r"|collect2: error"
    r"|lto1: fatal"
    r"|Killed"
    r")"
)


def release_spec_root(spec_root=None, release=None) -> Path:
    if spec_root is not None:
        return Path(spec_root).expanduser()
    if not release:
        raise click.UsageError("pass --release or --spec-root")
    return repo_root() / release


def repo_root() -> Path:
    here = Path(__file__).resolve().parent.parent / "rpm-specfiles"
    if (here / "groups").is_dir():
        return here
    cwd = Path.cwd()
    for cand in (cwd, cwd.parent):
        if (cand / "groups").is_dir():
            return cand
    return here


def _parse_group_file(path: Path, release_from_name: str | None) -> list[dict]:
    groups = []
    cur = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = {
                "name": line[1:-1],
                "summary": "",
                "maintainers": [],
                "release": release_from_name or "",
                "packages": [],
            }
            groups.append(cur)
            continue
        if cur is None or ":" not in line:
            raise click.ClickException("bad groups line %s" % raw)
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key == "packages":
            cur["packages"] = [p.strip() for p in val.split(",") if p.strip()]
        elif key == "maintainer":
            for person in [p.strip() for p in val.split(",") if p.strip()]:
                if person not in cur["maintainers"]:
                    cur["maintainers"].append(person)
        elif key == "release":
            if release_from_name and val != release_from_name:
                raise click.ClickException("%s says release %s but the file is %s" % (path.name, val, release_from_name))
            cur["release"] = val
        elif key == "summary":
            cur[key] = val
        else:
            raise click.ClickException("unknown groups field %s" % key)
    return groups


def load_groups(path: Path | None = None) -> list[dict]:
    path = path or (repo_root() / "groups")
    if path.is_dir():
        files = sorted(p for p in path.iterdir() if p.is_file() and not p.name.startswith("."))
        if not files:
            raise click.ClickException("no group files in %s" % path)
        groups = []
        for f in files:
            groups.extend(_parse_group_file(f, f.name))
        return groups
    if not path.is_file():
        raise click.ClickException("no groups at %s" % path)
    return _parse_group_file(path, None)


def format_maintainers(group: dict) -> str:
    people = group.get("maintainers") or []
    if not people:
        return "unassigned"
    return ", ".join(people)


def package_index(groups: list[dict]) -> dict[tuple[str, str], dict]:
    out = {}
    for g in groups:
        for pkg in g["packages"]:
            key = (g["release"], pkg)
            if key in out:
                raise click.ClickException("%s/%s is in %s and %s" % (g["release"], pkg, out[key]["name"], g["name"]))
            out[key] = g
    return out


def check_groups(groups: list[dict], root: Path | None = None) -> list[str]:
    root = root or repo_root()
    problems = []
    idx = package_index(groups)
    seen = set()
    for spec in sorted(root.glob("*/*/*.spec")):
        rel = spec.parent.parent.name
        name = spec.parent.name
        seen.add((rel, name))
        if (rel, name) not in idx:
            problems.append("%s/%s is not in groups/" % (rel, name))
    for (rel, name), g in idx.items():
        if (rel, name) not in seen:
            problems.append("groups/ lists %s/%s in %s but there is no spec" % (rel, name, g["name"]))
    named = set()
    for g in groups:
        key = (g.get("release") or "", g["name"])
        if key in named:
            problems.append("group %s is listed twice in %s" % (g["name"], g.get("release") or "groups"))
        named.add(key)
        if not g.get("maintainers"):
            problems.append("group %s has no maintainer" % g["name"])
    return problems


def lint_spec(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    problems = []
    if not text.startswith(COPYRIGHT):
        problems.append("missing the Oreon HQ copyright header")
    m = re.search(r"(?m)^Name:\s*(\S+)", text)
    if m and "%{" not in m.group(1) and m.group(1) != path.stem:
        problems.append("Name is %s but the file is %s.spec" % (m.group(1), path.stem))
    for i, line in enumerate(text.splitlines(), 1):
        if LOOKASIDE_RE.search(line) and re.match(r"(?i)\s*(Source|Patch)\d*\s*:", line):
            problems.append("line %s uses a lookaside host. use the upstream tarball URL" % i)
    return problems


def packages_touched(paths: list[str]) -> list[tuple[str, str]]:
    found = []
    for raw in paths:
        parts = Path(raw).parts
        if len(parts) < 2 or not parts[0].startswith("oreon-"):
            continue
        found.append((parts[0], parts[1]))
    out = []
    for item in found:
        if item not in out:
            out.append(item)
    return out


def check_commit(message: str, paths: list[str]) -> list[str]:
    problems = []
    touched = packages_touched(paths)
    if not touched:
        return problems
    if len(touched) != 1:
        problems.append("this commit touches more than one package: %s" % ", ".join("%s/%s" % t for t in touched))
        return problems
    rel, name = touched[0]
    m = COMMIT_RE.match(message.strip().splitlines()[0] if message.strip() else "")
    if not m:
        problems.append("commit subject must look like '%s: what changed'" % name)
        return problems
    if m.group(1) != name:
        problems.append("subject starts with %s but the files are %s/%s" % (m.group(1), rel, name))
    if not m.group(2).strip():
        problems.append("the subject needs an action after the colon")
    return problems


def interesting_log_lines(text: str, limit: int = 40) -> list[str]:
    hits = []
    seen = set()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "Installed (but unpackaged) file(s) found" in line:
            j = i + 1
            paths = []
            while j < len(lines) and lines[j].strip().startswith("/"):
                paths.append(lines[j])
                j += 1
            fresh = [p for p in paths if p.strip()[:300] not in seen]
            if fresh or (not paths and line.strip()[:300] not in seen):
                _add_hit(hits, seen, line)
                for path in paths:
                    _add_hit(hits, seen, path)
            i = j
            continue
        if REAL_RE.search(line):
            _add_hit(hits, seen, line)
        i += 1
    if len(hits) > limit:
        return hits[-limit:]
    return hits


def _add_hit(hits: list[str], seen: set[str], line: str) -> None:
    text = line.strip()[:300]
    if not text or text in seen:
        return
    seen.add(text)
    hits.append(text)


_NAME_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")


def _read_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if text.endswith("\n"):
        text = text[:-1]
    return text.split("\n")


def _write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _check_name(kind: str, name: str) -> None:
    if not name or not _NAME_RE.match(name):
        raise click.ClickException("bad %s name %s" % (kind, name))


def _release_path(release: str, root: Path) -> Path:
    _check_name("release", release)
    path = root / "groups" / release
    if not path.is_file():
        raise click.ClickException("no group file groups/%s" % release)
    return path


def _iter_sections(lines: list[str]):
    starts = [i for i, line in enumerate(lines) if line.strip().startswith("[") and line.strip().endswith("]")]
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(lines)
        yield lines[start].strip()[1:-1], start, end


def _section_bounds(lines: list[str], name: str):
    found = [(start, end) for gname, start, end in _iter_sections(lines) if gname == name]
    if not found:
        return None
    if len(found) > 1:
        raise click.ClickException("group %s is listed twice" % name)
    return found[0]


def _packages_at(lines: list[str], start: int, end: int):
    for i in range(start, end):
        if lines[i].startswith("packages:"):
            pkgs = [p.strip() for p in lines[i].split(":", 1)[1].split(",") if p.strip()]
            return i, pkgs
    return None, []


def _people_in(lines: list[str], start: int, end: int) -> list[str]:
    people = []
    for i in range(start, end):
        if not lines[i].startswith("maintainer:"):
            continue
        for person in [p.strip() for p in lines[i].split(":", 1)[1].split(",") if p.strip()]:
            if person not in people:
                people.append(person)
    return people


def _require_spec(root: Path, release: str, package: str) -> None:
    spec = root / release / package / ("%s.spec" % package)
    if not spec.is_file():
        raise click.ClickException("no spec %s/%s/%s.spec" % (release, package, package))


def _find_package(lines: list[str], package: str):
    hits = []
    for name, start, end in _iter_sections(lines):
        idx, pkgs = _packages_at(lines, start, end)
        if package in pkgs:
            hits.append((name, idx, pkgs))
    if len(hits) > 1:
        raise click.ClickException("%s is listed in more than one group" % package)
    return hits[0] if hits else None


def add_package(package: str, group: str, release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("package", package)
    _check_name("group", group)
    _require_spec(root, release, package)
    path = _release_path(release, root)
    lines = _read_lines(path)
    bounds = _section_bounds(lines, group)
    if not bounds:
        raise click.ClickException("no group %s in groups/%s" % (group, release))
    hit = _find_package(lines, package)
    if hit:
        if hit[0] == group:
            raise click.ClickException("%s is already in %s" % (package, group))
        raise click.ClickException("%s is already in %s. move it instead" % (package, hit[0]))
    start, end = bounds
    idx, pkgs = _packages_at(lines, start, end)
    if idx is None:
        insert_at = end
        while insert_at > start + 1 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, "packages: %s" % package)
    else:
        pkgs.append(package)
        lines[idx] = "packages: " + ", ".join(pkgs)
    _write_lines(path, lines)


def remove_package(package: str, release: str, root: Path | None = None) -> str:
    root = root or repo_root()
    _check_name("package", package)
    path = _release_path(release, root)
    lines = _read_lines(path)
    hit = _find_package(lines, package)
    if not hit:
        raise click.ClickException("%s is not in groups/%s" % (package, release))
    name, idx, pkgs = hit
    pkgs = [p for p in pkgs if p != package]
    lines[idx] = "packages: " + ", ".join(pkgs) if pkgs else "packages:"
    _write_lines(path, lines)
    return name


def move_package(package: str, group: str, release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("package", package)
    _check_name("group", group)
    _require_spec(root, release, package)
    path = _release_path(release, root)
    lines = _read_lines(path)
    bounds = _section_bounds(lines, group)
    if not bounds:
        raise click.ClickException("no group %s in groups/%s" % (group, release))
    hit = _find_package(lines, package)
    if not hit:
        raise click.ClickException("%s is not in groups/%s. add it instead" % (package, release))
    if hit[0] == group:
        raise click.ClickException("%s is already in %s" % (package, group))
    src_idx, src_pkgs = hit[1], [p for p in hit[2] if p != package]
    lines[src_idx] = "packages: " + ", ".join(src_pkgs) if src_pkgs else "packages:"
    start, end = _section_bounds(lines, group)
    idx, pkgs = _packages_at(lines, start, end)
    if idx is None:
        insert_at = end
        while insert_at > start + 1 and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, "packages: %s" % package)
    else:
        pkgs.append(package)
        lines[idx] = "packages: " + ", ".join(pkgs)
    _write_lines(path, lines)


def create_group(name: str, release: str, summary: str, maintainer: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("group", name)
    if not summary.strip():
        raise click.ClickException("summary is empty")
    if not maintainer.strip():
        raise click.ClickException("maintainer is empty")
    path = _release_path(release, root)
    lines = _read_lines(path)
    if _section_bounds(lines, name):
        raise click.ClickException("group %s already exists in groups/%s" % (name, release))
    if lines and lines[-1].strip() != "":
        lines.append("")
    lines.extend([
        "[%s]" % name,
        "summary: %s" % summary.strip(),
        "maintainer: %s" % maintainer.strip(),
        "packages:",
    ])
    _write_lines(path, lines)


def delete_group(name: str, release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("group", name)
    path = _release_path(release, root)
    lines = _read_lines(path)
    bounds = _section_bounds(lines, name)
    if not bounds:
        raise click.ClickException("no group %s in groups/%s" % (name, release))
    start, end = bounds
    _idx, pkgs = _packages_at(lines, start, end)
    if pkgs:
        raise click.ClickException("%s still has %s package(s). move or remove them first" % (name, len(pkgs)))
    lines = lines[:start] + lines[end:]
    while start > 0 and start < len(lines) and lines[start - 1].strip() == "" and lines[start].strip() == "":
        del lines[start]
    if start > 0 and start < len(lines) and lines[start - 1].strip() and lines[start].strip():
        lines.insert(start, "")
    while lines and lines[-1].strip() == "":
        lines.pop()
    _write_lines(path, lines)


def add_maintainer(group: str, person: str, release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("group", group)
    person = person.strip()
    if not person:
        raise click.ClickException("maintainer is empty")
    path = _release_path(release, root)
    lines = _read_lines(path)
    bounds = _section_bounds(lines, group)
    if not bounds:
        raise click.ClickException("no group %s in groups/%s" % (group, release))
    start, end = bounds
    if person in _people_in(lines, start, end):
        raise click.ClickException("%s is already a maintainer of %s" % (person, group))
    last = None
    summary_at = None
    for i in range(start + 1, end):
        if lines[i].startswith("maintainer:"):
            last = i
        elif lines[i].startswith("summary:"):
            summary_at = i
    insert_at = (last + 1) if last is not None else ((summary_at + 1) if summary_at is not None else start + 1)
    lines.insert(insert_at, "maintainer: %s" % person)
    _write_lines(path, lines)


def remove_maintainer(group: str, person: str, release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("group", group)
    person = person.strip()
    path = _release_path(release, root)
    lines = _read_lines(path)
    bounds = _section_bounds(lines, group)
    if not bounds:
        raise click.ClickException("no group %s in groups/%s" % (group, release))
    start, end = bounds
    people = _people_in(lines, start, end)
    if person not in people:
        raise click.ClickException("%s is not a maintainer of %s" % (person, group))
    if len(people) == 1:
        raise click.ClickException("%s is the only maintainer of %s" % (person, group))
    drop = []
    for i in range(start, end):
        if not lines[i].startswith("maintainer:"):
            continue
        kept = [p.strip() for p in lines[i].split(":", 1)[1].split(",") if p.strip() and p.strip() != person]
        if not kept:
            drop.append(i)
        else:
            lines[i] = "maintainer: " + ", ".join(kept)
    for i in reversed(drop):
        del lines[i]
    _write_lines(path, lines)


def create_release_file(release: str, root: Path | None = None) -> None:
    root = root or repo_root()
    _check_name("release", release)
    if not (root / release).is_dir():
        raise click.ClickException("no spec directory %s" % release)
    folder = root / "groups"
    folder.mkdir(exist_ok=True)
    path = folder / release
    if path.exists():
        raise click.ClickException("groups/%s already exists" % release)
    path.write_text("# Package groups for %s\n" % release, encoding="utf-8")


SPEC_REPO_URL = "https://github.com/oreonhq/rpm-specfiles.git"


def _origin_url(repo: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def _is_spec_repo(repo: Path | None) -> bool:
    if repo is None:
        return False
    url = _origin_url(repo).lower().rstrip("/")
    return url.endswith("oreonhq/rpm-specfiles") or url.endswith("oreonhq/rpm-specfiles.git")


def setup_repo(dest: Path | None = None, url: str = SPEC_REPO_URL, branch: str | None = None) -> Path:
    if dest is None:
        here = _bump_repo(Path.cwd())
        if _is_spec_repo(here):
            click.echo(str(here))
            return here
        dest = Path.cwd() / "rpm-specfiles"
    dest = dest.expanduser().resolve()
    existing = _bump_repo(dest) if dest.exists() else None
    if _is_spec_repo(existing):
        click.echo(str(existing))
        return existing
    if dest.exists():
        raise click.ClickException("%s already exists" % dest)
    cmd = ["git", "clone"]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend([url, str(dest)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise click.ClickException(detail or "git clone failed")
    if proc.stderr.strip():
        click.echo(proc.stderr.strip(), err=True)
    click.echo(str(dest))
    return dest


def bump_commit_subject(name: str, version: str) -> str:
    return "%s: update to %s" % (name, version)


def _bump_repo(start: Path) -> Path | None:
    proc = subprocess.run(
        ["git", "-C", str(start), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return Path(proc.stdout.strip())


def _dirty_under(repo: Path, rel: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain", "--", rel],
        capture_output=True,
        text=True,
    )
    paths = []
    for line in proc.stdout.splitlines():
        path = line[3:].strip()
        if " -> " in path:
            path = path.split(" -> ", 1)[1].strip()
        if path:
            paths.append(path)
    return paths


def _pending_path(repo: Path) -> Path:
    return repo / ".git" / "orbscli-pending-commits.json"


def _save_pending(repo: Path, plans: list[tuple[str, list[str]]]) -> None:
    blob = {"plans": [{"subject": subject, "paths": paths} for subject, paths in plans]}
    _pending_path(repo).write_text(json.dumps(blob, indent=2) + "\n", encoding="utf-8")


def _load_pending(repo: Path) -> list[tuple[str, list[str]]]:
    path = _pending_path(repo)
    if not path.is_file():
        return []
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise click.ClickException("could not read %s (%s)" % (path, exc))
    plans = []
    for item in blob.get("plans") or []:
        subject = str(item.get("subject") or "").strip()
        paths = [str(p) for p in (item.get("paths") or []) if str(p).strip()]
        if subject and paths:
            plans.append((subject, paths))
    return plans


def _show_plans(plans: list[tuple[str, list[str]]], kind: str = "bump commit") -> None:
    click.echo("")
    click.echo("%d %s%s" % (len(plans), kind, "" if len(plans) == 1 else "s"))
    for subject, paths in plans:
        click.echo("  %s" % subject)
        for path in paths:
            click.echo("    %s" % path)


def _remember(repo: Path, plans: list[tuple[str, list[str]]]) -> None:
    merged = _load_pending(repo)
    for plan in plans:
        if plan not in merged:
            merged.append(plan)
    _save_pending(repo, merged)


def _ask_commit() -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return click.confirm("commit these", default=False)
    except click.Abort:
        return False


def _apply_plans(repo: Path, plans: list[tuple[str, list[str]]]) -> None:
    applied: list[tuple[str, list[str]]] = []
    for subject, paths in plans:
        add = subprocess.run(
            ["git", "-C", str(repo), "add", "--", *paths],
            capture_output=True,
            text=True,
        )
        if add.returncode != 0:
            raise click.ClickException(add.stderr.strip() or "git add failed")
        commit = subprocess.run(
            ["git", "-C", str(repo), "commit", "-m", subject, "--", *paths],
            capture_output=True,
            text=True,
        )
        if commit.returncode != 0:
            detail = (commit.stderr or commit.stdout).strip()
            raise click.ClickException(detail or "git commit failed for %s" % subject)
        click.echo("committed %s" % subject)
        applied.append((subject, paths))
    left = [plan for plan in _load_pending(repo) if plan not in applied]
    pending = _pending_path(repo)
    if left:
        _save_pending(repo, left)
    elif pending.is_file():
        pending.unlink()


def commit_bump_batch(entries: list[tuple[Path, str]]) -> None:
    """One subject per bumped package, one y/n for the whole batch."""
    if not entries:
        return
    repo = _bump_repo(entries[0][0].resolve().parent)
    if repo is None:
        click.echo("bumps are uncommitted. this directory is not a git repo", err=True)
        return
    plans = []
    for spec_path, subject in entries:
        folder = spec_path.resolve().parent
        try:
            rel = folder.relative_to(repo).as_posix()
        except ValueError:
            continue
        paths = _dirty_under(repo, rel)
        if paths:
            plans.append((subject, paths))
    if not plans:
        return
    _show_plans(plans)
    if not _ask_commit():
        _remember(repo, plans)
        click.echo("left uncommitted. orbscli commit asks again.")
        return
    _apply_plans(repo, plans)


def commit_package_dirs(entries: list[tuple[Path, str]], assume_yes: bool = False, kind: str = "fix commit") -> None:
    if not entries:
        return
    repo = _bump_repo(entries[0][0].resolve().parent)
    if repo is None:
        click.echo("left uncommitted. this directory is not a git repo", err=True)
        return
    plans = []
    for spec_path, subject in entries:
        folder = spec_path.resolve().parent
        try:
            rel = folder.relative_to(repo).as_posix()
        except ValueError:
            continue
        paths = _dirty_under(repo, rel)
        if paths:
            plans.append((subject, paths))
    commit_plans(repo, plans, assume_yes=assume_yes, kind=kind)


def commit_plans(repo: Path, plans: list[tuple[str, list[str]]], assume_yes: bool = False, kind: str = "commit") -> None:
    if not plans:
        return
    _show_plans(plans, kind)
    if not assume_yes and not _ask_commit():
        _remember(repo, plans)
        click.echo("left uncommitted. orbscli commit asks again.")
        return
    _apply_plans(repo, plans)


def commit_manual(
    message: str | None,
    package: str | None = None,
    release: str | None = None,
    assume_yes: bool = False,
    repo: Path | None = None,
) -> None:
    repo = _bump_repo(repo or repo_root())
    if repo is None:
        raise click.ClickException("not a git repo")
    subject = (message or "").strip()
    if package and subject and ":" not in subject.splitlines()[0]:
        subject = "%s: %s" % (package, subject)
    if not subject:
        raise click.ClickException("pass -m with what changed")
    if not package:
        named = COMMIT_RE.match(subject.splitlines()[0])
        if named:
            package = named.group(1)
    groups: dict[tuple[str, str], list[str]] = {}
    other: list[str] = []
    skipped: list[str] = []
    for path in _dirty_under(repo, "."):
        touched = packages_touched([path])
        if not touched:
            other.append(path)
            continue
        rel, name = touched[0]
        if release and rel != release:
            continue
        if package and name != package:
            if name not in skipped:
                skipped.append(name)
            continue
        bucket = groups.setdefault((rel, name), [])
        if path not in bucket:
            bucket.append(path)
    if len(groups) > 1:
        names = ", ".join("%s/%s" % item for item in groups)
        raise click.ClickException("one message can only commit one package. dirty: %s" % names)
    if len(groups) == 1:
        (_rel, name), paths = next(iter(groups.items()))
        problems = check_commit(subject, paths)
        if problems:
            raise click.ClickException(problems[0])
        if other:
            click.echo("left out files that are not %s" % name, err=True)
        if skipped:
            click.echo("left out %s" % ", ".join(skipped), err=True)
        plans = [(subject, paths)]
    elif other and not package and not release and not COMMIT_RE.match(subject.splitlines()[0]):
        plans = [(subject, other)]
    else:
        named = package
        match = COMMIT_RE.match(subject.splitlines()[0])
        if match:
            named = match.group(1)
        raise click.ClickException("nothing to commit for %s" % (named or "that package"))
    commit_plans(repo, plans, assume_yes=assume_yes, kind="commit")


_MOD_ACTION = {
    "buildrequires": "modify BuildRequires section",
    "requires": "modify Requires section",
    "provides": "modify Provides section",
    "obsoletes": "modify Obsoletes section",
    "conflicts": "modify Conflicts section",
    "source": "modify Source section",
    "patch": "modify Patch section",
    "version": "modify Version section",
    "prep": "modify %prep section",
    "build": "modify %build section",
    "install": "modify %install section",
    "check": "modify %check section",
    "files": "modify %files section",
    "changelog": "modify %changelog section",
    "description": "modify %description section",
    "package": "modify %package section",
    "bcond": "modify bcond section",
    "globals": "modify %global section",
    "scriptlet": "modify scriptlet section",
    "header": "modify the header",
}
_UNKNOWN_ACTION = "modification to this spec, see diff"
_SECTION_PREFIX = (
    ("%generate_buildrequires", "buildrequires"),
    ("%changelog", "changelog"),
    ("%description", "description"),
    ("%pretrans", "scriptlet"),
    ("%posttrans", "scriptlet"),
    ("%preun", "scriptlet"),
    ("%postun", "scriptlet"),
    ("%trigger", "scriptlet"),
    ("%package", "package"),
    ("%install", "install"),
    ("%prep", "prep"),
    ("%build", "build"),
    ("%check", "check"),
    ("%files", "files"),
    ("%pre", "scriptlet"),
    ("%post", "scriptlet"),
    ("%bcond", "bcond"),
)


def _classify_token(line: str) -> str | None:
    text = line.strip()
    if not text or text.startswith("#") or text.startswith(("%if", "%endif", "%else", "%elif")):
        return None
    for prefix, category in _SECTION_PREFIX:
        if text.startswith(prefix):
            return category
    if text.startswith("%global"):
        parts = text.split()
        name = parts[1] if len(parts) > 1 else ""
        if name.startswith("source") and "hash" in text:
            return "source"
        if name in ("version", "release"):
            return "version"
        return "globals"
    matched = re.match(
        r"(BuildRequires|Requires(?:\([^)]*\))?|Recommends|Suggests|Supplements|Enhances|"
        r"Provides|Obsoletes|Conflicts|Source\d*|Patch\d*|Version|Release|Epoch)\s*:",
        text,
    )
    if matched:
        tag = matched.group(1)
        if tag == "BuildRequires":
            return "buildrequires"
        if tag in ("Provides",):
            return "provides"
        if tag == "Obsoletes":
            return "obsoletes"
        if tag == "Conflicts":
            return "conflicts"
        if tag.startswith("Source"):
            return "source"
        if tag.startswith("Patch"):
            return "patch"
        if tag in ("Version", "Release", "Epoch"):
            return "version"
        return "requires"
    if re.match(r"[A-Za-z][A-Za-z0-9_.-]*\s*:", text):
        return "header"
    return None


def _line_category(lines: list[str], index: int) -> str:
    for cursor in range(index, -1, -1):
        category = _classify_token(lines[cursor])
        if category:
            return category
    return "header"


def _diff_categories(old: str, new: str) -> set[str]:
    old_lines = old.splitlines()
    new_lines = new.splitlines()
    found = set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=old_lines, b=new_lines).get_opcodes():
        if tag in ("delete", "replace"):
            for index in range(i1, i2):
                found.add(_line_category(old_lines, index))
        if tag in ("insert", "replace"):
            for index in range(j1, j2):
                found.add(_line_category(new_lines, index))
    return found


def _unstaged_paths(repo: Path) -> list[tuple[str, str]]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain=v1", "-z", "-uall"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise click.ClickException((proc.stderr or "git status failed").strip())
    records = proc.stdout.split("\0")
    found = []
    index = 0
    while index < len(records):
        record = records[index]
        if not record:
            index += 1
            continue
        status = record[:2]
        path = record[3:]
        index += 1
        if status[:1] in "RC":
            path = records[index]
            index += 1
        if status == "??":
            found.append(("A", path))
        elif len(status) > 1 and status[1] in "MD":
            found.append((status[1], path))
    return found


def _git_show(repo: Path, path: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", "HEAD:%s" % path],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _modification_action(repo: Path, spec_rel: str, paths: list[str]) -> str:
    others = [path for path in paths if path != spec_rel]
    categories = set()
    if spec_rel in paths:
        old = _git_show(repo, spec_rel) or ""
        new = (repo / spec_rel).read_text(encoding="utf-8", errors="replace") if (repo / spec_rel).is_file() else ""
        if old != new:
            categories |= _diff_categories(old, new)
    patches = [path for path in others if path.endswith((".patch", ".diff"))]
    if others and len(patches) != len(others):
        return _UNKNOWN_ACTION
    if patches:
        categories.add("patch")
    if len(categories) == 1:
        return _MOD_ACTION[next(iter(categories))]
    return _UNKNOWN_ACTION


def _subject_for_package(repo: Path, rel: str, name: str, items: list[tuple[str, str]]) -> str:
    spec_rel = "%s/%s/%s.spec" % (rel, name, name)
    paths = [path for _status, path in items]
    in_head = _git_show(repo, spec_rel) is not None
    in_work = (repo / spec_rel).is_file()
    if not in_head and in_work:
        return "%s: add this spec" % name
    if in_head and not in_work:
        return "%s: delete this spec" % name
    return "%s: %s" % (name, _modification_action(repo, spec_rel, paths))


def commit_unstaged(
    assume_yes: bool = False,
    release: str | None = None,
    repo: Path | None = None,
) -> None:
    """One commit per unstaged package, with a subject from what the diff actually is."""
    repo = _bump_repo(repo or repo_root())
    if repo is None:
        raise click.ClickException("not a git repo")
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
    leftover = []
    for status, path in _unstaged_paths(repo):
        touched = packages_touched([path])
        if not touched:
            leftover.append(path)
            continue
        rel, name = touched[0]
        if release and rel != release:
            continue
        grouped.setdefault((rel, name), []).append((status, path))
    plans = []
    for (rel, name), items in sorted(grouped.items()):
        plans.append((_subject_for_package(repo, rel, name, items), [path for _status, path in items]))
    if leftover:
        click.echo("left out files that are not a package", err=True)
        for path in leftover:
            click.echo("  %s" % path, err=True)
    if not plans:
        raise click.ClickException("nothing unstaged to commit")
    commit_plans(repo, plans, assume_yes=assume_yes, kind="commit")


def commit_saved(repo: Path | None = None, assume_yes: bool = False) -> None:
    repo = repo or repo_root()
    git_root = _bump_repo(repo)
    if git_root is None:
        raise click.ClickException("%s is not a git repo" % repo)
    plans = _load_pending(git_root)
    if not plans:
        click.echo("no saved bump commits")
        return
    fresh = []
    for subject, paths in plans:
        dirty = []
        for path in paths:
            parent = str(Path(path).parent)
            for found in _dirty_under(git_root, parent if parent != "." else path):
                if found not in dirty:
                    dirty.append(found)
        if dirty:
            fresh.append((subject, dirty))
    if not fresh:
        pending = _pending_path(git_root)
        if pending.is_file():
            pending.unlink()
        click.echo("those files are already committed")
        return
    _show_plans(fresh)
    if not assume_yes and not _ask_commit():
        _save_pending(git_root, fresh)
        click.echo("left uncommitted. orbscli commit asks again.")
        return
    _apply_plans(git_root, fresh)


def github_username() -> str | None:
    for cmd in (
        ["gh", "api", "user", "--jq", ".login"],
        ["git", "config", "--global", "--get", "github.user"],
    ):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired):
            continue
        name = (proc.stdout or "").strip()
        if proc.returncode == 0 and name and " " not in name:
            return name
    for key in ("GITHUB_USER", "GH_USER"):
        name = (os.environ.get(key) or "").strip()
        if name:
            return name
    return None


def task_branch_name(user: str, now: int | None = None) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", user).strip("-")
    if not safe:
        raise click.ClickException("github username is empty")
    return "%s_%d" % (safe, int(time.time() if now is None else now))


def choose_push_branch(current: str, requested: str | None, user: str | None, now: int | None = None) -> str:
    if requested in ("main", "master"):
        raise click.ClickException("refusing to push %s" % requested)
    if requested:
        return requested
    if current not in ("main", "master", "HEAD"):
        return current
    user = user or github_username()
    if not user:
        raise click.ClickException(
            "this checkout is %s. pass --user, or log in with gh, so the new branch can be named" % current
        )
    return task_branch_name(user, now)


def _current_branch(repo: Path) -> str:
    return _git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).strip()


def _checkout_branch(repo: Path, branch: str) -> None:
    exists = subprocess.run(
        ["git", "-C", str(repo), "show-ref", "--verify", "--quiet", "refs/heads/%s" % branch],
        capture_output=True,
        text=True,
    )
    if exists.returncode == 0:
        _git(repo, ["checkout", branch])
    else:
        _git(repo, ["checkout", "-b", branch])


def push_branch(repo: Path | None = None, branch: str | None = None, remote: str = "origin", user: str | None = None) -> str:
    repo = _bump_repo(repo or repo_root())
    if repo is None:
        raise click.ClickException("not a git repo")
    if _pending_path(repo).is_file():
        click.echo("bump commits are still uncommitted. orbscli commit if they should go with this push.", err=True)
    current = _current_branch(repo)
    dest = choose_push_branch(current, branch, user)
    if dest != current:
        _checkout_branch(repo, dest)
    proc = subprocess.run(
        ["git", "-C", str(repo), "push", "-u", remote, dest],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise click.ClickException(detail or "git push failed")
    if proc.stderr.strip():
        click.echo(proc.stderr.strip(), err=True)
    click.echo("pushed %s to %s" % (dest, remote))
    return dest


def _default_remote_branch(repo: Path, remote: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "symbolic-ref", "--short", "refs/remotes/%s/HEAD" % remote],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        ref = proc.stdout.strip()
        prefix = remote + "/"
        return ref[len(prefix):] if ref.startswith(prefix) else ref
    for candidate in ("main", "master"):
        found = subprocess.run(
            ["git", "-C", str(repo), "show-ref", "--verify", "--quiet", "refs/remotes/%s/%s" % (remote, candidate)],
            capture_output=True,
            text=True,
        )
        if found.returncode == 0:
            return candidate
    raise click.ClickException("could not tell which branch on %s is main" % remote)


def sync_main(repo: Path | None = None, remote: str = "origin", branch: str | None = None) -> str:
    repo = _bump_repo(repo or repo_root())
    if repo is None:
        raise click.ClickException("not a git repo")
    dirty = _git(repo, ["status", "--porcelain"]).strip()
    if dirty:
        raise click.ClickException("working tree is dirty. commit or stash before going back to main")
    left = _current_branch(repo)
    _git(repo, ["fetch", remote])
    target = branch or _default_remote_branch(repo, remote)
    local = subprocess.run(
        ["git", "-C", str(repo), "show-ref", "--verify", "--quiet", "refs/heads/%s" % target],
        capture_output=True,
        text=True,
    )
    if local.returncode != 0:
        _git(repo, ["checkout", "-b", target, "%s/%s" % (remote, target)])
    else:
        _git(repo, ["checkout", target])
        ahead = _git(repo, ["rev-list", "--count", "%s/%s..%s" % (remote, target, target)]).strip()
        if ahead not in ("", "0"):
            raise click.ClickException(
                "%s has %s commit(s) that are not on %s/%s. push those or drop them yourself before syncing"
                % (target, ahead, remote, target)
            )
        _git(repo, ["reset", "--hard", "%s/%s" % (remote, target)])
    click.echo("on %s, matching %s/%s" % (target, remote, target))
    if left != target:
        click.echo("left %s" % left)
    return target


def _git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise click.ClickException(proc.stderr.strip() or "git failed")
    return proc.stdout


def _commits_to_check(repo: Path, cached: bool, rev_range: str | None) -> list[tuple[str, list[str]]]:
    if rev_range:
        revs = _git(repo, ["rev-list", "--reverse", rev_range]).split()
        out = []
        for rev in revs:
            msg = _git(repo, ["log", "-1", "--format=%s", rev]).strip()
            paths = [p for p in _git(repo, ["diff-tree", "--no-commit-id", "--name-only", "-r", rev]).splitlines() if p]
            out.append((msg, paths))
        return out
    if cached:
        msg = ""
        paths = [p for p in _git(repo, ["diff", "--cached", "--name-only"]).splitlines() if p]
        return [(msg, paths)]
    dirty = _git(repo, ["status", "--porcelain"])
    if dirty.strip():
        paths = []
        for line in dirty.splitlines():
            path = line[3:].strip()
            if " -> " in path:
                path = path.split(" -> ", 1)[1]
            paths.append(path)
        return [("", paths)]
    msg = _git(repo, ["log", "-1", "--format=%s"]).strip()
    paths = [p for p in _git(repo, ["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"]).splitlines() if p]
    return [(msg, paths)]


def _orc():
    try:
        from . import orbscli as oc
    except ImportError:
        import orbscli as oc
    return oc


def register(cli) -> None:
    @cli.group("groups", short_help="Who owns which packages")
    def grp_groups():
        """Who owns which packages."""

    @grp_groups.command("list")
    @click.argument("release", required=False)
    def groups_list(release):
        found = False
        for g in load_groups():
            if release and g["release"] != release:
                continue
            found = True
            click.echo("%s  %s  %s package(s)  %s  %s" % (g["release"], g["name"], len(g["packages"]), format_maintainers(g), g["summary"]))
        if release and not found:
            raise click.ClickException("no groups for %s" % release)

    @grp_groups.command("show")
    @click.argument("name")
    @click.argument("release", required=False)
    def groups_show(name, release):
        matches = [g for g in load_groups() if g["name"] == name and (not release or g["release"] == release)]
        if not matches:
            raise click.ClickException("no group %s" % name)
        for n, g in enumerate(matches):
            if n:
                click.echo("")
            click.echo("%s" % g["name"])
            who = format_maintainers(g)
            label = "maintainers" if len(g.get("maintainers") or []) > 1 else "maintainer"
            click.echo("%s %s" % (label, who))
            click.echo("release %s" % g["release"])
            click.echo(g["summary"])
            for pkg in g["packages"]:
                click.echo("  %s" % pkg)

    @grp_groups.group("package")
    def grp_package():
        """Add, remove, or move a package in one release file."""

    @grp_package.command("add")
    @click.argument("package")
    @click.argument("group")
    @click.option("--release", required=True)
    def package_add(package, group, release):
        add_package(package, group, release)
        click.echo("%s/%s is in %s" % (release, package, group))

    @grp_package.command("remove")
    @click.argument("package")
    @click.option("--release", required=True)
    def package_remove(package, release):
        group = remove_package(package, release)
        click.echo("removed %s/%s from %s" % (release, package, group))

    @grp_package.command("move")
    @click.argument("package")
    @click.argument("group")
    @click.option("--release", required=True)
    def package_move(package, group, release):
        move_package(package, group, release)
        click.echo("%s/%s is in %s" % (release, package, group))

    @grp_groups.command("create")
    @click.argument("name")
    @click.option("--release", required=True)
    @click.option("--summary", required=True)
    @click.option("--maintainer", required=True)
    def groups_create(name, release, summary, maintainer):
        create_group(name, release, summary, maintainer)
        click.echo("created %s in groups/%s" % (name, release))

    @grp_groups.command("delete")
    @click.argument("name")
    @click.option("--release", required=True)
    def groups_delete(name, release):
        delete_group(name, release)
        click.echo("deleted %s from groups/%s" % (name, release))

    @grp_groups.group("maintainer")
    def grp_maintainer():
        """Add or remove a person on a group."""

    @grp_maintainer.command("add")
    @click.argument("group")
    @click.argument("person")
    @click.option("--release", required=True)
    def maintainer_add(group, person, release):
        add_maintainer(group, person, release)
        click.echo("%s maintains %s in %s" % (person, group, release))

    @grp_maintainer.command("remove")
    @click.argument("group")
    @click.argument("person")
    @click.option("--release", required=True)
    def maintainer_remove(group, person, release):
        remove_maintainer(group, person, release)
        click.echo("removed %s from %s in %s" % (person, group, release))

    @grp_groups.group("release")
    def grp_release():
        """Create the group file for a release."""

    @grp_release.command("new")
    @click.argument("release")
    def release_new(release):
        create_release_file(release)
        click.echo("wrote groups/%s" % release)

    @grp_groups.command("owner")
    @click.argument("package")
    @click.option("--release", required=True)
    def groups_owner(package, release):
        idx = package_index(load_groups())
        g = idx.get((release, package))
        if not g:
            raise click.ClickException("%s/%s is not in groups/" % (release, package))
        who = format_maintainers(g)
        label = "maintainers" if len(g.get("maintainers") or []) > 1 else "maintainer"
        click.echo("%s/%s is in %s, %s %s" % (release, package, g["name"], label, who))

    @grp_groups.command("check")
    def groups_check():
        problems = check_groups(load_groups())
        if problems:
            for p in problems:
                click.echo(p, err=True)
            raise click.ClickException("%s group problem(s)" % len(problems))
        click.echo("groups/ matches the tree")

    @cli.command("lint", short_help="Check headers, Name, and URLs")
    @click.argument("paths", nargs=-1, type=click.Path(path_type=Path))
    def cmd_lint(paths):
        """Check spec headers, Name, and source URLs."""
        if not paths:
            root = repo_root()
            paths = sorted(root.glob("*/*/*.spec"))
        bad = 0
        for path in paths:
            path = Path(path)
            if path.is_dir():
                specs = sorted(path.glob("*.spec")) or sorted(path.glob("*/*.spec"))
            else:
                specs = [path]
            for spec in specs:
                problems = lint_spec(spec)
                if problems:
                    bad += 1
                    click.echo(spec)
                    for p in problems:
                        click.echo("  %s" % p)
        if bad:
            raise click.ClickException("%s spec(s) failed lint" % bad)
        click.echo("lint ok")

    @cli.command("setup", short_help="Clone the spec repo")
    @click.option("--dest", type=click.Path(path_type=Path), default=None, help="Where to clone. Default is ./rpm-specfiles.")
    @click.option("--branch", default=None, help="Branch to check out.")
    @click.option("--url", default=SPEC_REPO_URL, show_default=True, help="Clone this instead of the GitHub repo.")
    def cmd_setup(dest, branch, url):
        """Clone oreonhq/rpm-specfiles for a new maintainer."""
        setup_repo(dest=dest, url=url, branch=branch)

    @cli.command("commit", short_help="Commit a package or a saved batch")
    @click.option("-m", "--message", default=None, help="Subject for this fix. 'name: what changed', or the action if --package is set.")
    @click.option("-p", "--package", default=None, help="Package directory to commit. Default is the name in the subject.")
    @click.option("--release", default=None, help="Release directory when that package is dirty in more than one.")
    @click.option("--yes", "assume_yes", is_flag=True, default=False, help="Commit without asking.")
    @click.option("--unstaged", is_flag=True, default=False, help="Commit each unstaged package on its own. The subject comes from whether the spec was added, deleted, or which section changed.")
    def cmd_commit(message, package, release, assume_yes, unstaged):
        """Commit one dirty package, or a bump batch you said no to earlier.

        A manual fix is one package. Pass -m 'libsolv: own the python files'
        and the dirty files in that package directory are what gets committed.
        With no -m and no --package, this commits a saved bump batch.
        --unstaged walks the unstaged tree and makes one commit per package.
        """
        if unstaged and (message or package):
            raise click.UsageError("--unstaged does not take -m or --package")
        if unstaged:
            commit_unstaged(assume_yes=assume_yes, release=release)
            return
        if message or package:
            commit_manual(message, package=package, release=release, assume_yes=assume_yes)
            return
        commit_saved(assume_yes=assume_yes)

    @cli.command("push", short_help="Push this branch")
    @click.option("--branch", default=None, help="Branch to push. On main, the default is <github_username>_<epoch>.")
    @click.option("--remote", default="origin", show_default=True)
    @click.option("--user", default=None, help="GitHub username used when a new branch has to be created.")
    def cmd_push(branch, remote, user):
        """Push this branch. From main, create <github_username>_<epoch> first."""
        push_branch(branch=branch, remote=remote, user=user)

    @cli.command("sync", short_help="Reset the checkout to remote main")
    @click.option("--remote", default="origin", show_default=True)
    @click.option("--branch", default=None, help="Branch to match. Default is the remote's main branch.")
    def cmd_sync(remote, branch):
        """Check out main and reset it to the remote, so you are not left on a stale branch."""
        sync_main(remote=remote, branch=branch)

    @cli.command("commit-check", short_help="One package per commit")
    @click.option("--cached", is_flag=True, default=False, help="Look at the index, not HEAD.")
    @click.option("--range", "rev_range", default=None, help="Check every commit in a git range, like origin/main..HEAD.")
    def cmd_commit_check(cached, rev_range):
        """One package per commit. Subject is 'name: what changed'."""
        repo = repo_root()
        commits = _commits_to_check(repo, cached, rev_range)
        if not commits:
            click.echo("nothing to check")
            return
        failed = False
        for msg, paths in commits:
            problems = check_commit(msg, paths)
            if not problems:
                continue
            failed = True
            click.echo(msg or "(uncommitted)")
            for p in problems:
                click.echo("  %s" % p)
        if failed:
            raise click.ClickException("commit check failed")
        click.echo("commit check ok")

    @cli.command("why", short_help="Show why a chain failed")
    @click.argument("chain_id", type=int)
    @click.option("--lines", type=int, default=30, help="How many real error lines to keep per job.")
    def cmd_why(chain_id, lines):
        """Print the lines that actually failed a chain. Skips cmake feature probes and unused-flag warnings."""
        oc = _orc()
        token = oc.get_token()
        base = oc.get_api_url()
        jobs = oc._list_failed_chain_jobs(base, token, chain_id, quiet=True)
        if not jobs:
            click.echo("no failed jobs")
            return
        for job in jobs:
            jid = int(job["id"])
            pkg = job.get("package_name") or "?"
            arch = job.get("architecture") or "?"
            attempts = oc.http_json("GET", base, "/api/builds/jobs/%s/attempts" % jid, token=token)
            if not isinstance(attempts, list) or not attempts:
                click.echo("%s %s job %s has no attempts" % (pkg, arch, jid))
                continue
            att = max(attempts, key=lambda a: int(a.get("attempt_number") or 0))
            aid = int(att["id"])
            resp = oc.http_request_raw("GET", base, "/api/logs/attempts/%s" % aid, token=None, timeout=180)
            if resp.status_code != 200:
                click.echo("%s %s attempt %s log HTTP %s" % (pkg, arch, aid, resp.status_code))
                continue
            text = resp.content.decode("utf-8", "replace")
            hits = interesting_log_lines(text, lines)
            click.echo("%s %s attempt %s" % (pkg, arch, aid))
            if not hits:
                click.echo("  no compiler error in the log from the API. the build likely died past the log cap, or cmake probes contain the word Failed.")
                continue
            for hit in hits:
                click.echo("  %s" % hit)
