# Copyright (C) 2026 Oreon HQ
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import click

import policy


def test_more_than_one_maintainer(tmp_path: Path):
    path = tmp_path / "GROUPS"
    path.write_text(
        "[toolchain]\n"
        "summary: compilers\n"
        "maintainer: Brandon Lester\n"
        "maintainer: Ada Example\n"
        "release: oreon-11-rp1\n"
        "packages: llvm\n"
        "\n"
        "[crypto]\n"
        "summary: tls\n"
        "maintainer: Brandon Lester, Ada Example\n"
        "release: oreon-11-rp1\n"
        "packages: openssl\n"
    )
    groups = policy.load_groups(path)
    assert groups[0]["maintainers"] == ["Brandon Lester", "Ada Example"]
    assert groups[1]["maintainers"] == ["Brandon Lester", "Ada Example"]
    assert policy.format_maintainers(groups[0]) == "Brandon Lester, Ada Example"
    groups[0]["maintainers"] = []
    problems = policy.check_groups(groups, tmp_path)
    assert any("toolchain has no maintainer" in p for p in problems)


def test_release_comes_from_the_filename(tmp_path: Path):
    folder = tmp_path / "groups"
    folder.mkdir()
    (folder / "oreon-11-rp1").write_text(
        "[toolchain]\nsummary: compilers\nmaintainer: Brandon Lester\npackages: llvm\n"
    )
    groups = policy.load_groups(folder)
    assert groups[0]["release"] == "oreon-11-rp1"
    bad = folder / "oreon-11-rp1"
    bad.write_text(
        "[toolchain]\nsummary: compilers\nmaintainer: Brandon Lester\nrelease: oreon-10\npackages: llvm\n"
    )
    try:
        policy.load_groups(folder)
    except Exception as exc:
        assert "oreon-10" in str(exc)
    else:
        raise AssertionError("mismatched release was accepted")


def test_edit_group_file(tmp_path: Path):
    root = tmp_path
    (root / "groups").mkdir()
    for name in ("sed", "grep"):
        d = root / "oreon-11-rp1" / name
        d.mkdir(parents=True)
        (d / ("%s.spec" % name)).write_text("Name: %s\n" % name)
    path = root / "groups" / "oreon-11-rp1"
    path.write_text("# keep me\n\n[tools]\nsummary: stuff\nmaintainer: Brandon Lester\npackages: sed\n")
    policy.add_package("grep", "tools", "oreon-11-rp1", root)
    text = path.read_text()
    assert text.startswith("# keep me\n")
    assert "packages: sed, grep" in text
    policy.add_maintainer("tools", "Second Person", "oreon-11-rp1", root)
    assert "maintainer: Second Person" in path.read_text()
    policy.remove_maintainer("tools", "Second Person", "oreon-11-rp1", root)
    try:
        policy.remove_maintainer("tools", "Brandon Lester", "oreon-11-rp1", root)
    except Exception as exc:
        assert "only maintainer" in str(exc)
    else:
        raise AssertionError("removed the last maintainer")
    policy.create_group("other", "oreon-11-rp1", "other tools", "Brandon Lester", root)
    policy.move_package("grep", "other", "oreon-11-rp1", root)
    groups = {g["name"]: g["packages"] for g in policy.load_groups(root / "groups")}
    assert groups["tools"] == ["sed"]
    assert groups["other"] == ["grep"]
    policy.remove_package("grep", "oreon-11-rp1", root)
    policy.delete_group("other", "oreon-11-rp1", root)
    text = path.read_text()
    assert text.startswith("# keep me\n")
    assert "[other]" not in text
    assert "packages: sed\n" in text


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def test_bump_commits_ask_once(tmp_path: Path):
    repo = tmp_path
    os.environ["GIT_AUTHOR_NAME"] = "Test"
    os.environ["GIT_AUTHOR_EMAIL"] = "test@example.com"
    os.environ["GIT_COMMITTER_NAME"] = "Test"
    os.environ["GIT_COMMITTER_EMAIL"] = "test@example.com"
    env = os.environ.copy()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True, env=env)
    specs = []
    for name, version in (("sed", "4.9"), ("grep", "3.11")):
        folder = repo / "oreon-11-rp1" / name
        folder.mkdir(parents=True)
        spec = folder / ("%s.spec" % name)
        spec.write_text("Version: %s\n" % version)
        specs.append(spec)
    _git(repo, "add", ".")
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "start"],
        check=True, capture_output=True, text=True, env=env,
    )
    specs[0].write_text("Version: 4.10\n")
    specs[1].write_text("Version: 3.12\n")
    entries = [
        (specs[0], policy.bump_commit_subject("sed", "4.10")),
        (specs[1], policy.bump_commit_subject("grep", "3.12")),
    ]
    with patch("policy.sys.stdin.isatty", return_value=True), patch("policy.click.confirm", return_value=False) as confirm:
        policy.commit_bump_batch(entries)
    confirm.assert_called_once()
    log = subprocess.run(["git", "-C", str(repo), "log", "--oneline"], check=True, capture_output=True, text=True)
    assert "update to" not in log.stdout
    with patch("policy.sys.stdin.isatty", return_value=True), patch("policy.click.confirm", return_value=True):
        policy.commit_bump_batch(entries)
    log = subprocess.run(["git", "-C", str(repo), "log", "--format=%s"], check=True, capture_output=True, text=True, env=env)
    subjects = [line for line in log.stdout.splitlines() if line]
    assert subjects[0] == "grep: update to 3.12"
    assert subjects[1] == "sed: update to 4.10"


def test_manual_commit_one_package(tmp_path: Path):
    repo = tmp_path
    os.environ["GIT_AUTHOR_NAME"] = "Test"
    os.environ["GIT_AUTHOR_EMAIL"] = "test@example.com"
    os.environ["GIT_COMMITTER_NAME"] = "Test"
    os.environ["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    sed = repo / "oreon-11-rp1" / "sed"
    grep = repo / "oreon-11-rp1" / "grep"
    sed.mkdir(parents=True)
    grep.mkdir(parents=True)
    (sed / "sed.spec").write_text("Version: 1\n")
    (grep / "grep.spec").write_text("Version: 1\n")
    _git(repo, "add", ".")
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "start"], check=True, capture_output=True, text=True)
    (sed / "sed.spec").write_text("Version: 2\n")
    (grep / "grep.spec").write_text("Version: 2\n")
    (sed / "sed-fix.patch").write_text("patch\n")
    policy.commit_manual("own the extra file", package="sed", assume_yes=True, repo=repo)
    log = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%s"], check=True, capture_output=True, text=True)
    assert log.stdout.strip() == "sed: own the extra file"
    shown = subprocess.run(["git", "-C", str(repo), "show", "--name-only", "--format="], check=True, capture_output=True, text=True)
    assert "sed.spec" in shown.stdout
    assert "sed-fix.patch" in shown.stdout
    assert "grep.spec" not in shown.stdout
    dirty = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], check=True, capture_output=True, text=True)
    assert "grep.spec" in dirty.stdout


def test_fastfix_subject_stays_short():
    import orbscli

    assert orbscli._fastfix_subject("libsolv", ["list pycache after bytecompile: x"]) == "libsolv: package installed files"
    assert orbscli._fastfix_subject("foo", ["added BuildRequires: python3-devel"]) == "foo: add a build requirement"


def test_saved_bump_commits_later(tmp_path: Path):
    repo = tmp_path
    os.environ["GIT_AUTHOR_NAME"] = "Test"
    os.environ["GIT_AUTHOR_EMAIL"] = "test@example.com"
    os.environ["GIT_COMMITTER_NAME"] = "Test"
    os.environ["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    folder = repo / "oreon" / "sed"
    folder.mkdir(parents=True)
    spec = folder / "sed.spec"
    spec.write_text("Version: 1\n")
    _git(repo, "add", ".")
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "start"], check=True, capture_output=True, text=True)
    spec.write_text("Version: 2\n")
    with patch("policy.sys.stdin.isatty", return_value=True), patch("policy.click.confirm", return_value=False):
        policy.commit_bump_batch([(spec, "sed: update to 2")])
    assert (repo / ".git" / "orbscli-pending-commits.json").is_file()
    policy.commit_saved(repo, assume_yes=True)
    log = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%s"], check=True, capture_output=True, text=True)
    assert log.stdout.strip() == "sed: update to 2"
    assert not (repo / ".git" / "orbscli-pending-commits.json").is_file()


def test_setup_clones_the_spec_repo(tmp_path: Path):
    os.environ["GIT_AUTHOR_NAME"] = "Test"
    os.environ["GIT_AUTHOR_EMAIL"] = "test@example.com"
    os.environ["GIT_COMMITTER_NAME"] = "Test"
    os.environ["GIT_COMMITTER_EMAIL"] = "test@example.com"
    source = tmp_path / "src"
    source.mkdir()
    subprocess.run(["git", "-C", str(source), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(source), "remote", "add", "origin", policy.SPEC_REPO_URL], check=True)
    (source / "README").write_text("specs\n")
    _git(source, "add", "README")
    subprocess.run(["git", "-C", str(source), "commit", "-m", "start"], check=True, capture_output=True, text=True)
    bare = tmp_path / "rpm-specfiles.git"
    subprocess.run(["git", "clone", "--bare", str(source), str(bare)], check=True, capture_output=True)
    dest = tmp_path / "checkout" / "rpm-specfiles"
    dest.parent.mkdir()
    got = policy.setup_repo(dest=dest, url=str(bare))
    assert got == dest.resolve()
    assert (dest / "README").is_file()
    subprocess.run(["git", "-C", str(dest), "remote", "set-url", "origin", policy.SPEC_REPO_URL], check=True)
    again = policy.setup_repo(dest=dest)
    assert again == dest.resolve()


def test_secret_is_not_taken_as_an_argument():
    import orbscli

    with patch("orbscli.sys.stdin") as stdin:
        stdin.readline.return_value = "s3cret\n"
        assert orbscli.read_secret("Password: ", True) == "s3cret"
    with patch("orbscli.sys.stdin") as stdin:
        stdin.readline.return_value = "\n"
        try:
            orbscli.read_secret("Password: ", True)
        except click.ClickException as exc:
            assert "no secret" in str(exc)
        else:
            raise AssertionError("blank stdin was accepted")


def test_push_branch_choice():
    assert policy.choose_push_branch("feature", None, None) == "feature"
    assert policy.choose_push_branch("main", None, "blester", now=10) == "blester_10"
    assert policy.choose_push_branch("main", "wip", "ignored") == "wip"
    try:
        policy.choose_push_branch("feature", "main", "blester")
    except Exception as exc:
        assert "refusing" in str(exc)
    else:
        raise AssertionError("push to main was allowed")


def test_groups_cover_the_tree():
    problems = policy.check_groups(policy.load_groups())
    assert problems == []


def test_commit_one_package():
    assert policy.check_commit("sed: update to 4.10", ["oreon-11-rp1/sed/sed.spec"]) == []
    bad = policy.check_commit("stuff", ["oreon-11-rp1/sed/sed.spec", "oreon-11-rp1/grep/grep.spec"])
    assert bad and "more than one" in bad[0]
    bad = policy.check_commit("grep: update to 3", ["oreon-11-rp1/sed/sed.spec"])
    assert bad and "starts with grep" in bad[0]


def _identity(repo: Path) -> None:
    os.environ["GIT_AUTHOR_NAME"] = "Test"
    os.environ["GIT_AUTHOR_EMAIL"] = "test@example.com"
    os.environ["GIT_COMMITTER_NAME"] = "Test"
    os.environ["GIT_COMMITTER_EMAIL"] = "test@example.com"
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)


def test_unstaged_commits(tmp_path: Path):
    repo = tmp_path
    _identity(repo)
    sed = repo / "oreon-11-rp1" / "sed"
    sed.mkdir(parents=True)
    spec = sed / "sed.spec"
    spec.write_text("Name: sed\nVersion: 1\nBuildRequires: gcc\n\n%build\nmake\n")
    _git(repo, "add", ".")
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "start"], check=True, capture_output=True, text=True)
    spec.write_text("Name: sed\nVersion: 1\nBuildRequires: gcc\nBuildRequires: make\n\n%build\nmake\n")
    grep = repo / "oreon-11-rp1" / "grep"
    grep.mkdir(parents=True)
    (grep / "grep.spec").write_text("Name: grep\nVersion: 1\n")
    awk = repo / "oreon-11-rp1" / "gawk"
    awk.mkdir(parents=True)
    (awk / "gawk.spec").write_text("Name: gawk\nVersion: 1\nRelease: 1\n")
    _git(repo, "add", "oreon-11-rp1/gawk")
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "gawk"], check=True, capture_output=True, text=True)
    (awk / "gawk.spec").unlink()
    (repo / "README.md").write_text("notes\n")
    policy.commit_unstaged(assume_yes=True, repo=repo)
    log = subprocess.run(
        ["git", "-C", str(repo), "log", "--format=%s"],
        check=True, capture_output=True, text=True,
    )
    subjects = log.stdout.splitlines()
    assert "sed: modify BuildRequires section" in subjects
    assert "grep: add this spec" in subjects
    assert "gawk: delete this spec" in subjects
    assert "README.md" in subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        check=True, capture_output=True, text=True,
    ).stdout
    spec.write_text("Name: sed\nVersion: 2\nBuildRequires: gcc\nBuildRequires: make\n\n%build\nmake -j\n")
    policy.commit_unstaged(assume_yes=True, repo=repo)
    last = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%s"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert last == "sed: modification to this spec, see diff"
    (sed / "sed-fix.patch").write_text("patch\n")
    policy.commit_unstaged(assume_yes=True, repo=repo)
    last = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%s"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert last == "sed: modify Patch section"
    spec.write_text(spec.read_text() + "\n# staged only\n")
    _git(repo, "add", "oreon-11-rp1/sed/sed.spec")
    try:
        policy.commit_unstaged(assume_yes=True, repo=repo)
    except click.ClickException as exc:
        assert "nothing unstaged" in str(exc)
    else:
        raise AssertionError("a staged-only edit was committed")


def test_docs_commit_is_free():
    assert policy.check_commit("write the packaging notes", ["README.md"]) == []


def test_log_filter_drops_cmake_probes():
    text = "\n".join([
        "-- Performing Test C_SUPPORTS_FPIC - Failed",
        "clang++: warning: argument unused during compilation: '-specs=/usr/lib/rpm/oreon/oreon-hardened-cc1'",
        "warning: unknown warning option '-Wno-complain-wrong-lang'",
        "1 warning generated.",
        "../lib/ngtcp2_path.c:47:3: error: 'path' may be used uninitialized [-Werror=maybe-uninitialized]",
        "error: Bad exit status from /var/tmp/rpm-tmp.x (%check)",
    ])
    hits = policy.interesting_log_lines(text)
    assert len(hits) == 2
    assert "uninitialized" in hits[0]
    assert "Bad exit" in hits[1]


def test_log_filter_keeps_unpackaged_paths():
    text = "\n".join([
        "error: Installed (but unpackaged) file(s) found:",
        "/usr/lib/python3.15/site-packages/__pycache__/solv.cpython-315.pyc",
        "error: Installed (but unpackaged) file(s) found:",
        "error: Bad exit status from /var/tmp/rpm-tmp.x (%install)",
    ])
    hits = policy.interesting_log_lines(text)
    assert hits[0].startswith("error: Installed")
    assert hits[1].endswith("solv.cpython-315.pyc")
    assert hits[-1].startswith("error: Bad exit")
    assert len(hits) == 3


def test_lint_header(tmp_path: Path):
    spec = tmp_path / "sed.spec"
    spec.write_text("Name: sed\nSource0: https://ftp.gnu.org/gnu/sed/sed-4.10.tar.xz\n")
    problems = policy.lint_spec(spec)
    assert any("copyright" in p for p in problems)
    spec.write_text(policy.COPYRIGHT + "Name: sed\nSource0: https://src.fedoraproject.org/lookaside/sed.tar.xz\n")
    problems = policy.lint_spec(spec)
    assert any("lookaside" in p for p in problems)
