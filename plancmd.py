# Copyright (C) 2026 Oreon HQ
# SPDX-License-Identifier: GPL-3.0-or-later

"""orbscli plan commands. Everything here is deterministic, no AI."""
from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import click
import httpx

try:
    from . import planner as P
    from . import scan as S
    from . import sonames as SN
    from . import sidetag as ST
except ImportError:
    import sidetag as ST
    import planner as P
    import scan as S
    import sonames as SN

CACHE = Path.home() / ".cache" / "orbscli-plan"


def gate_expand(tool, arches, path, new_text, wanted):
    folder = Path(path).parent
    work = Path(tempfile.mkdtemp(prefix="orbscli-bake-"))
    try:
        target = work / folder.name
        target.mkdir()
        for item in folder.iterdir():
            if item.is_file() and item.name != folder.name + ".spec":
                (target / item.name).symlink_to(item)
        (target / (folder.name + ".spec")).write_text(new_text, encoding="utf-8")
        got = {}
        for arch_name in arches:
            lines = tool.query(arch_name, target / (folder.name + ".spec"), "buildrequires")
            got[arch_name] = {line.strip() for line in lines.splitlines() if line.strip()}
        for arch_name, items in wanted.items():
            if got[arch_name] != items:
                extra = sorted(got[arch_name] - items)[:5]
                absent = sorted(items - got[arch_name])[:5]
                return False, "expansion check %s: extra %s missing %s" % (arch_name, extra, absent)
        return True, ""
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _arches(raw):
    out = [part.strip() for part in (raw or "").split(",") if part.strip()]
    if not out:
        raise click.UsageError("need at least one arch")
    return out


class Context:
    def __init__(self, cli, release, spec_root, repo_base, arches, side_tag, jobs, refresh=False, quiet=False,
                 repo_branch=""):
        self.cli = cli
        self.release = release
        self.side_tag = side_tag
        self._jobs = None
        self._plan_groups = {}
        self.repo_base = repo_base
        self.arches = arches
        self.jobs = jobs
        self.quiet = quiet
        repo_root = Path(__file__).resolve().parent.parent
        self.root = Path(spec_root).expanduser().resolve() if spec_root else repo_root / "rpm-specfiles" / release
        if not self.root.is_dir():
            raise click.ClickException("Spec root is not a directory: " + str(self.root))
        repo_branch = repo_branch or "stable"
        self.urls = repo_urls(cli, repo_base, release, arches, repo_branch, side_tag)
        self.say("Loading repository metadata")
        jobs_list = [(arch, url) for arch, urls in self.urls.items() for url in urls]
        with ThreadPoolExecutor(max_workers=min(4, len(jobs_list))) as pool:
            loaded = list(pool.map(lambda item: _load_repo_tolerant(item[1], CACHE, refresh), jobs_list))
        by_arch = defaultdict(list)
        for (arch, url), (repo, err) in zip(jobs_list, loaded):
            if err is not None:
                if url == self.urls[arch][0]:
                    raise err
                self.say("repo unreachable, dropped from resolution: %s (%s)" % (url, err))
                continue
            repo.base = len(self.urls[arch]) > 1 and url == self.urls[arch][0]
            by_arch[arch].append(repo)
        self.repos = {arch: P.merge_repos(items) for arch, items in by_arch.items()}
        self.buildroot = buildroot_base(self.urls, self.repos, buildroot_group(), refresh)
        self.tmp = tempfile.TemporaryDirectory(prefix="orbscli-plan-")
        self.tool = P.Tooling(cli, self.root, cli._distro_macro_loads(self.root, Path(self.tmp.name)), CACHE,
                              lua_dir=cli._distro_lua_dir(self.root, Path(self.tmp.name)))
        self.names = P.list_spec_names(self.root)
        self.say("Scanning %d specs" % len(self.names))
        light = S.scan_all(self.root, self.names, arches, jobs, self.tool.loads)
        self.tool.macro_index = S.macro_index(self.root, light)
        self.tool.brs_of = lambda name: light[name].brs.get("x86_64", ()) if name in light else ()
        self.specs = S.SpecStore(self.tool, light, arches)
        self.groups = P.Groups(self.root)
        self.group_of = self.groups.mapping(self.specs)

    def say(self, message):
        if not self.quiet:
            click.echo(message, err=True)

    def planner(self, dynamic=True):
        planner = P.Planner(self.tool, self.specs, self.repos, self.arches, dynamic, self.jobs, self.say,
                            buildroot=self.buildroot)
        if self.side_tag:
            planner.history = self.build_history
        return planner

    def _side_tag_jobs(self):
        if self._jobs is None:
            api = self.cli.get_api_url()
            token = self.cli.get_token()
            _name, tag_id = self.cli._side_tag_info(api, self.side_tag)
            if tag_id is None:
                raise click.ClickException("side tag %s is unknown to the build service, its build history cannot be read" % self.side_tag)
            jobs, offset = defaultdict(list), 0
            while True:
                page = self.cli.http_json("GET", api, "/api/builds", token=token,
                                          params={"side_tag_id": tag_id, "status": "success", "limit": 500, "offset": offset})
                items = page.get("items") or []
                for item in items:
                    jobs[item["package_name"]].append(item)
                offset += len(items)
                if not items or offset >= int(page.get("total") or 0):
                    break
            self._jobs = jobs
        return self._jobs

    def _groups_of_plan(self, plan_id):
        if plan_id not in self._plan_groups:
            status = self.cli.http_json("GET", self.cli.get_api_url(), "/api/builds/chain/%d/status" % plan_id,
                                        token=self.cli.get_token())
            self._plan_groups[plan_id] = status.get("groups") or []
        return self._plan_groups[plan_id]

    def build_history(self, name, arch, loose=False):
        """Successful side-tag builds of a package on one arch: when, in which chain, and whether the chain planned it as bootstrap."""
        runs = []
        for item in self._side_tag_jobs().get(name, ()):
            if item.get("architecture") != arch:
                continue
            plan_id = item.get("rpmbuild_plan_id")
            layer = item.get("rpmbuild_layer_index")
            if (plan_id is None or layer is None) and loose:
                created = datetime.fromisoformat(item["created_at"].replace("Z", "+00:00")).timestamp()
                runs.append({"job": item["id"], "plan": None, "created": created, "bootstrap": False,
                             "done": _stamp(item.get("completed_at"))})
                continue
            if plan_id is None or layer is None:
                raise click.ClickException(
                    "build job %s of %s has no chain or layer, so it cannot be classified as bootstrap or full" % (item.get("id"), name))
            groups = self._groups_of_plan(int(plan_id))
            later = any(name in group for group in groups[int(layer) + 1:])
            created = datetime.fromisoformat(item["created_at"].replace("Z", "+00:00")).timestamp()
            runs.append({"job": item["id"], "plan": plan_id, "created": created, "bootstrap": later,
                         "done": _stamp(item.get("completed_at"))})
        return runs


def _stamp(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() if text else None


def _boot_history(cli, history, arches, jobs):
    api = cli.get_api_url()

    def fetch(path):
        try:
            r = cli.http_request_raw("GET", api, path, timeout=60.0)
            if r.status_code != 200:
                return None
            return r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
        except (httpx.HTTPError, ValueError):
            return None

    runs = {}
    built = history._side_tag_jobs()
    plans = sorted({int(i["rpmbuild_plan_id"]) for items in built.values() for i in items
                    if i.get("rpmbuild_plan_id") is not None})
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        list(pool.map(history._groups_of_plan, plans))
    for name in built:
        for arch in arches:
            runs[(name, arch)] = history.build_history(name, arch, loose=True)
    return runs, lambda run, build: ST.built_as_bootstrap(fetch, run, build)


def _spec_alias(light):
    return {entry.rpm_name: name for name, entry in light.items() if entry.rpm_name and entry.rpm_name != name}


def _boot_forms(planner, store, light, alias, notes):
    def forms(source, arch, build):
        name = source if source in store else alias.get(source)
        if name is None or "bootstrap" not in (light[name].flags or ()):
            return []
        spec = store.load(name)
        try:
            return ST.full_only(planner, spec, arch, build)
        except (P.PlanError, OSError, ValueError) as exc:
            notes.append("cannot compare the bootstrap form of %s on %s: %s" % (name, arch, exc))
            return []
    return forms


def _runs_lookup(runs, alias):
    def runs_of(source, arch):
        return runs.get((source, arch)) or runs.get((alias.get(source), arch)) or []
    return runs_of


def _boot_sources(cli, side_tag, root, merges, jobs, notes):
    history = Context.__new__(Context)
    history.cli, history.side_tag, history._jobs, history._plan_groups = cli, side_tag, None, {}
    runs, confirm = {}, None
    known = True
    try:
        runs, confirm = _boot_history(cli, history, list(merges), jobs)
    except (click.ClickException, httpx.HTTPError, SystemExit, ValueError, KeyError) as exc:
        known = False
        notes.append("build history of %s is unavailable (%s), bootstrap builds are judged from specs only"
                     % (side_tag, getattr(exc, "message", None) or exc))
    tmp, forms, alias = None, None, {}
    if root is not None and root.is_dir():
        tmp = tempfile.TemporaryDirectory(prefix="orbscli-plan-")
        tool = P.Tooling(cli, root, cli._distro_macro_loads(root, Path(tmp.name)), CACHE,
                         lua_dir=cli._distro_lua_dir(root, Path(tmp.name)))
        arches = list(merges)
        light = S.scan_all(root, P.list_spec_names(root), arches, jobs, tool.loads)
        tool.macro_index = S.macro_index(root, light)
        tool.brs_of = lambda name: light[name].brs.get("x86_64", ()) if name in light else ()
        store = S.SpecStore(tool, light, arches)
        alias = _spec_alias(light)
        repos = {}
        for arch, merge in merges.items():
            merge.stable_repo.base = True
            repos[arch] = P.merge_repos([merge.stable_repo, merge.side_repo])
        planner = P.Planner(tool, store, repos, arches, False, jobs)
        forms = _boot_forms(planner, store, light, alias, notes)
    elif not known:
        raise click.ClickException("cannot check bootstrap builds: no build history and no spec root")
    else:
        notes.append("no spec root found, bootstrap builds are judged from build history only")

    return (_runs_lookup(runs, alias) if known else None), confirm, forms, tmp


def side_tag_merges(urls, refresh=False):
    merges = {}
    for arch, items in urls.items():
        if len(items) < 2:
            continue
        try:
            side = P.load_repo(items[1], CACHE, refresh, records=True)
        except Exception:
            continue
        stable = P.load_repo(items[0], CACHE, refresh, records=True)
        merges[arch] = ST.Merge(arch, stable, side, items[0], items[1])
    return merges


def unfinished_bootstraps(cli, ctx, planner, jobs, refresh=False):
    merges = side_tag_merges(ctx.urls, refresh)
    if not any(merge.new_builds for merge in merges.values()):
        return {}
    try:
        runs, confirm = _boot_history(cli, ctx, list(merges), jobs)
    except (click.ClickException, httpx.HTTPError, SystemExit, ValueError, KeyError) as exc:
        raise click.ClickException("chain generation stopped. build history of %s is unavailable (%s), so "
                                   "bootstrap builds without a full build cannot be found"
                                   % (ctx.side_tag, getattr(exc, "message", None) or exc))
    light = ctx.specs.light
    alias = _spec_alias(light)
    notes = []
    forms = _boot_forms(planner, ctx.specs, light, alias, notes)
    runs_of = _runs_lookup(runs, alias)
    found = {}
    for arch, merge in merges.items():
        for source, (reason, _missing) in ST.bootstrap_leftovers(merge, runs_of, confirm, forms, jobs).items():
            name = source if source in ctx.specs else alias.get(source)
            if name is not None:
                found.setdefault(name, "%s on %s" % (reason, arch))
    if notes:
        raise click.ClickException("chain generation stopped. " + "; ".join(notes))
    return found


def schedule_full_builds(planner, unfinished, names, expand):
    chosen = [name for name in sorted(unfinished) if expand or name in names]
    for name in chosen:
        planner.finish_bootstrap(name, unfinished[name])
    return list(dict.fromkeys(list(names) + chosen))


def run_plan(planner, seeds):
    try:
        return planner.plan(seeds)
    except P.HardStop as exc:
        raise click.ClickException("chain generation stopped. " + str(exc))


def buildroot_group():
    try:
        meta = click.get_current_context().find_root().meta
    except RuntimeError:
        meta = {}
    return meta.get("orbscli_buildroot_group") or ""


def buildroot_base(urls, repos, group, refresh=False):
    """Per arch, the install closure of the buildroot group, from the repos' comps and primary metadata."""
    if not group:
        return {}
    base = {}
    for arch, items in urls.items():
        names = []
        for url in items:
            try:
                names += P.load_groups(url, CACHE, refresh).get(group, [])
            except Exception:
                continue
        if names:
            depths = {}
            P.install_closure(repos[arch], list(dict.fromkeys(names)), depths)
            base[arch] = depths
    return base


def _load_repo_tolerant(url, cache_dir, refresh):
    try:
        return P.load_repo(url, cache_dir, refresh), None
    except Exception as e:
        return None, e


def repo_urls(cli, repo_base, release, arches, repo_branch, side_tag):
    """Repos the planner resolves against, per arch: the base branch plus the side tag."""
    tags = [repo_branch or "stable"]
    if side_tag:
        tags += cli._side_tag_repo_dirs(side_tag)
    return {arch: [cli._repo_url(repo_base, release, tag, arch) for tag in tags]
            for arch in arches}


def _include_stable(ctx, _param, value):
    if value:
        ctx.find_root().meta["orbscli_include_stable"] = True
    return value


def _buildroot_group(ctx, _param, value):
    ctx.find_root().meta["orbscli_buildroot_group"] = value
    return value


def common(func, release_required=True):
    release_kw = {"required": release_required}
    if not release_required:
        release_kw["help"] = (
            "Release directory name. Required when a pull request changes more than one release.")
    options = [
        click.option("--buildroot-group", envvar="ORBSCLI_BUILDROOT_GROUP", default="buildsys-build",
                     show_default=True, expose_value=False, callback=_buildroot_group,
                     help="Comps group the chain's buildroot installs; chain specs that update its "
                          "install closure build first. Empty to disable."),
        click.option("--release", "release", **release_kw),
        click.option("--spec-root", type=click.Path(file_okay=False, path_type=Path)),
        click.option("--repo-base", envvar="ORBSCLI_REPO_BASE", default="https://repo-us.oreonhq.com"),
        click.option("--arch", "arch", default="x86_64,aarch64", show_default=True),
        click.option("--repo-branch", "repo_branch", envvar="ORBSCLI_REPO_BRANCH", default="stable",
                     show_default=True, help="Base repo branch resolved against together with the side tag."),
        click.option("--include-stable", is_flag=True, expose_value=False, callback=_include_stable,
                     help="Same as --repo-branch stable."),
        click.option("--side-tag", "side_tag", envvar="ORBSCLI_SIDE_TAG", default="",
                     show_default=True, help="Side tag repo resolved against together with the base branch."),
        click.option("--jobs", type=int, default=8, show_default=True),
        click.option("--refresh", is_flag=True, help="Ignore cached repository metadata."),
    ]
    for option in reversed(options):
        func = option(func)
    return func


def selection(func, with_pr=False):
    options = [
        click.option("--packages", "packages_blob",
                     help="Only these packages (and what the planner must build first). Does not pull every bumped package."),
        click.option("--packages-file", type=click.Path(exists=True, dir_okay=False, path_type=Path),
                     help="Like --packages, one name list from a file."),
        click.option("--group", "groups", multiple=True, help="Only this group. Can repeat."),
        click.option("--failed-chain", "chain_id", type=click.IntRange(min=1),
                     help="Failed and later packages of a chain. Does not pull every bumped package."),
        click.option("--pushed", is_flag=True, help="Committed specs changed against origin/HEAD."),
        click.option("--also-bumped", is_flag=True,
                     help="With --packages/--failed-chain/--pushed, also seed every package newer than the repo."),
    ]
    if with_pr:
        options.insert(2, click.option(
            "--pr", "pr_number", type=click.IntRange(min=1),
            help="Open pull request on oreonhq/rpm-specfiles. "
                 "Pass --release when it changes more than one release."))
    for option in reversed(options):
        func = option(func)
    return func



SPEC_GITHUB_REPO = "oreonhq/rpm-specfiles"
_PR_SKIP = {"groups", ".github", ".cursor", ".git"}


def _github_token():
    return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""


def _is_not_found(err):
    text = (err or "").lower()
    return "404" in text or "not found" in text


def _json_pages(text):
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        items = []
        index = 0
        length = len(text)
        while index < length:
            while index < length and text[index].isspace():
                index += 1
            if index >= length:
                break
            data, end = decoder.raw_decode(text, index)
            if isinstance(data, list):
                items.extend(data)
            else:
                items.append(data)
            index = end
        return items
    if isinstance(data, list):
        return data
    return [data]


def _gh_ready():
    gh = shutil.which("gh")
    if not gh:
        return None
    try:
        run = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if run.returncode != 0 or not (run.stdout or "").strip():
        return None
    return gh


def _gh_api(path, paginate=False):
    gh = _gh_ready()
    if not gh:
        return None, "gh unavailable"
    command = [gh, "api"]
    if paginate:
        command.append("--paginate")
        if "?" not in path:
            path = path + "?per_page=100"
    command.append(path)
    try:
        run = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    if run.returncode != 0:
        text = (run.stderr or run.stdout or "").strip()
        return None, text or "gh api failed"
    try:
        return _json_pages(run.stdout), ""
    except ValueError as exc:
        return None, str(exc)


def _github_rest(path, paginate=False):
    token = _github_token()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "orbscli",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    url = "https://api.github.com/" + path.lstrip("/")
    if paginate and "?" not in url:
        url += "?per_page=100"
    items = []
    try:
        with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
            while url:
                response = client.get(url)
                if response.status_code == 404:
                    return None, "404"
                response.raise_for_status()
                data = response.json()
                if not paginate:
                    return data, ""
                if isinstance(data, list):
                    items.extend(data)
                else:
                    items.append(data)
                url = (response.links.get("next") or {}).get("url")
        return items, ""
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code if exc.response is not None else 0
        if status == 404:
            return None, "404"
        return None, str(exc)
    except httpx.HTTPError as exc:
        return None, str(exc)


def _github_get(path, paginate=False):
    data, err = _gh_api(path, paginate=paginate)
    if data is not None:
        return data, ""
    if _gh_ready() and _is_not_found(err):
        return None, "404"
    return _github_rest(path, paginate=paginate)


def packages_by_release(filenames):
    out = {}
    for name in filenames:
        parts = Path(str(name).replace("\\", "/")).parts
        if len(parts) < 3:
            continue
        release, pkg = parts[0], parts[1]
        if release in _PR_SKIP or release.startswith(".") or pkg.startswith("."):
            continue
        names = out.setdefault(release, [])
        if pkg not in names:
            names.append(pkg)
    return out


def choose_pr_release(by_release, release, number):
    if not by_release:
        raise click.ClickException("Pull request %d does not change any packages." % number)
    releases = sorted(by_release)
    if release:
        if release not in by_release:
            raise click.ClickException(
                "Pull request %d has no packages in release %s (found: %s)."
                % (number, release, ", ".join(releases)))
        return release, list(by_release[release])
    if len(releases) > 1:
        raise click.UsageError(
            "Pull request %d changes more than one release (%s); pass --release <name>."
            % (number, ", ".join(releases)))
    return releases[0], list(by_release[releases[0]])


def packages_from_pr(number, release):
    path = "repos/%s/pulls/%d" % (SPEC_GITHUB_REPO, number)
    data, err = _github_get(path, paginate=False)
    if data is None:
        if _is_not_found(err):
            raise click.ClickException("Pull request %d was not found in %s." % (number, SPEC_GITHUB_REPO))
        raise click.ClickException("Could not read pull request %d: %s" % (number, err or "unknown error"))
    if isinstance(data, list):
        data = data[0] if data else {}
    if (data.get("state") or "").lower() != "open":
        label = "merged" if data.get("merged") else (data.get("state") or "closed")
        raise click.ClickException("Pull request %d is not open (%s)." % (number, label))
    sha = ""
    head = data.get("head") if isinstance(data, dict) else None
    if isinstance(head, dict):
        sha = head.get("sha") or ""
    files, err = _github_get(path + "/files", paginate=True)
    if files is None:
        raise click.ClickException("Could not read files for pull request %d: %s" % (number, err or "unknown error"))
    if len(files) >= 3000:
        raise click.ClickException(
            "Pull request %d lists 3000 files, which is the GitHub files API cap; the package list may be incomplete."
            % number)
    names = []
    for row in files:
        if isinstance(row, dict):
            if row.get("filename"):
                names.append(row["filename"])
            if row.get("previous_filename"):
                names.append(row["previous_filename"])
        elif isinstance(row, str):
            names.append(row)
    chosen_release, packages = choose_pr_release(packages_by_release(names), release, number)
    return chosen_release, packages, sha


def evr_label(evr):
    if not evr:
        return ""
    epoch, version, release = evr
    if epoch not in (None, "", 0, "0"):
        return "%s:%s-%s" % (epoch, version, release)
    return "%s-%s" % (version, release)


def omitted_published(requested, in_chain, blocked, specs, repos, arches, done=()):
    found = []
    for name in requested:
        if name in in_chain or name in blocked:
            continue
        order = published_order(specs, repos, arches, name)
        if order == 0 or name in done:
            evr, _rpm_name, _error = specs.evr(name)
            label = evr_label(evr)
            text = "already published at " + label if label else "already published"
            found.append((name, text))
    return found


def _spec_git_checkout():
    repo_root = Path(__file__).resolve().parent.parent
    choices = [repo_root / "rpm-specfiles", Path.cwd()]
    choices.extend(Path.cwd().resolve().parents)
    seen = set()
    for path in choices:
        path = path.resolve()
        if path in seen:
            continue
        seen.add(path)
        if (path / ".git").exists() and any(path.glob("oreon-*")):
            return path
    return None


def _pr_worktree(checkout, number, sha):
    dest = checkout.parent / "pr" / ("pr-%d" % number)
    dest.parent.mkdir(parents=True, exist_ok=True)
    source = "https://github.com/%s" % SPEC_GITHUB_REPO
    cmd = ["git", "fetch", "--no-tags"]
    if sha:
        cmd.append("--no-write-fetch-head")
    cmd.extend([source, "refs/pull/%d/head" % number])
    fetch = subprocess.run(cmd, cwd=checkout, capture_output=True, text=True)
    if fetch.returncode != 0:
        raise click.ClickException(
            "Could not fetch pull request %d: %s" % (number, (fetch.stderr or fetch.stdout or "git fetch failed").strip()))
    target = sha or ""
    if not target:
        parsed = subprocess.run(
            ["git", "rev-parse", "--verify", "FETCH_HEAD"],
            cwd=checkout, capture_output=True, text=True)
        target = parsed.stdout.strip()
    if not target:
        raise click.ClickException("Could not fetch pull request %d: missing commit" % number)
    stale = "refs/remotes/origin/pr/%d" % number
    if subprocess.run(["git", "show-ref", "--verify", "--quiet", stale], cwd=checkout).returncode == 0:
        subprocess.run(["git", "update-ref", "-d", stale], cwd=checkout, capture_output=True, text=True)
    subprocess.run(["git", "worktree", "unlock", str(dest)], cwd=checkout, capture_output=True, text=True)
    subprocess.run(["git", "worktree", "remove", "--force", str(dest)], cwd=checkout, capture_output=True, text=True)
    subprocess.run(["git", "worktree", "prune"], cwd=checkout, capture_output=True, text=True)
    if dest.is_symlink() or dest.is_file():
        dest.unlink()
    elif dest.is_dir():
        shutil.rmtree(dest)
    added = subprocess.run(
        ["git", "worktree", "add", "--detach", str(dest), target],
        cwd=checkout, capture_output=True, text=True)
    if added.returncode != 0:
        raise click.ClickException(
            "Could not check out pull request %d: %s" % (number, (added.stderr or added.stdout or "").strip()))
    return dest


def prepare_pr_spec_root(number, sha, release):
    checkout = _spec_git_checkout()
    if checkout is None:
        raise click.ClickException(
            "Could not find the rpm-specfiles git checkout to read pull request %d." % number)
    tree = _pr_worktree(checkout, number, sha)
    root = tree / release
    if not root.is_dir():
        raise click.ClickException("Pull request %d has no %s directory." % (number, release))
    click.echo("Planning pull request %d from %s" % (number, tree), err=True)
    return root



def expand_bumped_wanted(exact, wanted, also_bumped):
    return bool((not exact and not wanted) or also_bumped)


def pick_seeds(cli, ctx, packages_blob, packages_file, groups, chain_id, pushed, pr_names=None):
    names = None
    exact = False
    if sum(bool(x) for x in (packages_blob, packages_file, chain_id, pushed, pr_names)) > 1:
        raise click.UsageError("Choose one of --packages, --packages-file, --failed-chain, --pushed, --pr.")
    if packages_file:
        names = cli.parse_package_blob(packages_file.read_text(encoding="utf-8"))
        exact = True
    elif packages_blob:
        names = cli.parse_package_blob(click.get_text_stream("stdin").read() if packages_blob == "-" else packages_blob)
        exact = True
    elif chain_id:
        base, token = cli.get_api_url(), cli.get_token()
        status = cli.http_json("GET", base, "/api/builds/chain/%d/status" % chain_id, token=token,
                               params={"offset": 0}, timeout=30.0)
        jobs = cli._list_failed_chain_jobs(base, token, chain_id)
        names = [job["package_name"] for job in jobs]
        current = int(status.get("current_group") or 0)
        for group in (status.get("groups") or [])[current:]:
            names.extend(group)
        names = list(dict.fromkeys(names))
        removed = [name for name in names if name not in ctx.names]
        if removed:
            click.echo("Chain %d names packages that are no longer in the tree, leaving out %s"
                       % (chain_id, ", ".join(removed)), err=True)
            names = [name for name in names if name in ctx.names]
        exact = True
    elif pushed:
        repo_root = Path(__file__).resolve().parent.parent
        names = cli._chain_seed_names(cli._git_changed_spec_paths(repo_root, ctx.root, True))
        exact = True
    elif pr_names is not None:
        names = list(pr_names)
        exact = True
    if names is None:
        names = list(ctx.names)
    wanted = set(groups)
    if wanted:
        names = [name for name in names if ctx.group_of.get(name) in wanted]
    names = list(dict.fromkeys(names))
    if exact:
        unknown = [name for name in names if name not in ctx.names]
        if unknown:
            raise click.ClickException("Unknown packages: %s" % ", ".join(unknown))
        if not names:
            raise click.ClickException("No packages selected.")
    return names, wanted, exact


def report_blocked(plan, ctx, limit=0):
    roots = {name: reasons for name, reasons in plan.blocked.items()
             if any(not reason.startswith("blocked prerequisite") for reason in reasons)}
    grouped = defaultdict(list)
    for name, reasons in sorted(roots.items()):
        grouped[tuple(reasons)].append(P.show(name))
    shown = 0
    for reasons, names in sorted(grouped.items(), key=lambda item: -len(item[1])):
        click.echo(", ".join(sorted(set(names))) + ":", err=True)
        for reason in reasons:
            click.echo("  " + reason, err=True)
        shown += 1
        if limit and shown >= limit:
            click.echo("  ... %d more" % (len(grouped) - shown), err=True)
            break
    cascaded = len(plan.blocked) - len(roots)
    if cascaded:
        click.echo("%d more are blocked behind those." % cascaded, err=True)


def write_blockers(path, plan, ctx, published=()):
    rows = []
    for name, reasons in sorted(plan.blocked.items()):
        rows.append({"package": P.show(name), "group": ctx.group_of.get(P.show(name), "misc"), "reasons": reasons})
    Path(path).write_text(json.dumps({"blocked": rows, "notes": plan.notes, "warnings": plan.warnings,
                                     "bootstrap_first_build_args": plan.bootstrap,
                                     "published": [{"package": name, "reason": text} for name, text in published]},
                                     indent=1) + "\n", encoding="utf-8")


def _side_tag_repos(cli, ctx, side_tag, refresh=False):
    tags = cli._side_tag_repo_dirs(side_tag)
    if not tags:
        return {}
    urls = {arch: [cli._repo_url(ctx.repo_base, ctx.release, tag, arch) for tag in tags]
            for arch in ctx.arches}
    out = {}
    jobs = [(arch, url) for arch, ulist in urls.items() for url in ulist]
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(jobs) or 1))) as pool:
        loaded = list(pool.map(lambda item: (item[0], _load_repo_tolerant(item[1], CACHE, refresh)), jobs))
    for arch, (repo, err) in loaded:
        if repo is None:
            continue
        merged = out.setdefault(arch, P.Repo())
        for key, evrs in repo.sources.items():
            merged.sources.setdefault(key, set()).update(evrs)
        for key, entries in repo.provides.items():
            merged.provides.setdefault(key, []).extend(entries)
        merged.binaries.update(repo.binaries)
    return out


def _side_tag_built_names(cli, ctx, side_tag, names, jobs):
    if not side_tag or not names:
        return set()
    repos = _side_tag_repos(cli, ctx, side_tag)
    if not repos or any(arch not in repos for arch in ctx.arches):
        return set()
    done = set()
    ctx.specs.prefetch(sorted({P.show(name) for name in names}), jobs)
    for name in names:
        base = P.show(name)
        evr, rpm_name, error = ctx.specs.evr(base)
        if error or evr is None:
            continue
        ok = True
        for arch in ctx.arches:
            have = repos[arch].sources.get(rpm_name) or ()
            if not have:
                have = P.source_evrs(repos[arch], rpm_name, ctx.specs.binary_names(base, arch))
            if not any(str(item[0]) == str(evr[0]) and item[1] == evr[1]
                       and P.evr_compare(tuple(evr), tuple(item)) <= 0 for item in have):
                ok = False
                break
        if ok:
            done.add(base)
    return done


def published_order(specs, repos, arches, name):
    """1 when the spec EVR is newer than every published build, 0 when equal or older, None when unpublished."""
    evr, rpm_name, error = specs.evr(name)
    if error or evr is None:
        return None
    have = [item for arch in arches for item in repos[arch].sources.get(rpm_name, ())]
    if not have and hasattr(specs, "binary_names"):
        have = [item for arch in arches for item in P.source_evrs(repos[arch], rpm_name, specs.binary_names(name, arch))]
    if not have:
        return None
    return 1 if all(P.evr_compare(tuple(evr), tuple(item)) > 0 for item in have) else 0


def bumped_names(specs, repos, arches, names):
    return [name for name in names if published_order(specs, repos, arches, name) == 1]


def chain_mismatch(specs, repos, arches, names, chain_names, requested=(), stale_noted=()):
    """Bumped specs missing from the chain, and chain entries that are already published at their EVR or newer."""
    chain = set(name for name in chain_names if name in specs)
    bumped = set(bumped_names(specs, repos, arches, names))
    missing = sorted(bumped - chain)
    stale = sorted(name for name in chain - set(requested)
                   if published_order(specs, repos, arches, name) == 0 and name not in stale_noted)
    return missing, stale


def current_branch(checkout):
    if checkout is None:
        return ""
    run = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"],
                         cwd=checkout, capture_output=True, text=True)
    branch = (run.stdout or "").strip()
    if not branch or branch == "HEAD":
        return ""
    return branch


def infer_side_tag(cli, explicit):
    if explicit:
        return explicit
    branch = current_branch(_spec_git_checkout())
    if not branch:
        return ""
    try:
        name, tid = cli._side_tag_info(cli.get_api_url(), branch)
    except Exception:
        return ""
    if tid is None or not name:
        return ""
    return name



def register(cli_group, cli):
    @cli_group.group("plan", short_help="Plan a build chain")
    def grp_plan():
        """Plan a build chain."""

    def chain_command(**kw):
        pr_names = None
        if kw.get("pr_number"):
            if sum(bool(x) for x in (kw.get("packages_blob"), kw.get("packages_file"),
                                     kw.get("chain_id"), kw.get("pushed"))) > 0:
                raise click.UsageError(
                    "Choose one of --packages, --packages-file, --failed-chain, --pushed, --pr.")
            release, pr_names, pr_sha = packages_from_pr(kw["pr_number"], kw.get("release"))
            kw["release"] = release
            if not kw.get("spec_root"):
                kw["spec_root"] = prepare_pr_spec_root(kw["pr_number"], pr_sha, release)
        elif not kw.get("release"):
            raise click.UsageError("Missing option '--release'.")
        kw["side_tag"] = infer_side_tag(cli, kw.get("side_tag") or "")
        if kw["side_tag"]:
            click.echo("Using side tag %s" % kw["side_tag"], err=True)
        ctx = Context(cli, kw["release"], kw["spec_root"], kw["repo_base"], _arches(kw["arch"]),
                      kw["side_tag"], kw["jobs"], kw["refresh"], repo_branch=kw.get("repo_branch") or "")
        if kw.get("drop_side_tag_built") and not kw.get("side_tag"):
            raise click.UsageError("--drop-side-tag-built needs --side-tag")
        seeds, wanted, exact = pick_seeds(cli, ctx, kw["packages_blob"], kw["packages_file"], kw["groups"],
                                          kw["chain_id"], kw["pushed"], pr_names)
        requested = list(seeds)
        expand_bumped = expand_bumped_wanted(exact, wanted, kw.get("also_bumped"))
        if expand_bumped:
            ctx.specs.prefetch(ctx.names, kw["jobs"])
            seeds = list(dict.fromkeys(seeds + bumped_names(ctx.specs, ctx.repos, ctx.arches, ctx.names)))
        elif exact:
            ctx.specs.prefetch(sorted(set(seeds)), kw["jobs"])
        ctx.say("Planning %d packages%s" % (
            len(seeds), " (exact selection)" if exact and not kw.get("also_bumped") else ""))
        planner = ctx.planner(dynamic=not kw["no_dynamic"])
        unfinished = unfinished_bootstraps(cli, ctx, planner, kw["jobs"], kw["refresh"]) if kw.get("side_tag") else {}
        if unfinished:
            seeds = schedule_full_builds(planner, unfinished, seeds, expand_bumped)
            unfinished = {name: why for name, why in unfinished.items() if name in seeds}
        planner.sonames = SN.Checker(ctx.tool, ctx.specs, ctx.repos, ctx.arches, kw["jobs"], ctx.say,
                                     add=bool(kw.get("add_soname_consumers")))
        planner.sonames.unfinished = set(unfinished)
        plan = run_plan(planner, seeds)
        missing_lines = []
        requested_names = {P.show(name) for name in requested}
        for name, reasons in plan.blocked.items():
            if P.show(name) not in requested_names:
                continue
            for reason in reasons:
                if ("nothing provides" in reason or "add the Provide" in reason
                        or "not an in-tree spec" in reason or "published build lacks" in reason):
                    missing_lines.append("%s: %s" % (P.show(name), reason))
        if missing_lines:
            raise click.ClickException(
                "chain generation failed. these requirements are in the specs and nothing provides them. add a spec that provides them:\n"
                + "\n".join(missing_lines))
        layers = plan.layers
        needs = {}
        if wanted:
            layers, needs = P.split_by_group(plan, ctx.group_of, wanted, kw["with_prereqs"])
        already_built = set()
        if kw.get("side_tag"):
            already_built = _side_tag_built_names(cli, ctx, kw["side_tag"], ctx.names, kw["jobs"])
            already_built -= {P.show(name) for name in getattr(planner, "force", ())} | set(unfinished)
            if already_built:
                layers = [[n for n in layer if P.show(n) not in already_built] for layer in layers]
                layers = [layer for layer in layers if layer]
                ctx.say("Already built in side tag %s, %d packages" % (kw["side_tag"], len(already_built)))
                if kw.get("verbose"):
                    ctx.say(", ".join(sorted(already_built)))
        dropped = already_built
        if kw.get("verbose"):
            for line in planner.sonames.handled() + planner.sonames.unknown():
                ctx.say(line)
        try:
            planner.sonames.verify(layers, set(requested) | set(getattr(plan, "done", ())))
        except P.HardStop as exc:
            raise click.ClickException("chain generation stopped. " + str(exc))
        text = P.chain_text(layers, plan.bootstrap)
        if os.environ.get("ORBSCLI_DUMP_CHAIN"):
            Path(os.environ["ORBSCLI_DUMP_CHAIN"]).write_text(text + "\n", encoding="utf-8")
        if kw["split_dir"]:
            folder = kw["split_dir"]
            folder.mkdir(parents=True, exist_ok=True)
            by_group = sorted(set(ctx.group_of.get(name) for name in plan.names()))
            index = []
            for group in by_group:
                glayers, gneeds = P.split_by_group(plan, ctx.group_of, {group}, kw["with_prereqs"])
                if not glayers:
                    continue
                (folder / (group + ".chain")).write_text(P.chain_text(glayers, plan.bootstrap) + "\n", encoding="utf-8")
                count = sum(len(layer) for layer in glayers)
                index.append("%s\t%d packages\t%d layers\tneeds %s" % (
                    group, count, len(glayers),
                    ", ".join("%s(%d)" % (g, len(v)) for g, v in sorted(gneeds.items())) or "-"))
            (folder / "INDEX.txt").write_text("\n".join(index) + "\n", encoding="utf-8")
            click.echo("\n".join(index), err=True)
        in_chain = [P.show(n) for layer in layers for n in layer]
        chain_names = set(in_chain)
        blocked_names = set(plan.blocked) | {P.show(name) for name in plan.blocked}
        lost = sorted(set(unfinished) - {n for layer in layers for n in layer} - blocked_names)
        if lost:
            raise click.ClickException("Self-check failed: bootstrap builds in the side tag without a full build "
                                       "in the chain: %s" % ", ".join(lost))
        published = omitted_published(
            requested, chain_names, blocked_names, ctx.specs, ctx.repos, ctx.arches,
            getattr(plan, "done", ())) if exact else []
        if kw["blockers"]:
            write_blockers(kw["blockers"], plan, ctx, published)
        if plan.blocked:
            click.echo("Not in the chain, %d packages:" % len(plan.blocked), err=True)
            report_blocked(plan, ctx, limit=0 if kw["verbose"] else 25)
        if published:
            click.echo("Already published, %d packages:" % len(published), err=True)
            for name, reason in published:
                click.echo("%s %s" % (name, reason), err=True)
        for name, note in sorted(plan.notes.items()):
            click.echo("%s %s" % (name, note), err=True)
        for name, items in sorted(plan.warnings.items()):
            if name in plan.names():
                click.echo("%s %s" % (name, "; ".join(items)), err=True)
        if needs:
            for group, names in sorted(needs.items()):
                click.echo("Needs group %s first for: %s" % (group, ", ".join(names[:12]) + (" ..." if len(names) > 12 else "")),
                           err=True)
        unknown = sorted({name for name in in_chain if name not in ctx.specs})
        if unknown:
            raise click.ClickException(
                "Self-check failed: chain entries that are not in-tree specs: %s" % ", ".join(unknown))
        click.echo("Self-check passed: every chain entry is an in-tree spec (%d packages)"
                   % len(set(in_chain)), err=True)
        check_layers = [[tok for tok in part.split() if tok] for part in text.split(" : ")]
        try:
            check_layers, _boots = P.parse_manual_chain(text)
        except ValueError as exc:
            raise click.ClickException("Self-check failed: %s" % exc)
        boot_errors = P.chain_bootstrap_self_check(planner, text)
        if boot_errors:
            shown = boot_errors[:40]
            more = "" if len(boot_errors) <= 40 else " ... and %d more" % (len(boot_errors) - 40)
            raise click.ClickException(
                "Self-check failed: bootstrap marks the build service would reject: %s%s"
                % ("; ".join(shown), more))
        br_fail = P.layer_builddep_failures(planner, check_layers, kw["jobs"])
        if br_fail:
            shown = []
            lines = []
            for layer, name, arch, item in br_fail:
                line = "%s L%d %s: %s" % (name, layer, arch, item)
                lines.append(line)
                if len(shown) < 40:
                    shown.append(line)
            log_path = None
            if kw.get("output"):
                log_path = Path(kw["output"]).with_name(Path(kw["output"]).stem + "-builddep.txt")
                log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            more = ""
            if len(br_fail) > 40:
                more = " ... and %d more" % (len(br_fail) - 40)
                if log_path:
                    more += " (full list: %s)" % log_path
            raise click.ClickException(
                "chain generation failed. these requirements are in the specs and nothing provides them yet. add a spec that provides them, or build the providing spec earlier: %s%s"
                % ("; ".join(shown), more))
        click.echo("Self-check passed: every build's BuildRequires are provided by the repo, the side tag, or earlier layers (%d layers, %d builds)"
                   % (len(check_layers), sum(len(layer) for layer in check_layers)), err=True)
        closure_fail = P.published_closure_failures(planner, check_layers, kw["jobs"])
        if closure_fail:
            lines = ["%s L%d %s: %s" % (name, layer, arch, item) for layer, name, arch, item in closure_fail]
            raise click.ClickException(
                "chain generation failed. a buildroot of the chain would install a published package whose own "
                "requirements nothing provides, in %d case(s):\n  %s" % (len(lines), "\n  ".join(lines)))
        click.echo("Self-check passed: every published package the chain's buildroots install has its requirements provided (%d builds)"
                   % sum(len(layer) for layer in check_layers), err=True)
        if expand_bumped:
            if kw.get("drop_side_tag_built"):
                in_chain += sorted(dropped)
            missing, stale = chain_mismatch(ctx.specs, ctx.repos, ctx.arches, ctx.names,
                                            in_chain + [P.show(n) for n in plan.blocked], requested,
                                            stale_noted={n for n, note in plan.notes.items()
                                                         if "spec changed after the last published build" in note}
                                            | set(unfinished))
            if missing or stale:
                raise click.ClickException(
                    "Self-check failed: local EVR newer than published but not in the chain: %s; "
                    "in the chain but already published: %s" % (", ".join(missing) or "-", ", ".join(stale) or "-"))
            click.echo("Self-check passed: chain set == bumped set (%d packages)"
                       % len(set(name for name in in_chain if name in ctx.specs)), err=True)
        if exact:
            accounted = chain_names | blocked_names | {name for name, _reason in published}
            leftover = [name for name in requested if name not in accounted]
            if leftover:
                raise click.ClickException(
                    "Self-check failed: selected packages with no chain entry, held-back reason, or published reason: %s"
                    % ", ".join(leftover))
            click.echo(
                "Self-check passed: every selected package is in the chain, held back, or already published (%d packages)"
                % len(requested), err=True)
        if not text:
            if exact and published:
                click.echo("%d layers, %d builds, %d already built in the side tag, %d held back." % (
                    len(layers), sum(len(layer) for layer in layers), len(already_built), len(plan.blocked)), err=True)
                return
            raise click.ClickException("Nothing to build.")
        if kw["output"]:
            kw["output"].write_text(text + "\n", encoding="utf-8")
        click.echo(text)
        if exact:
            click.echo("%d layers, %d builds, %d already built in the side tag, %d held back." % (
                len(layers), sum(len(layer) for layer in layers), len(already_built), len(plan.blocked)), err=True)
        else:
            click.echo("%d layers, %d builds, %d already built in the side tag, %d held back." % (
                len(layers), sum(len(layer) for layer in layers), len(already_built), len(plan.blocked)), err=True)
        if plan.blocked and kw["strict"]:
            sys.exit(2)

    def chain_options(func):
        for option in reversed([
            click.option("--output", type=click.Path(dir_okay=False, path_type=Path)),
            click.option("--split-dir", type=click.Path(file_okay=False, path_type=Path),
                         help="Write one chain per group and an INDEX.txt."),
            click.option("--blockers", type=click.Path(dir_okay=False, path_type=Path), help="JSON list of held back packages."),
            click.option("--with-prereqs", is_flag=True, help="Pull needed packages from other groups into the group chain."),
            click.option("--no-dynamic", is_flag=True, help="Skip generated BuildRequires (pyproject, cargo, go, R)."),
            click.option("--drop-side-tag-built", is_flag=True,
                         help="Leave out packages that already built ok on every arch via the side tag."),
            click.option("--add-soname-consumers", is_flag=True,
                         help="Add bumped consumers of removed sonames to the chain instead of stopping."),
            click.option("--strict", is_flag=True, help="Exit 2 when anything is held back."),
            click.option("--verbose", is_flag=True),
        ]):
            func = option(func)
        return selection(common(func, release_required=False), with_pr=True)

    @grp_plan.command("chain")
    @chain_options
    def cmd_chain(**kw):
        """Ordered build chain."""
        chain_command(**kw)

    @cli_group.command("generate-chain", short_help="Print a build chain")
    @chain_options
    def cmd_generate_chain(**kw):
        """Print a build chain. Same as plan chain."""
        chain_command(**kw)

    cli.cmd_plan_chain = cmd_chain
    cli.cmd_generate_chain = cmd_generate_chain

    @grp_plan.command("status")
    @common
    @click.option("--target-repo", "targets", multiple=True,
                  help="Repo URL with the versions you want to reach. x86_64 metadata is enough.")
    @click.option("--closure", is_flag=True, help="Also run repoclosure on the repo.")
    def cmd_status(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh, targets, closure):
        """Where every package stands, by group. """
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, repo_branch=repo_branch)
        rows = defaultdict(Counter)
        seen_first = ctx.arches[0]
        ctx.say("Reading versions")
        ctx.specs.prefetch(ctx.names, jobs)
        for name in ctx.names:
            group = ctx.group_of[name]
            evr, rpm_name, error = ctx.specs.evr(name)
            if error:
                state = "spec error"
            elif ctx.specs.done(name, ctx.repos):
                state = "current"
            else:
                have = ctx.repos[seen_first].sources.get(rpm_name)
                if not have:
                    have = P.source_evrs(ctx.repos[seen_first], rpm_name, ctx.specs.binary_names(name, seen_first))
                if not have:
                    state = "unbuilt new"
                else:
                    order = max((P.evr_compare(tuple(evr), item) for item in have), default=1)
                    state = "unbuilt bump" if order > 0 else "older than repo"
            rows[group][state] += 1
            rows["TOTAL"][state] += 1
        states = ["current", "unbuilt bump", "unbuilt new", "older than repo", "spec error"]
        click.echo("%-14s %8s" % ("group", "specs") + "".join(" %15s" % s for s in states))
        for group in sorted(rows, key=lambda g: (g == "TOTAL", g)):
            counts = rows[group]
            click.echo("%-14s %8d" % (group, sum(counts.values())) + "".join(" %15d" % counts[s] for s in states))
        if targets:
            behind = Counter()
            names = set()
            missing = []
            for url in targets:
                repo = P.load_repo(url, CACHE, refresh)
                for source, evrs in repo.sources.items():
                    names.add(source)
                    if source not in ctx.specs:
                        missing.append(source)
                        continue
                    have = ctx.specs.evr(source)[0]
                    if have and any(P.evr_compare((e[0], e[1], ""), (have[0], have[1], "")) > 0 for e in evrs):
                        behind[ctx.group_of[source]] += 1
            click.echo("")
            click.echo("Spec version behind the target, by group:")
            for group, count in behind.most_common():
                click.echo("  %-14s %d" % (group, count))
            click.echo("In the target but with no spec here: %d" % len(set(missing)))
        if closure:
            _closure_summary(cli, ctx)

    def _closure_summary(cli, ctx):
        try:
            from . import repoclosure as closure
        except ImportError:
            import repoclosure as closure
        urls = {arch: ctx.urls[arch][:1] for arch in ctx.arches}
        found = closure.discover(cli, urls, ctx.release, side_only=False)
        fam = Counter()
        sources = defaultdict(set)
        for arch, by_source in found.items():
            for source, reqs in by_source.items():
                for req in reqs:
                    key = re.sub(r"\(.*", "", re.sub(r"^lib(HS|Qt6).*", r"lib\1", req))
                    if req.startswith("ocamlx("):
                        key = "ocaml abi"
                    elif "libHS" in req:
                        key = "ghc abi"
                    elif "PRIVATE_API" in req:
                        key = "qt private api"
                    fam[key] += 1
                    sources[key].add(source)
        click.echo("")
        click.echo("Broken in the repo, by cause:")
        for key, count in fam.most_common(15):
            groups = Counter(ctx.group_of.get(source, "misc") for source in sources[key])
            click.echo("  %-20s %5d deps, %4d sources  %s" % (
                key, count, len(sources[key]), ", ".join("%s %d" % item for item in groups.most_common(3))))

    @grp_plan.command("groups")
    @common
    @click.option("--list", "list_group", help="Print the package names in this group.")
    def cmd_groups(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh, list_group):
        """List groups with package counts."""
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, quiet=True, repo_branch=repo_branch)
        if list_group:
            click.echo("\n".join(sorted(name for name, group in ctx.group_of.items() if group == list_group)))
            return
        counts = Counter(ctx.group_of.values())
        for group, count in sorted(counts.items()):
            click.echo("%-14s %5d" % (group, count))

    @grp_plan.command("check")
    @common
    @selection
    @click.option("--stages", default="parse,deps,files,sources", show_default=True,
                  help="parse, deps, files, sources, prep (prep runs rpmbuild -bp, slow).")
    @click.option("--all", "include_current", is_flag=True, help="Also check packages already built at this version.")
    @click.option("--report", type=click.Path(dir_okay=False, path_type=Path), help="JSON report.")
    @click.option("--no-dynamic", is_flag=True)
    def cmd_check(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh, packages_blob, packages_file, groups,
                  chain_id, pushed, stages, include_current, report, no_dynamic):
        """Find broken specs before any chain runs. No mock, no builds.

        parse   rpmspec reads it
        deps    every BuildRequires is in the repo or in a spec that will build first
        files   local sources and patches exist next to the spec
        sources Source URLs download and Source0 matches source0_hash
        prep    rpmbuild -bp applies the patches
        """
        chosen = {item.strip() for item in stages.split(",") if item.strip()}
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, repo_branch=repo_branch)
        seeds, _, _ = pick_seeds(cli, ctx, packages_blob, packages_file, groups, chain_id, pushed)
        ctx.specs.prefetch([name for name in seeds if name in ctx.specs], jobs)
        todo = [name for name in seeds if name in ctx.specs and (include_current or not ctx.specs.done(name, ctx.repos))]
        ctx.specs.load_many(todo, jobs)
        ctx.specs.deepen_many(todo, jobs)
        issues = defaultdict(list)
        if "parse" in chosen:
            for name in todo:
                if ctx.specs[name].error:
                    issues[name].append(("parse", ctx.specs[name].error))
        if "files" in chosen:
            for name in todo:
                spec = ctx.specs[name]
                if spec.error:
                    continue
                folder = Path(spec.path).parent
                for tag, value in [*spec.sources, *spec.patches]:
                    if re.match(r"^[a-z]+://", value):
                        continue
                    if not (folder / Path(value).name).is_file():
                        issues[name].append(("files", "%s %s is not next to the spec" % (tag, Path(value).name)))
        if "deps" in chosen:
            ctx.say("Checking dependencies")
            planner = ctx.planner(dynamic=not no_dynamic)
            pool = ThreadPoolExecutor(max_workers=jobs)
            futures = {}
            if not no_dynamic:
                for name in todo:
                    spec = ctx.specs[name]
                    if spec.dynamic and not spec.error:
                        futures[name] = pool.submit(planner.dynamic_all, spec)
            try:
                for count, name in enumerate(todo, 1):
                    spec = ctx.specs[name]
                    if spec.error:
                        continue
                    extra = {}
                    if name in futures:
                        extra, errors, warned = futures[name].result()
                        for message in errors:
                            issues[name].append(("generated", "generated BuildRequires failed: " + message))
                        for message in warned:
                            issues[name].append(("warning", message))
                    planner.resolver.refresh(spec)
                    owners, missing = planner.resolve_spec(spec, planner.own_requirements(spec, dynamic=extra))
                    for item in sorted(missing):
                        hints = planner.resolver.suggest(item)
                        text = "nothing provides " + item
                        if hints:
                            text += " (spec with a matching name: " + ", ".join(hints) + ")"
                        issues[name].append(("deps", text))
                    if count % 100 == 0:
                        ctx.say("  %d of %d" % (count, len(todo)))
            finally:
                pool.shutdown(wait=True)
        if "sources" in chosen:
            ctx.say("Checking sources")
            for name, found in _check_sources(cli, ctx, todo, jobs).items():
                issues[name].extend(found)
        if "prep" in chosen:
            ctx.say("Applying patches")
            for name, found in _check_prep(cli, ctx, [n for n in todo if n not in issues], jobs).items():
                issues[name].extend(found)
        classes = Counter(kind for found in issues.values() for kind, _ in found)
        by_group = defaultdict(Counter)
        for name, found in issues.items():
            for kind in {kind for kind, _ in found}:
                by_group[ctx.group_of.get(name, "misc")][kind] += 1
        click.echo("%d packages checked, %d have problems" % (len(todo), len(issues)))
        for kind, count in classes.most_common():
            click.echo("  %-10s %d" % (kind, count))
        click.echo("")
        for group in sorted(by_group):
            click.echo("%-14s %s" % (group, "  ".join("%s %d" % item for item in by_group[group].most_common())))
        click.echo("")
        for name in sorted(issues):
            for kind, message in issues[name]:
                click.echo("%s [%s] %s" % (name, kind, message))
        if report:
            report.write_text(json.dumps({name: [{"stage": kind, "message": message} for kind, message in found]
                                          for name, found in sorted(issues.items())}, indent=1) + "\n", encoding="utf-8")
        if issues:
            sys.exit(1)

    @grp_plan.command("bake")
    @common
    @selection
    @click.option("--apply", is_flag=True, help="Write the static BuildRequires into the specs.")
    @click.option("--report", type=click.Path(dir_okay=False, path_type=Path),
                  help="JSON file with one record per package.")
    def cmd_bake(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh,
                 packages_blob, packages_file, groups, chain_id, pushed, apply, report):
        """Bake generated BuildRequires into plain static spec lines.

        Removes %generate_buildrequires and writes the evaluated dep list as
        normal BuildRequires lines, gated on an expansion check per spec.
        """
        section_re = re.compile(r"(?m)^%(?:description|package|prep|build|install|check|files|changelog|conf|clean)\b")
        br_re = re.compile(r"(?m)^BuildRequires:\s*(.+?)\s*$")
        marker = "# generated BuildRequires, refresh with: orbscli plan bake"
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, repo_branch=repo_branch)
        seeds, _, _ = pick_seeds(cli, ctx, packages_blob, packages_file, groups, chain_id, pushed)
        todo = [name for name in seeds if name in ctx.specs]
        ctx.specs.prefetch(todo, jobs)
        ctx.specs.load_many(todo, jobs)
        ctx.specs.deepen_many(todo, jobs)
        planner = ctx.planner(dynamic=True)
        records = {}
        manual = []
        left_alone = []

        def drop_empty_conditionals(text):
            lines = text.splitlines(keepends=True)
            changed = True
            while changed:
                changed = False
                for index in range(len(lines)):
                    if index >= len(lines) or not re.match(r"^%if\b", lines[index]):
                        continue
                    depth = 0
                    for scan in range(index + 1, len(lines)):
                        if re.match(r"^%if\b", lines[scan]):
                            depth += 1
                        elif re.match(r"^%endif\b", lines[scan]):
                            if depth == 0:
                                if not "".join(lines[index + 1:scan]).strip():
                                    del lines[index:scan + 1]
                                    changed = True
                                    break
                                depth = 0
                            else:
                                depth -= 1
                    if changed:
                        break
            return "".join(lines)

        def remove_gen_sections(text):
            lines = text.splitlines(keepends=True)
            out = []
            index = 0
            while index < len(lines):
                if re.match(r"^%generate_buildrequires\b", lines[index]):
                    index += 1
                    depth = 0
                    while index < len(lines):
                        line = lines[index]
                        if re.match(r"^%if\b", line):
                            depth += 1
                        elif re.match(r"^%endif\b", line):
                            if depth == 0:
                                break
                            depth -= 1
                        elif depth == 0 and re.match(
                                r"^%(?:build|install|check|clean|files|changelog|conf|prep|description|package)\b", line):
                            break
                        index += 1
                    continue
                out.append(lines[index])
                index += 1
            return "".join(out)

        def rewrite(text, blocks):
            cleaned = remove_gen_sections(text)
            found = section_re.search(cleaned)
            if not found:
                return None
            insert = found.start()
            added = marker + "\n" + "\n".join(blocks) + "\n"
            return cleaned[:insert] + added + "\n" + cleaned[insert:]

        def gate(path, new_text, wanted):
            return gate_expand(ctx.tool, planner.arches, path, new_text, wanted)

        def one(name):
            spec = ctx.specs[name]
            record = {"baked": 0, "skipped": None}
            if spec.error:
                record["skipped"] = "spec error: " + spec.error
                return name, record
            path = Path(spec.path)
            raw = path.read_text(encoding="utf-8")
            if not spec.dynamic:
                record["skipped"] = "not dynamic"
                return name, record
            active = False
            conditional_raw = False
            try:
                for arch_name in planner.arches:
                    expanded = ctx.tool.expanded(arch_name, path)
                    if re.search(r"(?m)^%generate_buildrequires\b", expanded):
                        active = True
            except Exception as exc:
                record["skipped"] = "expand error: " + str(exc).strip().splitlines()[-1][:150]
                return name, record
            depth = 0
            for line in raw.splitlines():
                if re.match(r"^%if\b", line):
                    depth += 1
                elif re.match(r"^%endif\b", line):
                    depth -= 1
                elif re.match(r"^%generate_buildrequires\b", line) and depth > 0:
                    conditional_raw = True
            if not active:
                record["skipped"] = "conditional generator inactive by default, left as is"
                left_alone.append(name)
                return name, record
            found, errors, warnings = planner.dynamic_all(spec)
            if errors:
                record["skipped"] = "evaluate failed: " + "; ".join(errors)[:200]
                return name, record
            if warnings:
                record["skipped"] = "evaluate partial: " + "; ".join(warnings)[:200]
                return name, record
            by_arch = {arch_name: sorted(set(items)) for arch_name, items in found.items()}
            common = sorted(set.intersection(*[set(v) for v in by_arch.values()])) if by_arch else []
            only = {arch_name: sorted(set(v) - set(common)) for arch_name, v in by_arch.items()}
            blocks = ["BuildRequires: " + line for line in common]
            for arch_name, items in only.items():
                if items:
                    blocks.append("%ifarch " + arch_name)
                    blocks += ["BuildRequires: " + line for line in items]
                    blocks.append("%endif")
            static = {match.strip() for match in br_re.findall(raw)}
            blocks = [block for block in blocks
                      if not block.startswith("BuildRequires: ")
                      or block[len("BuildRequires: "):] not in static]
            wanted = {arch_name: set(spec.brs.get(arch_name, ())) | set(by_arch.get(arch_name, ()))
                      for arch_name in planner.arches}
            new_text = rewrite(raw, blocks)
            if new_text is None:
                record["skipped"] = "no section anchor"
                return name, record
            if conditional_raw:
                new_text = drop_empty_conditionals(new_text)
                if re.search(r"(?m)^%generate_buildrequires\b", new_text):
                    record["skipped"] = "conditional generator could not be removed cleanly"
                    manual.append(name)
                    return name, record
            try:
                ok, message = gate(path, new_text, wanted)
            except Exception as exc:
                record["skipped"] = "gate error: " + str(exc).strip().splitlines()[-1][:150]
                return name, record
            if not ok:
                record["skipped"] = message
                return name, record
            record["baked"] = len([b for b in blocks if b.startswith("BuildRequires: ")])
            record["text"] = new_text
            return name, record

        done = 0
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for name, record in pool.map(one, todo):
                done += 1
                if done % 25 == 0:
                    ctx.say("  %d of %d" % (done, len(todo)))
                records[name] = record
                if record.get("skipped"):
                    continue
                if apply and record.get("text"):
                    Path(ctx.specs[name].path).write_text(record.pop("text"), encoding="utf-8")
                elif not apply:
                    record.pop("text", None)
        baked_count = sum(1 for record in records.values() if record.get("baked"))
        skipped_count = sum(1 for record in records.values()
                            if record.get("skipped") and "not dynamic" not in record["skipped"])
        click.echo("%d packages, %d baked, %d skipped, %d manual, %d left alone" % (
            len(todo), baked_count, skipped_count, len(manual), len(left_alone)))
        if left_alone:
            click.echo("left alone (conditional generator inactive by default): %s" % ", ".join(left_alone))
        if manual:
            click.echo("manual (generator inside %%if): %s" % ", ".join(manual))
        for name, record in sorted(records.items()):
            if record.get("skipped"):
                click.echo("%s %s" % (name, record["skipped"]))
        if report:
            report.write_text(json.dumps(records, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    @grp_plan.command("derich")
    @common
    @selection
    @click.option("--apply", is_flag=True, help="Rewrite the resolved specs.")
    @click.option("--report", type=click.Path(dir_okay=False, path_type=Path))
    def cmd_derich(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh,
                   packages_blob, packages_file, groups, chain_id, pushed, apply, report):
        """Resolve simple (X if COND) BuildRequires into plain lines.

        Keeps version ranges, or-choices and macro conditions rich. Gated on
        an expansion check per spec.
        """
        rich_re = re.compile(r"(?m)^BuildRequires:\s*\(\s*(\S+)\s+(if|unless)\s+(\S+)\s*\)\s*$")
        plain_re = re.compile(r"(?m)^BuildRequires:\s*(\S+)\s*$")
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, repo_branch=repo_branch)
        seeds, _, _ = pick_seeds(cli, ctx, packages_blob, packages_file, groups, chain_id, pushed)
        todo = [name for name in seeds if name in ctx.specs]
        ctx.specs.prefetch(todo, jobs)
        ctx.specs.load_many(todo, jobs)
        planner = ctx.planner(dynamic=True)

        def cond_truth(text, arch_name):
            cname, cop, cwant = P.split_atom(text)
            repo = planner.repos[arch_name]
            entries = [entry for entry in repo.provides.get(cname, ()) if entry[2] is not None]
            versioned = [entry for entry in entries if entry[1] is not None]
            if not versioned:
                return bool(entries) if cop in ("=", None) else False
            best = max(versioned, key=functools.cmp_to_key(lambda a, b: P.evr_compare(a[1], b[1])))
            if not best[0]:
                return False
            return P.op_holds(P.evr_compare(best[1], cwant), cop)

        records = {}

        def one(name):
            spec = ctx.specs[name]
            record = {"resolved": 0, "dropped": 0, "kept": 0, "skipped": None}
            if spec.error:
                record["skipped"] = "spec error: " + spec.error
                return name, record
            path = Path(spec.path)
            raw = path.read_text(encoding="utf-8")
            plain_existing = {match.group(1) for match in plain_re.finditer(raw)}
            wanted = {arch_name: set(spec.brs.get(arch_name, ())) for arch_name in planner.arches}
            changes = []
            for match in rich_re.finditer(raw):
                branch, keyword, cond = match.groups()
                line = match.group(0)
                if any(word in branch or word in cond
                       for word in ("(", "with", "or", "and", "unless", "else", "if", "%")):
                    record["kept"] += 1
                    continue
                truth = {arch_name: cond_truth(cond, arch_name) for arch_name in planner.arches}
                if keyword == "unless":
                    truth = {arch_name: not value for arch_name, value in truth.items()}
                if len(set(truth.values())) > 1:
                    record["resolved"] += 1
                    on_arches = " ".join(a for a, v in truth.items() if v)
                    for arch_name, value in truth.items():
                        (wanted[arch_name].add if value else wanted[arch_name].discard)(branch)
                    changes.append((line, "%%ifarch %s\nBuildRequires: %s\n%%endif" % (on_arches, branch)))
                elif truth[planner.arches[0]]:
                    if branch in plain_existing:
                        record["dropped"] += 1
                        changes.append((line, ""))
                    else:
                        record["resolved"] += 1
                        changes.append((line, "BuildRequires: " + branch))
                else:
                    record["dropped"] += 1
                    changes.append((line, ""))
                for arch_name, value in truth.items():
                    (wanted[arch_name].add if value else wanted[arch_name].discard)(branch)
            if not changes:
                record["skipped"] = "nothing to resolve"
                return name, record
            new_text = raw
            for old_line, new_line in changes:
                new_text = new_text.replace(old_line, new_line, 1)
            if new_text == raw:
                record["skipped"] = "rewrite produced no change"
                return name, record
            ok, message = gate_expand(ctx.tool, planner.arches, path, new_text, wanted)
            if not ok:
                record["skipped"] = message
                return name, record
            record["text"] = new_text
            return name, record

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for name, record in pool.map(one, todo):
                records[name] = record
                if record.get("skipped"):
                    continue
                if apply and record.get("text"):
                    Path(ctx.specs[name].path).write_text(record.pop("text"), encoding="utf-8")
                elif not apply:
                    record.pop("text", None)
        resolved = sum(record.get("resolved", 0) for record in records.values())
        dropped = sum(record.get("dropped", 0) for record in records.values())
        kept = sum(record.get("kept", 0) for record in records.values())
        click.echo("%d packages, %d resolved, %d dropped, %d kept rich" % (len(todo), resolved, dropped, kept))
        for name, record in sorted(records.items()):
            if record.get("skipped"):
                click.echo("%s %s" % (name, record["skipped"]))
        if report:
            report.write_text(json.dumps(records, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    @grp_plan.command("bootstrap")
    @common
    @selection
    @click.option("--write", is_flag=True, help="Put %oreon_bootstrap at the top of the specs.")
    def cmd_bootstrap(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh, packages_blob, packages_file, groups,
                      chain_id, pushed, write):
        """Show or write the self switching bootstrap block for packages in cycles."""
        ctx = Context(cli, release, spec_root, repo_base, _arches(arch), side_tag, jobs, refresh, repo_branch=repo_branch)
        seeds, _, _ = pick_seeds(cli, ctx, packages_blob, packages_file, groups, chain_id, pushed)
        plan = run_plan(ctx.planner(dynamic=True), seeds)
        for name, args in sorted(plan.bootstrap.items()):
            have = P.has_switch(ctx.specs[name])
            click.echo("%s: %s%s" % (name, " ".join(args), " (has switch)" if have else ""))
            if write:
                P.write_switch(ctx.specs[name])

    @grp_plan.command("sidetag-check")
    @common
    @click.option("--json", "as_json", is_flag=True, help="Print the report as JSON.")
    @click.option("--preexisting", is_flag=True, help="Also list problems already present in the base repo.")
    def cmd_sidetag_check(release, spec_root, repo_base, repo_branch, arch, side_tag, jobs, refresh, as_json,
                          preexisting):
        """Check a side tag for repository problems before it is merged."""
        side_tag = infer_side_tag(cli, side_tag or "")
        if not side_tag:
            raise click.UsageError("Missing option '--side-tag'.")
        repo_branch = repo_branch or "stable"
        arches = _arches(arch)
        urls = repo_urls(cli, repo_base, release, arches, repo_branch, side_tag)
        if spec_root is not None and not Path(spec_root).expanduser().is_dir():
            raise click.ClickException("Spec root is not a directory: " + str(spec_root))
        root = Path(spec_root).expanduser().resolve() if spec_root else \
            Path(__file__).resolve().parent.parent / "rpm-specfiles" / release
        click.echo("Loading repository metadata for %s" % side_tag, err=True)
        notes, findings, counts = [], [], {}
        try:
            with ThreadPoolExecutor(max_workers=len(arches)) as pool:
                merges = dict(zip(arches, pool.map(
                    lambda a: ST.load_merge(a, urls[a][0], urls[a][1], CACHE, refresh), arches)))
            click.echo("Reading build history", err=True)
            runs_of, confirm, forms, tmp = _boot_sources(cli, side_tag, root, merges, jobs, notes)
            headers = ST.Headers(CACHE, refresh)
            try:
                for name, merge in merges.items():
                    click.echo("Checking %s" % name, err=True)
                    boots = ST.bootstrap_leftovers(merge, runs_of, confirm, forms, jobs)
                    findings.extend(merge.run(headers, jobs, boots))
                    counts[name] = (len(merge.applied), len(merge.after))
            finally:
                if tmp is not None:
                    tmp.cleanup()
        except (P.PlanError, OSError) as exc:
            raise click.ClickException("side tag check failed: %s" % exc)
        rows = ST.combine(findings)
        if as_json:
            click.echo(json.dumps(ST.report_json(release, side_tag, repo_branch, rows, counts, notes), indent=1))
        else:
            click.echo(ST.report(side_tag, repo_branch, rows, counts, notes, preexisting))
        if any(not row.old for row in rows):
            sys.exit(1)


def _check_sources(cli, ctx, names, jobs):
    cache = CACHE / "sources" / "check"
    cache.mkdir(parents=True, exist_ok=True)
    found = defaultdict(list)

    def one(name):
        spec = ctx.specs[name]
        out = []
        if spec.error:
            return name, out
        for tag, value in spec.sources:
            if not re.match(r"^https?://", value):
                continue
            wanted = spec.hashes.get(re.sub(r"\D", "", tag) or "0")
            key = cache / (__import__("hashlib").sha256(value.encode()).hexdigest() + ("-" + wanted if wanted else ""))
            if not key.is_file():
                temp = key.with_suffix(".part")
                try:
                    got = cli._fetch_source_archive(cli._genbr_http(), value, temp)
                except Exception as exc:
                    out.append(("sources", "%s %s did not download: %s" % (tag, value, str(exc)[:100])))
                    temp.unlink(missing_ok=True)
                    continue
                if not got:
                    out.append(("sources", "%s %s did not download" % (tag, value)))
                    temp.unlink(missing_ok=True)
                    continue
                digest = got[1]
                if wanted and digest != wanted:
                    out.append(("sources", "%s %s hash is %s, spec says %s" % (tag, value, digest[:12], wanted[:12])))
                    temp.unlink(missing_ok=True)
                    continue
                temp.replace(key)
            elif not wanted and tag == "Source0":
                pass
            if tag == "Source0" and not wanted:
                out.append(("sources", "Source0 has no source0_hash"))
        return name, out

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for name, out in pool.map(one, names):
            if out:
                found[name] = out
    return found


def _check_prep(cli, ctx, names, jobs):
    cache = CACHE / "sources" / "check"
    found = {}

    def one(name):
        spec = ctx.specs[name]
        folder = Path(spec.path).parent
        with tempfile.TemporaryDirectory(prefix="orbscli-prep-") as work:
            work = Path(work)
            sources = work / "SOURCES"
            sources.mkdir()
            for item in folder.iterdir():
                if item.is_file():
                    (sources / item.name).symlink_to(item)
            for tag, value in spec.sources:
                if re.match(r"^https?://", value):
                    wanted = spec.hashes.get(re.sub(r"\D", "", tag) or "0")
                    key = cache / (__import__("hashlib").sha256(value.encode()).hexdigest() + ("-" + wanted if wanted else ""))
                    if key.is_file():
                        target = sources / Path(value.split("#")[-1] if "#/" in value else value).name
                        if not target.exists():
                            target.symlink_to(key)
            command = ["rpmbuild", "-bp", "--nodeps", "--define", "_topdir " + str(work),
                       "--define", "_sourcedir " + str(sources), "--define", "_builddir " + str(work / "BUILD"),
                       "--define", "dist .or11", *cli._rpmspec_distro_args(), spec.path]
            for load in ctx.tool.loads:
                command += ["--load", load]
            try:
                run = subprocess.run(command, capture_output=True, text=True, timeout=900)
            except subprocess.TimeoutExpired:
                return name, [("prep", "timed out")]
            if run.returncode:
                lines = [line for line in (run.stderr + run.stdout).splitlines() if line.strip()]
                return name, [("prep", " | ".join(lines[-3:])[:300])]
        return name, []

    with ThreadPoolExecutor(max_workers=max(1, jobs // 2)) as pool:
        for name, out in pool.map(one, names):
            if out:
                found[name] = out
    return found
