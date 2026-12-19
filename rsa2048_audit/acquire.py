"""Target acquisition: adapts to who is running the audit.

  developer  -> a local path (".")
  team       -> several paths or a --repos-file of git URLs / paths
  org/CISO   -> --github-org (via the gh CLI) or a --repos-file exported from
                any forge (GitLab, Bitbucket, Azure DevOps, Gerrit ...)

Cloned repositories are treated as untrusted data: they are only read, never
built or executed. Clones disable LFS smudge and credential prompts.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import List, Tuple

GIT = shutil.which("git")
GH = shutil.which("gh")


def _safe_name(url: str) -> str:
    name = re.sub(r'(\.git)?/?$', '', url).split("/")[-2:]
    return re.sub(r'[^\w.-]+', '_', "__".join(name))


def clone(url: str, workdir: str, full_history: bool) -> Tuple[str, str, str]:
    dest = os.path.join(workdir, _safe_name(url))
    if os.path.isdir(os.path.join(dest, ".git")):
        return url, dest, "reused existing clone"
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    args = [GIT, "-c", "core.symlinks=false", "clone", "--quiet", "--no-tags"]
    if not full_history:
        args += ["--depth", "1", "--single-branch"]
    args += ["--", url, dest]
    p = subprocess.run(args, capture_output=True, env=env, timeout=3600)
    if p.returncode != 0:
        return url, "", p.stderr.decode("utf-8", "replace").strip()[:300]
    return url, dest, "cloned"


def github_org_repos(org: str, include_archived: bool, include_forks: bool) -> List[str]:
    if not GH:
        raise SystemExit("gh CLI not found: install it and run `gh auth login`, or use --repos-file")
    p = subprocess.run([GH, "repo", "list", org, "--limit", "10000", "--json", "url,isArchived,isFork"],
                       capture_output=True, timeout=600)
    if p.returncode != 0:
        raise SystemExit(f"gh repo list failed: {p.stderr.decode().strip()}")
    repos = json.loads(p.stdout)
    return [r["url"] for r in repos
            if (include_archived or not r.get("isArchived")) and (include_forks or not r.get("isFork"))]


def resolve_targets(paths: List[str], repos_file: str, github_org: str, workdir: str, full_history: bool,
                    include_archived: bool, include_forks: bool, workers: int, log) -> List[Tuple[str, str]]:
    """Return [(display_name, local_path)] and log clone failures (coverage gaps)."""
    local: List[Tuple[str, str]] = [(os.path.basename(os.path.abspath(p)) or p, p) for p in paths]
    urls: List[str] = []
    if repos_file:
        with open(repos_file) as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if os.path.isdir(line):
                    local.append((os.path.basename(os.path.abspath(line)), line))
                else:
                    urls.append(line)
    if github_org:
        urls.extend(github_org_repos(github_org, include_archived, include_forks))
    if urls:
        if not GIT:
            raise SystemExit("git not found")
        os.makedirs(workdir, exist_ok=True)
        log(f"cloning {len(urls)} repositories into {workdir} ({'full history' if full_history else 'shallow'}) …")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for url, dest, msg in ex.map(lambda u: clone(u, workdir, full_history), urls):
                if dest:
                    local.append((re.sub(r'(\.git)?/?$', '', url).split("/")[-1], dest))
                else:
                    log(f"  CLONE FAILED (coverage gap): {url}: {msg}")
                    local.append((url, ""))
    return local
