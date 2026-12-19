"""History layer: key/cert material that was committed and later deleted is
still in every clone. If RSA-2048 is broken, any RSA private key ever pushed
(and any RSA public key whose private half is still in use) is exposed.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import List, Set

from . import artifacts
from .model import Finding
from .scanner import file_context

GIT = shutil.which("git")
# PEM private keys, plus base64-wrapped PEM ("-----BEGIN" base64-encoded at any alignment: k8s Secrets, .env)
PICKAXE = r"BEGIN [A-Z ]*PRIVATE KEY|LS0tLS1CRUdJT|LS0tLUJFR0lO|tLS0tQkVHSU4"


def scan_history(repo: str, current_hashes: Set[str], max_commits: int = 200000) -> List[Finding]:
    if not GIT or not os.path.isdir(os.path.join(repo, ".git")):
        return []
    if os.path.exists(os.path.join(repo, ".git", "shallow")):
        return []
    try:
        p = subprocess.run([GIT, "-C", repo, "log", "--all", "--no-color", "-p", "-E", "--no-ext-diff", "--no-textconv",
                            f"--max-count={max_commits}", "-G", PICKAXE, "--format=__COMMIT__ %H %ad", "--date=short"],
                           capture_output=True, timeout=1800)
    except subprocess.TimeoutExpired:
        return []
    text = p.stdout.decode("utf-8", "replace")
    out: List[Finding] = []
    seen: Set[str] = set()
    commit, path, buf = "", "", []
    in_hunk = False   # file headers ("--- a/x", "+++ b/x") occur only before a file's first hunk

    def flush():
        if not buf:
            return
        chunk = "\n".join(buf) + "\n"
        blocks = [(label, body, "") for label, body, _ in artifacts.pem_blocks(chunk)]
        blocks += [(label, body, how) for label, body, _, how in artifacts.embedded_blocks(chunk)]
        for label, body, how in blocks:
            h = artifacts.block_hash(label, body)
            if h in current_hashes or h in seen:
                continue
            seen.add(h)
            # Public certs/keys in history are not secrets; only private keys are exposed by history.
            res = [r for r in artifacts.analyze_pem(label, body) if r.get("private")]
            for r in res:
                if how:
                    r["desc"] = f"{r['desc']} [{how}]"
            ctx = file_context(path)
            out.extend(artifacts.findings_from_results(res, f"{path} @ {commit[:12]}", None, "history",
                                                       ctx if ctx in ("test", "docs") else "history",
                                                       rule_prefix="HISTORY"))
        buf.clear()

    for line in text.split("\n"):
        if line.startswith("__COMMIT__ "):
            flush()
            commit, in_hunk = line.split()[1], False
        elif line.startswith("diff --git "):
            flush()
            in_hunk = False
        elif not in_hunk and line.startswith("+++ "):
            flush()
            path = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@"):
            flush()
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            # an added line: base64 PEM bodies may start with "++", so "+++..." inside a hunk is content
            buf.append(line[1:])
        elif line.startswith("-"):
            flush()
    flush()
    for f in out:
        f.detail += " | Found only in git history: still retrievable from every clone/fork. Rotate the key; " \
                    "purge history only after rotation."
    return out
