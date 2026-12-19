"""CI-gate policy: fingerprints, baselines, suppressions and diff mode (v1.12).

None of this changes what the scanner detects. It only decides which findings may fail a CI gate:

- **Baseline** (`--baseline FILE`): findings already present when the baseline was written are marked
  `baselined`. They stay in every report and in the verdict, but they don't fail the gate. Write one with
  `--write-baseline FILE`; a previous `findings.json` also works as a baseline.
- **Suppressions**: a reviewed false positive or accepted risk, always with a reason. Suppressed findings are
  listed separately in every report and are left out of the verdict and the gate. Two sources:
    - a JSON file (`--suppressions FILE`, or `.rsa-2048-audit-suppressions.json` at the target root);
    - an inline comment on the finding's line or the line above: `rsa-2048-audit: ignore <reason>`.
  `--ignore-repo-suppressions` disables both in-repo sources (for auditing code you don't own).
- **Diff mode** (`--changed-since REF`): only findings in files changed since the merge base with REF can fail
  the gate. If the diff can't be computed, every finding stays gating (fail safe).

Fingerprints don't use line numbers, so a finding keeps its fingerprint when code above it moves.
"""
from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .model import Finding

REPO_SUPPRESSIONS_FILE = ".rsa-2048-audit-suppressions.json"
INLINE = re.compile(r'rsa-2048-audit:\s*ignore\b[:\s]*(?P<reason>[^\n]*)', re.I)
GIT = shutil.which("git")


# ------------------------------------------------------------------ fingerprints

def _norm(s: str) -> str:
    return re.sub(r'\s+', ' ', (s or "").replace("…", "")).strip()


def assign_fingerprints(findings: Iterable[Finding]) -> None:
    """Stable, line-independent ids. Identical findings in one file get an occurrence suffix (#2, #3 ...)."""
    seen: Dict[str, int] = {}
    for f in sorted(findings, key=lambda f: (f.location, f.line or 0, f.rule_id)):
        base = "\x1f".join([f.rule_id, f.location, f.algorithm, str(f.key_size or ""), _norm(f.snippet) or f.title])
        h = hashlib.sha256(base.encode()).hexdigest()[:20]
        seen[h] = seen.get(h, 0) + 1
        f.fingerprint = h if seen[h] == 1 else f"{h}#{seen[h]}"


# ------------------------------------------------------------------ baseline

def load_baseline(path: str) -> Set[str]:
    """Accepts a file written by --write-baseline or a previous findings.json."""
    with open(path) as fh:
        doc = json.load(fh)
    if isinstance(doc, dict) and isinstance(doc.get("fingerprints"), list):
        return {str(x) for x in doc["fingerprints"]}
    if isinstance(doc, dict) and isinstance(doc.get("targets"), list):
        fps = {f.get("fingerprint") for t in doc["targets"] for f in t.get("findings", [])
               if f.get("fingerprint") and not f.get("suppressed")}
        if fps:
            return fps
        raise ValueError(f"{path}: findings.json has no fingerprints (written before v1.12); rescan with v1.12 "
                         "and use --write-baseline")
    raise ValueError(f"{path}: not a baseline file or findings.json")


def write_baseline(path: str, findings: Iterable[Finding], tool_version: str, generated: str) -> int:
    fps = sorted({f.fingerprint for f in findings if f.fingerprint and not f.suppressed})
    with open(path, "w") as fh:
        json.dump({"tool": "rsa-2048-audit", "tool_version": tool_version, "generated": generated,
                   "note": "Findings present when this baseline was written do not fail the CI gate. "
                           "They are still reported.", "fingerprints": fps}, fh, indent=2)
        fh.write("\n")
    return len(fps)


def apply_baseline(findings: Iterable[Finding], fps: Set[str]) -> int:
    n = 0
    for f in findings:
        if f.fingerprint in fps:
            f.baselined = True
            n += 1
    return n


# ------------------------------------------------------------------ suppressions

class SuppressionRule:
    KEYS = {"path", "rule", "algorithm", "fingerprint", "line", "reason", "expires"}

    def __init__(self, d: dict, source: str):
        unknown = set(d) - self.KEYS
        if unknown:
            raise ValueError(f"unknown key(s) {sorted(unknown)}")
        self.reason = str(d.get("reason") or "").strip()
        if not self.reason:
            raise ValueError("every suppression needs a non-empty \"reason\"")
        if not any(d.get(k) for k in ("path", "fingerprint")):
            raise ValueError("a suppression needs \"path\" (glob) or \"fingerprint\"")
        self.path, self.rule, self.algorithm = d.get("path"), d.get("rule"), d.get("algorithm")
        self.fingerprint, self.line = d.get("fingerprint"), d.get("line")
        self.expires = d.get("expires")
        if self.expires:
            datetime.date.fromisoformat(str(self.expires))      # validate (raises ValueError)
        self.source = source

    def expired(self, today: datetime.date) -> bool:
        return bool(self.expires) and datetime.date.fromisoformat(str(self.expires)) < today

    def matches(self, f: Finding) -> bool:
        loc = f.location.split(" @ ")[0]
        if self.fingerprint and f.fingerprint != self.fingerprint:
            return False
        if self.path and not (fnmatch.fnmatchcase(loc, self.path) or fnmatch.fnmatchcase(loc.split("!/")[0], self.path)):
            return False
        if self.rule and not fnmatch.fnmatchcase(f.rule_id, self.rule):
            return False
        if self.algorithm and str(self.algorithm).upper() != f.algorithm.upper():
            return False
        if self.line is not None and f.line != int(self.line):
            return False
        return True


def load_suppressions(path: str) -> Tuple[List[SuppressionRule], List[str]]:
    """Returns (rules, problems). A bad entry is reported and skipped; it never suppresses anything."""
    problems: List[str] = []
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as e:
        return [], [f"{path}: {e}"]
    entries = doc.get("suppressions") if isinstance(doc, dict) else doc
    if not isinstance(entries, list):
        return [], [f"{path}: expected {{\"suppressions\": [...]}}"]
    rules: List[SuppressionRule] = []
    today = datetime.date.today()
    for i, d in enumerate(entries):
        try:
            if not isinstance(d, dict):
                raise ValueError("entry is not an object")
            r = SuppressionRule(d, f"{os.path.basename(path)}#{i + 1}")
        except (ValueError, TypeError) as e:
            problems.append(f"{path} entry {i + 1} ignored: {e}")
            continue
        if r.expired(today):
            problems.append(f"{path} entry {i + 1} expired on {r.expires}: no longer applied")
            continue
        rules.append(r)
    return rules, problems


def _inline_reason(root: str, f: Finding, cache: Dict[str, Optional[List[str]]]) -> Optional[str]:
    if not f.line or f.layer not in ("source", "dependency") or "!/" in f.location or " @ " in f.location:
        return None
    if f.location not in cache:
        try:
            with open(os.path.join(root, f.location), encoding="utf-8", errors="replace") as fh:
                cache[f.location] = fh.read().split("\n")
        except OSError:
            cache[f.location] = None
    lines = cache[f.location]
    if not lines:
        return None
    for idx in (f.line - 1, f.line - 2):          # same line, then the line above
        if 0 <= idx < len(lines):
            m = INLINE.search(lines[idx])
            if m:
                reason = m.group("reason").strip().rstrip("*/-#> ").strip()
                return reason or ""
    return None


def apply_suppressions(root: str, findings: List[Finding], rules: List[SuppressionRule], use_inline: bool,
                       problems: List[str]) -> int:
    cache: Dict[str, Optional[List[str]]] = {}
    n = 0
    for f in findings:
        for r in rules:
            if r.matches(f):
                f.suppressed = f"{r.reason} ({r.source})"
                break
        if not f.suppressed and use_inline and root:
            reason = _inline_reason(root, f, cache)
            if reason == "":
                problems.append(f"{f.location}:{f.line}: inline 'rsa-2048-audit: ignore' has no reason: not applied")
            elif reason:
                f.suppressed = f"{reason} (inline comment)"
        n += bool(f.suppressed)
    return n


# ------------------------------------------------------------------ diff mode

def changed_files(root: str, ref: str) -> Tuple[Optional[Set[str]], str]:
    """Files changed since the merge base with ref (committed, staged, unstaged and untracked), relative to root.
    Returns (None, reason) if it can't be computed."""
    if not GIT:
        return None, "git not found"
    def git(*args) -> subprocess.CompletedProcess:
        return subprocess.run([GIT, "-C", root, *args], capture_output=True, text=True, timeout=120)
    mb = git("merge-base", ref, "HEAD")
    if mb.returncode != 0:
        return None, f"no merge base between {ref} and HEAD ({mb.stderr.strip()[:200] or 'unknown ref'}); " \
                     "in CI, fetch full history (e.g. actions/checkout with fetch-depth: 0)"
    out: Set[str] = set()
    for args in (("diff", "--name-only", "--no-renames", "--relative", mb.stdout.strip()),
                 ("ls-files", "--others", "--exclude-standard")):
        p = git(*args)
        if p.returncode != 0:
            return None, p.stderr.strip()[:200]
        out.update(x for x in p.stdout.splitlines() if x)
    return out, ""


def apply_diff(findings: Iterable[Finding], changed: Set[str]) -> int:
    n = 0
    for f in findings:
        path = f.location.split("!/")[0]
        f.in_diff = " @ " not in f.location and path in changed
        n += f.in_diff
    return n
