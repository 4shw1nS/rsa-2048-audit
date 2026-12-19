"""rsa-2048-audit: determine whether a codebase / system needs migration to PQC,
under the assumption that RSA-2048 is already broken.

    python3 -m rsa2048_audit scan .                                   # developer, one repo
    python3 -m rsa2048_audit scan svc-a svc-b --endpoints hosts.txt   # team
    python3 -m rsa2048_audit scan --profile org --github-org ACME --endpoints hosts.txt
    python3 -m rsa2048_audit scan . --profile ci                      # gate in CI (exit 1 on CRITICAL)
    python3 -m rsa2048_audit scan . --profile ci --baseline base.json --changed-since origin/main   # PR gate
    python3 -m rsa2048_audit scan . --import-cbom cbom.json --import-sarif semgrep.sarif   # merge other tools
    python3 -m rsa2048_audit selftest                                 # prove the detectors work here
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from typing import List

from . import testssl as testssl_mod
from . import imports as imports_mod
from . import __version__, acquire, history, network, policy, report
from .model import Severity, Confidence
from .scanner import Scanner

PROFILES = {
    # who is running it -> sensible defaults (any flag given explicitly wins)
    "dev": dict(formats="md,json", history=False, fail_on="never", workers=4),
    "team": dict(formats="md,json,sarif,cbom", history=True, fail_on="never", workers=8),
    "org": dict(formats="md,json,sarif,cbom", history=True, fail_on="never", workers=16),
    "ci": dict(formats="sarif,json,md", history=False, fail_on="critical", workers=4),
}

BLIND_SPOTS = [
    "Keys and certificates held OUTSIDE repositories (cloud KMS, HSMs, Vault, cert managers, CA, IdP signing keys). "
    "Inventory them with the cloud commands in METHODOLOGY.md, and list their endpoints in --endpoints.",
    "Crypto chosen at deploy time from values not in the scanned repos (env vars, Helm values in other repos, "
    "feature flags, secrets managers).",
    "TLS terminated by infrastructure you do not configure in code (CDN, cloud LB, API gateway, service mesh, DBaaS). "
    "Only --endpoints probing sees these.",
    "Password-protected keystores/PKCS#12 and passphrase-protected private keys: the algorithm is recorded, "
    "the size may not be.",
    "Stripped, packed or obfuscated binaries and firmware with no symbol or string tables.",
    "Vendor SaaS, appliances, HSM/TPM/smart-card firmware, payment networks: requires vendor attestation.",
    "Data at rest already encrypted under RSA-wrapped keys (backups, archives, envelope-encrypted blobs): "
    "a data inventory question, not a code question.",
    "Where RSA key size could not be determined it is ASSUMED 2048 (library default) and rated CRITICAL. "
    "This over-reports deliberately.",
    "Shallow clones contain no history: keys committed and later deleted are only found with --history on full clones.",
]


def _die(msg: str) -> None:
    """Invalid options or inputs: exit 2 (as argparse does), never 1, which means findings failed the gate."""
    print(f"rsa-2048-audit: error: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(2)


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def tool_version(cmd: List[str]) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        return ""
    try:
        p = subprocess.run([exe] + cmd[1:], capture_output=True, timeout=10)
        return (p.stdout or p.stderr).decode().strip().splitlines()[0]
    except Exception:
        return exe


def _import_specs(a: argparse.Namespace) -> List[tuple]:
    """[(kind, target_name_or_None, file)] from --import-cbom / --import-sarif ([TARGET=]FILE)."""
    out = []
    for kind, specs in (("cbom", a.import_cbom), ("sarif", a.import_sarif)):
        for spec in specs:
            if os.path.exists(spec) or "=" not in spec:
                out.append((kind, None, spec))
            else:
                name, f = spec.split("=", 1)
                out.append((kind, name, f))
    for kind, _, f in out:
        if not os.path.isfile(f):
            _die(f"--import-{kind}: file not found: {f}")
    return out


def gates(f: dict, threshold) -> bool:
    """Whether a finding (dict form) can fail the CI gate."""
    return (Severity[f["severity"]] >= threshold and f["confidence"] != "LOW" and f["context"] in report.PROD_CONTEXTS
            and not f.get("suppressed") and not f.get("baselined") and f.get("in_diff") is not False)


def cmd_scan(a: argparse.Namespace) -> int:
    prof = PROFILES[a.profile]
    formats = set((a.formats or prof["formats"]).split(","))
    use_history = prof["history"] if a.history is None else a.history
    fail_on = a.fail_on or prof["fail_on"]
    workers = a.workers or prof["workers"]
    groups = {"symmetric"} if a.symmetric else set()

    if not (a.paths or a.repos_file or a.github_org or a.endpoints or a.import_testssl):
        a.paths = ["."]
    targets = acquire.resolve_targets(a.paths, a.repos_file, a.github_org, a.workdir, use_history,
                                      a.include_archived, a.include_forks, workers, _log)
    layers_run = ["source/config/IaC", "dependencies", "key+cert material", "binaries+archives"]
    layers_skipped = []
    if not network.OPENSSL:
        layers_skipped.append("key-size parsing (openssl missing)")
    if use_history:
        layers_run.append("git history")
    else:
        layers_skipped.append("git history (use --history / --profile team|org)")
    if a.endpoints:
        layers_run.append("live endpoints")
    else:
        layers_skipped.append("live endpoints (use --endpoints)")

    specs = _import_specs(a)
    scanned = [(n, p) for n, p in targets if p]
    for kind, tname, f in specs:
        if tname is None and len(scanned) != 1:
            _die(f"--import-{kind} {f}: {len(scanned)} targets scanned; say which one with TARGET={f}")
        if tname is not None and not any(tname in (n, p) for n, p in scanned):
            _die(f"--import-{kind}: no scanned target named {tname!r} (targets: {', '.join(n for n, _ in scanned)})")
    gate = {"baseline": a.baseline, "changed_since": a.changed_since, "suppression_files": [], "problems": [],
            "imports": [], "repo_suppressions": not a.ignore_repo_suppressions}
    baseline_fps = set()
    if a.baseline:
        try:
            baseline_fps = policy.load_baseline(a.baseline)
        except (OSError, ValueError) as e:
            _die(f"--baseline: {e}")
    global_rules = []
    for sf in a.suppressions:
        rules, probs = policy.load_suppressions(sf)
        global_rules += rules
        gate["problems"] += probs
        gate["suppression_files"].append(sf)
    if specs:
        layers_run.append(f"imported results ({len(specs)} file(s))")

    def apply_policy(name: str, path: str, findings: list) -> None:
        rules = list(global_rules)
        if path and not a.ignore_repo_suppressions:
            rf = os.path.join(path, policy.REPO_SUPPRESSIONS_FILE)
            if os.path.isfile(rf):
                r2, probs = policy.load_suppressions(rf)
                rules += r2
                gate["problems"] += probs
                gate["suppression_files"].append(f"{name}/{policy.REPO_SUPPRESSIONS_FILE}")
        policy.assign_fingerprints(findings)
        policy.apply_suppressions(path, findings, rules, use_inline=bool(path) and not a.ignore_repo_suppressions,
                                  problems=gate["problems"])
        if baseline_fps:
            policy.apply_baseline(findings, baseline_fps)
        if a.changed_since and path:
            changed, why = policy.changed_files(path, a.changed_since)
            if changed is None:
                gate["problems"].append(f"{name}: --changed-since {a.changed_since} unavailable ({why}); "
                                        "every finding can fail the gate")
            else:
                policy.apply_diff(findings, changed)

    results = []
    all_findings = []
    for name, path in targets:
        if not path:
            results.append(report.summarize_target(name, "", [], None))
            continue
        _log(f"scanning {name} …")
        sc = Scanner(groups, a.max_text_mb, a.max_binary_mb, a.exclude)
        findings, cov = sc.scan_tree(path)
        if use_history:
            hf = history.scan_history(path, sc.pem_hashes)
            if not hf and os.path.exists(os.path.join(path, ".git", "shallow")):
                cov.notes.append("shallow clone: git history not scanned")
            findings.extend(hf)
        for kind, tname, f in specs:
            if tname is None or tname in (name, path):
                try:
                    got, skipped = imports_mod.load(f, kind, path)
                except (OSError, ValueError) as e:
                    _die(f"--import-{kind} {f}: {e}")
                added, corr = imports_mod.merge(findings, got)
                gate["imports"].append({"file": f, "kind": kind, "target": name, "findings": len(got), "added": added,
                                        "corroborated": corr, "skipped_not_public_key": skipped})
                missing = sorted({g.location for g in got if not os.path.exists(os.path.join(path, g.location))})
                if missing:
                    cov.notes.append(f"{len(missing)} imported location(s) from {os.path.basename(f)} not found under "
                                     f"this target (path prefix mismatch?): {', '.join(missing[:5])}")
        apply_policy(name, path, findings)
        all_findings += findings
        results.append(report.summarize_target(name, path, findings, cov.to_dict()))

    nf: list = []
    imports = list(a.import_testssl or [])
    if a.endpoints:
        with open(a.endpoints) as fh:
            lines = fh.read().splitlines()
        _log(f"probing {len([l for l in lines if l.split('#')[0].strip()])} endpoints …")
        nf = network.probe_all(lines, workers)
        if a.testssl:
            tls_targets = [f"{h}:{p}" for k, h, p, st in (network.parse_target(l) or (None,) * 4 for l in lines)
                           if k == "tls" and not st]
            if testssl_mod.TESTSSL:
                imports += testssl_mod.run_testssl(tls_targets, os.path.join(a.out, "testssl"), _log)
            else:
                layers_skipped.append("testssl.sh enumeration (--testssl given but testssl.sh is not installed)")
    if imports:
        tf, errs = testssl_mod.import_paths(imports)
        nf.extend(tf)
        layers_run.append(f"testssl.sh import ({len(imports)} file(s))")
        for e in errs:
            _log(f"testssl import: {e}")
    if a.endpoints or imports:
        apply_policy("endpoints", "", nf)
        all_findings += nf
        results.append(report.summarize_target("endpoints", "endpoints", nf, None))

    meta = {
        "generated": report.now(), "tool_version": __version__,
        "openssl": tool_version(["openssl", "version"]), "ssh": tool_version(["ssh", "-V"]),
        "local_openssl_has_mlkem": network.local_pq_support(),
        "profile": a.profile, "layers_run": layers_run, "layers_skipped": layers_skipped,
        "assumption": "RSA-2048 is broken; every Shor-vulnerable algorithm (RSA any size, ECC, DH, DSA) is on the clock.",
        "blind_spots": BLIND_SPOTS,
    }
    threshold = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM}.get(fail_on)
    gating = [f for t in results for f in t["findings"] if threshold is not None and gates(f, threshold)]
    gate.update({"fail_on": fail_on, "gating_findings": len(gating),
                 "baselined": sum(1 for t in results for f in t["findings"] if f.get("baselined")),
                 "suppressed": sum(1 for t in results for f in t["findings"] if f.get("suppressed")),
                 "outside_diff": sum(1 for t in results for f in t["findings"] if f.get("in_diff") is False)})
    meta["ci_gate"] = gate
    for p in gate["problems"]:
        _log(f"warning: {p}")
    os.makedirs(a.out, exist_ok=True)
    written = []
    if "json" in formats:
        report.write_json(os.path.join(a.out, "findings.json"), meta, results); written.append("findings.json")
    if "md" in formats:
        report.write_markdown(os.path.join(a.out, "report.md"), meta, results); written.append("report.md")
    if "sarif" in formats:
        report.write_sarif(os.path.join(a.out, "results.sarif"), meta, results); written.append("results.sarif")
    if "cbom" in formats:
        report.write_cbom(os.path.join(a.out, "cbom.cdx.json"), meta, results); written.append("cbom.cdx.json")

    # console summary
    print(f"\n{'TARGET':40} {'VERDICT':22} CRIT  HIGH  MED   LOW")
    for t in results:
        c = t["counts"]
        print(f"{t['name'][:40]:40} {t['verdict']:22} {c['CRITICAL']:<5} {c['HIGH']:<5} {c['MEDIUM']:<5} {c['LOW']:<5}")
    print(f"\nreports: {', '.join(os.path.join(a.out, w) for w in written)}")
    if a.write_baseline:
        n = policy.write_baseline(a.write_baseline, all_findings, __version__, meta["generated"])
        print(f"baseline written: {a.write_baseline} ({n} findings)")
    if layers_skipped:
        print(f"layers NOT run: {'; '.join(layers_skipped)}")
    for imp in gate["imports"]:
        print(f"imported {imp['file']} into {imp['target']}: {imp['added']} new, {imp['corroborated']} corroborated, "
              f"{imp['skipped_not_public_key']} skipped (not public-key)")
    extra = [f"{gate[k]} {lbl}" for k, lbl in (("baselined", "baselined"), ("suppressed", "suppressed"),
                                                ("outside_diff", "outside the diff")) if gate[k]]
    if threshold is not None:
        print(f"gate (--fail-on {fail_on}): {len(gating)} finding(s) fail it" + (f"; not gating: {', '.join(extra)}" if extra else ""))
        if any(t["verdict"] == report.V_NOT_SCANNED for t in results):
            return 2
        return 1 if gating else 0
    if extra:
        print(f"not gating: {', '.join(extra)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="rsa-2048-audit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audit repositories / paths / endpoints")
    s.add_argument("paths", nargs="*", help="local paths (default: .)")
    s.add_argument("--profile", choices=sorted(PROFILES), default="dev", help="who is running it (sets defaults)")
    s.add_argument("--repos-file", help="file with git URLs or local paths, one per line (any forge)")
    s.add_argument("--github-org", help="scan every repo in a GitHub org (needs gh CLI, authenticated)")
    s.add_argument("--include-archived", action="store_true")
    s.add_argument("--include-forks", action="store_true")
    s.add_argument("--endpoints", help="file of host[:port] / scheme://host[:port] to probe (TLS, STARTTLS, SSH)")
    s.add_argument("--import-testssl", action="append", default=[], metavar="PATH",
                   help="merge testssl.sh JSON (--jsonfile or --jsonfile-pretty; file or directory) into the endpoints verdict")
    s.add_argument("--testssl", action="store_true",
                   help="with --endpoints: also run testssl.sh (if installed) on each TLS endpoint and merge its full enumeration")
    s.add_argument("--history", dest="history", action="store_true", default=None, help="scan git history for keys/certs")
    s.add_argument("--no-history", dest="history", action="store_false")
    s.add_argument("--symmetric", action="store_true", help="also flag weak symmetric/hash (DES, RC4, MD5, SHA-1, AES-128)")
    s.add_argument("--exclude", action="append", default=[], help="regex of relative paths to skip (recorded as coverage gap)")
    s.add_argument("--max-text-mb", type=float, default=10)
    s.add_argument("--max-binary-mb", type=float, default=256)
    s.add_argument("--formats", help="comma list of md,json,sarif,cbom")
    s.add_argument("--out", default="rsa-2048-audit-report")
    s.add_argument("--workdir", default="rsa-2048-audit-work", help="where remote repos are cloned")
    s.add_argument("--workers", type=int)
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "never"])
    g = s.add_argument_group("CI gate (v1.12): nothing here changes what is detected. Baseline and diff only decide what fails the gate; "
                                 "suppressions (always with a reason) also take reviewed findings out of the verdict")
    g.add_argument("--baseline", metavar="FILE", help="findings in this baseline (or a previous findings.json) are "
                   "reported but do not fail the gate")
    g.add_argument("--write-baseline", metavar="FILE", help="write the current findings as a baseline")
    g.add_argument("--changed-since", metavar="REF", help="only findings in files changed since the merge base with REF "
                   "can fail the gate (needs git history for REF)")
    g.add_argument("--suppressions", action="append", default=[], metavar="FILE",
                   help=f"JSON suppressions (path/rule/algorithm/fingerprint + required reason). {policy.REPO_SUPPRESSIONS_FILE} "
                        "at a target's root and inline 'rsa-2048-audit: ignore <reason>' comments are also honoured")
    g.add_argument("--ignore-repo-suppressions", action="store_true",
                   help="ignore suppression files and inline comments inside scanned repos (auditing code you don't own)")
    im = s.add_argument_group("import other tools (v1.12)")
    im.add_argument("--import-cbom", action="append", default=[], metavar="[TARGET=]FILE",
                    help="merge a CycloneDX CBOM (e.g. CBOMkit) into a scanned target's findings and verdict")
    im.add_argument("--import-sarif", action="append", default=[], metavar="[TARGET=]FILE",
                    help="merge SARIF results (e.g. Semgrep, CodeQL) that name a public-key algorithm")
    s.set_defaults(func=cmd_scan)

    t = sub.add_parser("selftest", help="generate known-vulnerable samples and verify every layer detects them")
    t.add_argument("--keep", action="store_true", help="keep the generated corpus")
    t.set_defaults(func=lambda a: __import__("rsa2048_audit.selftest", fromlist=["run"]).run(a.keep))
    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
