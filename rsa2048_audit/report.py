"""Verdicts and report writers (Markdown, JSON, SARIF 2.1.0, CycloneDX 1.6 CBOM)."""
from __future__ import annotations

import collections
import datetime
import json
import os
import uuid
from typing import Dict, List, Optional

from .model import Finding, Severity, Confidence, SHOR_VULNERABLE, PQC, TLS, RSA, KEY_EXCHANGE, SIGNATURE, CERTIFICATE

V_MIGRATE_NOW = "MIGRATE NOW"
V_MIGRATE = "MIGRATE"
V_REVIEW = "REVIEW"
V_CLEAR = "NO EXPOSURE DETECTED"
V_NOT_SCANNED = "NOT SCANNED"

VERDICT_TEXT = {
    V_MIGRATE_NOW: "RSA <= 2048 (or RSA of undetermined size) is in active use. Change required.",
    V_MIGRATE: "Quantum-vulnerable public-key crypto (ECC/DH/DSA/RSA>2048) in active use. Change required.",
    V_REVIEW: "Only weak or indirect signals (mentions, libraries, binaries, tests/docs, platform TLS). A human must confirm.",
    V_CLEAR: "No public-key cryptography found by any layer that ran. Read the coverage section before relying on this.",
    V_NOT_SCANNED: "Target could not be acquired or read. Unknown exposure; treat as at-risk.",
}

PROD_CONTEXTS = ("production", "third-party", "history")


def verdict(findings: List[Finding], scanned: bool) -> str:
    if not scanned:
        return V_NOT_SCANNED
    findings = [f for f in findings if not f.suppressed]     # v1.12: reviewed suppressions leave the verdict
    prod_strong = [f for f in findings if f.context in PROD_CONTEXTS and f.confidence >= Confidence.MEDIUM]
    if any(f.severity == Severity.CRITICAL for f in prod_strong):
        return V_MIGRATE_NOW
    if any(f.severity == Severity.HIGH for f in prod_strong):
        return V_MIGRATE
    if any(f.algorithm in SHOR_VULNERABLE or f.algorithm == TLS for f in findings):
        return V_REVIEW
    return V_CLEAR


def summarize_target(name: str, path: str, findings: List[Finding], coverage: Optional[dict]) -> dict:
    v = verdict(findings, bool(path) or name == "endpoints")
    every = findings
    findings = [f for f in every if not f.suppressed]
    sev = collections.Counter(f.severity.name for f in findings)
    owners = collections.Counter(f.owner for f in findings
                                 if f.context in PROD_CONTEXTS and f.confidence >= Confidence.MEDIUM
                                 and f.severity >= Severity.HIGH)
    hndl = sum(1 for f in findings if f.usage == KEY_EXCHANGE and f.severity >= Severity.HIGH and f.context in PROD_CONTEXTS)
    return {
        "name": name, "path": path, "verdict": v, "verdict_reason": VERDICT_TEXT[v],
        "counts": {s.name: sev.get(s.name, 0) for s in sorted(Severity, reverse=True)},
        "change_owners": dict(owners.most_common()),
        "hndl_exposed_findings": hndl,
        "pqc_present": any(f.algorithm == PQC for f in findings),
        "rsa_sizes": dict(collections.Counter(str(f.key_size or "unknown") for f in findings
                                              if f.algorithm == RSA and f.confidence >= Confidence.MEDIUM)),
        "coverage": coverage,
        "suppressed_count": len(every) - len(findings),
        "baselined_count": sum(1 for f in findings if f.baselined),
        "imported_count": sum(1 for f in findings if f.origin != "rsa-2048-audit"),
        "corroborated_count": sum(1 for f in findings if f.corroborated_by),
        "findings": [f.to_dict() for f in sorted(every, key=_sort_key)],
    }


def _sort_key(f: Finding):
    return (-int(f.severity), -int(f.confidence), f.context != "production", f.location, f.line or 0)


# ------------------------------------------------------------------ writers

def write_json(path: str, meta: dict, targets: List[dict]) -> None:
    with open(path, "w") as fh:
        json.dump({"meta": meta, "targets": targets}, fh, indent=2, default=str)


def _md_escape(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def write_markdown(path: str, meta: dict, targets: List[dict], max_rows: int = 150) -> None:
    L: List[str] = []
    L.append("# RSA-2048 exposure audit: PQC migration assessment\n")
    L.append(f"Generated {meta['generated']} · tool {meta['tool_version']} · openssl: {meta['openssl'] or 'NOT FOUND'}\n")
    L.append(f"Layers run: {', '.join(meta['layers_run'])}. **Layers NOT run: {', '.join(meta['layers_skipped']) or 'none'}**\n")
    g = meta.get("ci_gate") or {}
    if g.get("baseline") or g.get("changed_since") or g.get("suppressed") or g.get("imports") or g.get("problems"):
        parts = []
        if g.get("fail_on") and g["fail_on"] != "never":
            parts.append(f"**{g['gating_findings']} finding(s) fail the gate** (--fail-on {g['fail_on']})")
        if g.get("baseline"):
            parts.append(f"{g['baselined']} baselined ({_md_escape(g['baseline'])})")
        if g.get("suppressed"):
            parts.append(f"{g['suppressed']} suppressed (listed at the end of each target)")
        if g.get("changed_since"):
            parts.append(f"{g['outside_diff']} outside the diff since {_md_escape(g['changed_since'])}")
        for imp in g.get("imports", []):
            parts.append(f"imported {_md_escape(os.path.basename(imp['file']))} ({imp['kind']}) into {_md_escape(imp['target'])}: "
                         f"{imp['added']} new, {imp['corroborated']} corroborated")
        L.append("CI gate and imports: " + "; ".join(parts) + "\n")
        for p in g.get("problems", [])[:20]:
            L.append(f"- warning: {_md_escape(p)}")
        if g.get("problems"):
            L.append("")
    order = [V_MIGRATE_NOW, V_NOT_SCANNED, V_MIGRATE, V_REVIEW, V_CLEAR]
    tally = collections.Counter(t["verdict"] for t in targets)
    L.append("## Answer\n")
    for v in order:
        if tally.get(v):
            L.append(f"- **{v}**: {tally[v]} target(s). {VERDICT_TEXT[v]}")
    L.append("")
    L.append("| Target | Verdict | Critical | High | Medium | Low | HNDL-exposed | Who must change | PQC present |")
    L.append("|---|---|---:|---:|---:|---:|---:|---|---|")
    for t in sorted(targets, key=lambda t: (order.index(t["verdict"]), t["name"])):
        c = t["counts"]
        owners = ", ".join(f"{k} ({v})" for k, v in t["change_owners"].items()) or "-"
        L.append(f"| {_md_escape(t['name'])} | **{t['verdict']}** | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | "
                 f"{c['LOW']} | {t['hndl_exposed_findings']} | {owners} | {'yes' if t['pqc_present'] else 'no'} |")
    L.append("\n*HNDL-exposed = key-exchange/encryption uses: data or traffic recorded in the past can now be decrypted. "
             "Fix these first, then re-encrypt or rotate whatever they protected.*\n")

    for t in targets:
        L.append(f"## {_md_escape(t['name'])}: {t['verdict']}\n")
        L.append(f"{t['verdict_reason']}\n")
        if t["rsa_sizes"]:
            L.append("RSA key sizes observed: " + ", ".join(f"{k}: {v}" for k, v in t["rsa_sizes"].items()) + "\n")
        fs = [f for f in t["findings"] if not f.get("suppressed")]
        sup = [f for f in t["findings"] if f.get("suppressed")]
        if fs:
            L.append("| Sev | Conf | Algorithm | Usage | Owner | Context | Location | Detail |")
            L.append("|---|---|---|---|---|---|---|---|")
            for f in fs[:max_rows]:
                loc = f"{f['location']}" + (f":{f['line']}" if f.get("line") else "")
                size = f"-{f['key_size']}" if f.get("key_size") else ""
                det = f["title"] + (": " + f["detail"] if f.get("detail") else "") + \
                    (f" · `{_md_escape(f['snippet'])}`" if f.get("snippet") else "")
                tags = (["baseline"] if f.get("baselined") else []) + (["outside diff"] if f.get("in_diff") is False else []) + \
                    ([f"also: {', '.join(f['corroborated_by'])}"] if f.get("corroborated_by") else [])
                if tags:
                    det = f"[{'; '.join(tags)}] " + det
                L.append(f"| {f['severity']} | {f['confidence']} | {f['algorithm']}{size} | {f['usage']} | {f['owner']} | "
                         f"{f['context']} | `{_md_escape(loc)}` | {_md_escape(det)[:400]} |")
            if len(fs) > max_rows:
                L.append(f"\n…{len(fs) - max_rows} more in findings.json\n")
        if sup:
            L.append(f"\n**Suppressed ({len(sup)})**: left out of the verdict and the gate, with the reason given.\n")
            L.append("| Sev | Algorithm | Location | Reason |")
            L.append("|---|---|---|---|")
            for f in sup[:max_rows]:
                loc = f"{f['location']}" + (f":{f['line']}" if f.get("line") else "")
                L.append(f"| {f['severity']} | {f['algorithm']} | `{_md_escape(loc)}` | {_md_escape(f['suppressed'])[:300]} |")
        cov = t.get("coverage")
        if cov:
            L.append("\n**Coverage**: "
                     f"{cov['files_seen']} files seen; {cov['text_files_scanned']} text, {cov['binary_files_scanned']} binary, "
                     f"{cov['archive_members_scanned']} archive members, {cov['key_material_files']} key/cert files, "
                     f"{cov['dependency_manifests']} dependency manifests. Skipped: {cov['skipped_too_large_count']} too large, "
                     f"{cov['skipped_unreadable_count']} unreadable; {len(cov['unparsed_keystores'])} password-protected keystores need manual review.")
            if cov["excluded_dirs"]:
                L.append(f"Excluded directories: {', '.join(cov['excluded_dirs'][:20])}")
            for n in cov["notes"][:20]:
                L.append(f"- note: {n}")
        L.append("")

    L.append("## Blind spots: what a passing result does NOT prove\n")
    for b in meta["blind_spots"]:
        L.append(f"- {b}")
    L.append("")
    with open(path, "w") as fh:
        fh.write("\n".join(L))


def write_sarif(path: str, meta: dict, targets: List[dict]) -> None:
    rules: Dict[str, dict] = {}
    results = []
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    for t in targets:
        for f in t["findings"]:
            rules.setdefault(f["rule_id"], {"id": f["rule_id"], "name": f["rule_id"],
                                            "shortDescription": {"text": f["title"][:120]},
                                            "help": {"text": f.get("remediation") or ""}})
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["location"].split("!/")[0].split(" @ ")[0]}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            r = {
                "ruleId": f["rule_id"], "level": level[f["severity"]],
                "message": {"text": f"[{f['severity']}/{f['confidence']}] {f['title']}"
                                    f"{' (' + str(f['key_size']) + '-bit)' if f.get('key_size') else ''}. {f.get('detail', '')}"[:1000]},
                "locations": [loc],
                "properties": {"target": t["name"], "algorithm": f["algorithm"], "usage": f["usage"],
                               "context": f["context"], "owner": f["owner"], "origin": f.get("origin"),
                               **({"corroborated_by": f["corroborated_by"]} if f.get("corroborated_by") else {})},
            }
            if f.get("fingerprint"):
                r["partialFingerprints"] = {"rsa2048audit/v1": f["fingerprint"]}
            if f.get("suppressed"):
                r["suppressions"] = [{"kind": "external", "justification": f["suppressed"][:500]}]
            if (meta.get("ci_gate") or {}).get("baseline"):
                r["baselineState"] = "unchanged" if f.get("baselined") else "new"
            results.append(r)
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "rsa-2048-audit", "version": meta["tool_version"],
                                           "rules": list(rules.values())}}, "results": results}]}
    with open(path, "w") as fh:
        json.dump(sarif, fh, indent=2)


def write_cbom(path: str, meta: dict, targets: List[dict]) -> None:
    """CycloneDX 1.6 Cryptography Bill of Materials (aggregated per algorithm/size/usage)."""
    prim = {(KEY_EXCHANGE, "RSA"): "pke", (KEY_EXCHANGE, "ECC"): "key-agree", (KEY_EXCHANGE, "DH"): "key-agree",
            (KEY_EXCHANGE, "PQC"): "kem"}
    groups: Dict[tuple, dict] = {}
    for t in targets:
        for f in t["findings"]:
            if f["confidence"] == "LOW" or f["algorithm"] in ("TLS", "SYMMETRIC-WEAK") or f.get("suppressed"):
                continue
            usage = f["usage"]
            key = (f["algorithm"], f.get("key_size"), usage)
            g = groups.setdefault(key, {"occ": []})
            g["occ"].append({"location": f"{t['name']}/{f['location']}", "line": f.get("line")})
    comps = []
    for (alg, size, usage), g in sorted(groups.items(), key=lambda kv: str(kv[0])):
        name = f"{alg}{'-' + str(size) if size else ''}"
        primitive = prim.get((usage, alg)) or ("signature" if usage in (SIGNATURE, CERTIFICATE) else "other")
        comps.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto-{uuid.uuid5(uuid.NAMESPACE_URL, str((alg, size, usage)))}",
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {k: v for k, v in {
                    "primitive": primitive,
                    "parameterSetIdentifier": str(size) if size else None,
                    "nistQuantumSecurityLevel": 0 if alg in SHOR_VULNERABLE else None}.items() if v is not None},
            },
            "properties": [{"name": "rsa-2048-audit:usage", "value": usage},
                           {"name": "rsa-2048-audit:occurrences", "value": str(len(g["occ"]))}],
            "evidence": {"occurrences": [{"location": o["location"], **({"line": o["line"]} if o["line"] else {})}
                                         for o in g["occ"][:200]]},
        })
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": meta["generated"], "tools": {"components": [
               {"type": "application", "name": "rsa-2048-audit", "version": meta["tool_version"]}]}},
           "components": comps}
    with open(path, "w") as fh:
        json.dump(bom, fh, indent=2)


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
