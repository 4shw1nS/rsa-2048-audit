"""Import other tools' results into the same findings and verdict (v1.12).

- **CycloneDX CBOM** (1.4-1.6; e.g. CBOMkit / sonar-cryptography): every `cryptographic-asset` with evidence
  occurrences. Algorithms, certificates and key material (resolved to their algorithm through `algorithmRef`
  or the `dependencies` graph) become findings. Hashes, symmetric ciphers and the like are skipped.
- **SARIF 2.1.0** (e.g. Semgrep, CodeQL, or any SAST tool): every result whose rule or message names a
  quantum-vulnerable public-key family (or a post-quantum one). Results that name no family are skipped and
  counted, because SARIF has no algorithm field.

Imported findings get the normal severity, context and owner logic. When an imported finding lands on a site
rsa-2048-audit already reported (same file, same family, within 3 lines), it is not duplicated: the existing
finding records the other tool in `corroborated_by`, a LOW mention is promoted to the imported confidence, and
an unresolved `PUBLIC-KEY` finding takes the more specific family and key size.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
from typing import Dict, List, Optional, Tuple

from .model import (Finding, Confidence, RSA, ECC, DH, DSA, PQC, PK_GENERIC, KEY_EXCHANGE, SIGNATURE, KEYGEN,
                    CERTIFICATE, UNKNOWN, OWNER_CODE, OWNER_ARTIFACT, PLAUSIBLE_KEY_SIZES, SHOR_VULNERABLE)
from .scanner import file_context

# Family from free text. Order matters: PQC before DSA (ML-DSA), ECC before DSA/DH (ECDSA, ECDH).
_PQC = re.compile(r'ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|Kyber|Dilithium|SPHINCS|Falcon\b|XMSS|\bLMS\b|HSS/LMS', re.I)
_ECC_STRICT = re.compile(r'ECDSA|ECDH|EdDSA|Ed25519|Ed448|X25519|X448|secp\d|sect\d|prime\d{3}v\d|P-?(?:256|384|521)\b'
                         r'|brainpool|curve25519|elliptic|\bEC(?:DH|DSA|IES|MQV)?\b(?=[\s_-]*(?:key|curve|signature|keypair|private|public|$))', re.I)
_ECC_NAME = re.compile(r'^EC\b|^EC-|' + _ECC_STRICT.pattern, re.I)
_RSA = re.compile(r'\bRSA|RSASSA|RSAES|_RSA_|with ?RSA', re.I)
_DSA = re.compile(r'(?<![A-Z-])DSA\b|\bDSS\b', re.I)
_DH = re.compile(r'\b(?:FF)?DHE?\b(?!-?ec)|Diffie[- ]?Hellman|\bffdhe\d+|\bX9\.42', re.I)
_OIDS = [(re.compile(r'^1\.2\.840\.113549\.1\.1\.'), RSA), (re.compile(r'^1\.2\.840\.10045\.'), ECC),
         (re.compile(r'^1\.3\.101\.11[0-3]$'), ECC), (re.compile(r'^1\.2\.840\.10040\.4\.'), DSA),
         (re.compile(r'^1\.2\.840\.10046\.'), DH), (re.compile(r'^2\.16\.840\.1\.101\.3\.4\.(?:3\.(?:1[7-9]|2\d|3[01])|4\.)'), PQC)]


def family_of(text: str, oid: str = "", strict: bool = False) -> Optional[str]:
    for rx, fam in _OIDS:
        if oid and rx.search(oid):
            return fam
    if _PQC.search(text):
        return PQC
    if (_ECC_STRICT if strict else _ECC_NAME).search(text):
        return ECC
    if _RSA.search(text):
        return RSA
    if _DSA.search(text):
        return DSA
    if _DH.search(text):
        return DH
    return None


def _size(*candidates) -> Optional[int]:
    for c in candidates:
        for m in re.finditer(r'(?<![\d.])(\d{3,5})(?![\d.])', str(c or "")):
            n = int(m.group(1))
            if n in PLAUSIBLE_KEY_SIZES:
                return n
    return None


def _sarif_size(text: str) -> Optional[int]:
    """Only sizes stated as such ('RSA-2048', '2048-bit', 'key size 2048'), never a stray number like CWE-1024."""
    m = re.search(r'(?:RSA|DSA|DH)[\s_-]?(\d{3,5})\b|\b(\d{3,5})[\s-]?bits?\b|key[\s_-]?(?:size|length)\D{0,12}(\d{3,5})\b',
                  text, re.I)
    n = int(next(g for g in m.groups() if g)) if m else None
    return n if n in PLAUSIBLE_KEY_SIZES else None


def _rel(loc: str, root: str) -> str:
    loc = urllib.parse.unquote(re.sub(r'^file://', '', loc or ""))
    if os.path.isabs(loc) and root:
        r = os.path.abspath(root)
        if loc == r or loc.startswith(r + os.sep):
            loc = os.path.relpath(loc, r)
    loc = loc.replace("\\", "/")
    while loc.startswith("./"):
        loc = loc[2:]
    if root and loc and not os.path.exists(os.path.join(root, loc)):
        # Tools often report paths from the repo root while a subdirectory was scanned (or the reverse):
        # drop leading folders until the file exists under the scanned root.
        parts = loc.split("/")
        for i in range(1, len(parts)):
            cand = "/".join(parts[i:])
            if os.path.isfile(os.path.join(root, cand)):
                return cand
    return loc


def _mk(origin: str, rule_id: str, title: str, fam: str, usage: str, conf: Confidence, rel: str, line, size,
        detail: str, owner: str = OWNER_CODE) -> Finding:
    if fam == RSA and size is not None and size < 512:
        size = None
    return Finding(rule_id=rule_id, title=title, layer="source", algorithm=fam, usage=usage, owner=owner,
                   confidence=conf, location=rel, line=int(line) if str(line or "").isdigit() else None,
                   key_size=size, detail=detail, context=file_context(rel), origin=origin).finalize()


# ------------------------------------------------------------------ CycloneDX CBOM

def _walk(components):
    for c in components or []:
        if isinstance(c, dict):
            yield c
            yield from _walk(c.get("components"))


def findings_from_cbom(doc: dict, root: str, source: str) -> Tuple[List[Finding], int]:
    """Returns (findings, skipped components)."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX document")
    tools = ((doc.get("metadata") or {}).get("tools") or {})
    tool_list = (tools.get("components") or []) + (tools.get("services") or []) if isinstance(tools, dict) else tools
    tname = next((t.get("name") for t in (tool_list or []) if isinstance(t, dict) and t.get("name")), "") or "cbom"
    if tname == "rsa-2048-audit":
        raise ValueError("this CBOM was written by rsa-2048-audit itself; nothing to import")
    origin = f"cbom:{tname}"
    comps = list(_walk(doc.get("components")))
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    deps = {d.get("ref"): d.get("dependsOn") or [] for d in doc.get("dependencies") or [] if isinstance(d, dict)}

    def algo_info(c: dict) -> Tuple[Optional[str], Optional[int], str, dict]:
        cp = c.get("cryptoProperties") or {}
        ap = cp.get("algorithmProperties") or {}
        text = " ".join(str(x) for x in (c.get("name"), ap.get("curve"), ap.get("parameterSetIdentifier")) if x)
        fam = family_of(text, str(cp.get("oid") or ""))
        size = _size(ap.get("parameterSetIdentifier"), c.get("name")) if fam in (RSA, DSA, DH) else None
        return fam, size, text, ap

    out: List[Finding] = []
    skipped = 0
    seen = set()
    for c in comps:
        if c.get("type") != "cryptographic-asset":
            continue
        cp = c.get("cryptoProperties") or {}
        at = cp.get("assetType")
        occ = ((c.get("evidence") or {}).get("occurrences")) or []
        fam = size = None
        usage, owner, label = UNKNOWN, OWNER_CODE, str(c.get("name") or "")
        if at == "algorithm":
            fam, size, label, ap = algo_info(c)
            prim = str(ap.get("primitive") or "")
            funcs = " ".join(ap.get("cryptoFunctions") or [])
            usage = (SIGNATURE if prim == "signature" or re.search(r'sign|verify', funcs) else
                     KEY_EXCHANGE if prim in ("pke", "kem", "key-agree") and not re.search(r'keygen', funcs) else
                     KEYGEN if re.search(r'keygen', funcs) else UNKNOWN)
        elif at == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties") or {}
            if str(rp.get("type")) not in ("public-key", "private-key", "key"):
                skipped += 1
                continue
            ref = rp.get("algorithmRef") or next(iter(deps.get(c.get("bom-ref")) or []), None)
            if ref in by_ref:
                fam, size, label, _ = algo_info(by_ref[ref])
                size = _size(rp.get("size")) or size
                label = f"{rp.get('type')} ({label})"
            usage = KEYGEN
        elif at == "certificate":
            cert = cp.get("certificateProperties") or {}
            ref = cert.get("signatureAlgorithmRef") or cert.get("subjectPublicKeyRef")
            if ref in by_ref:
                fam, size, label, _ = algo_info(by_ref[ref])
            usage, owner = CERTIFICATE, OWNER_ARTIFACT
        if fam is None or not (fam in SHOR_VULNERABLE or fam == PQC):
            skipped += 1
            continue
        for o in occ:
            if not isinstance(o, dict) or not o.get("location"):
                continue
            rel = _rel(str(o["location"]), root)
            k = (rel, o.get("line"), fam)
            if k in seen:
                continue
            seen.add(k)
            ctx_hint = f" · {o['additionalContext']}" if o.get("additionalContext") else ""
            out.append(_mk(origin, f"IMPORT-CBOM-{fam}", f"{label} (reported by {tname})", fam, usage, Confidence.HIGH,
                           rel, o.get("line"), size, f"Imported from {os.path.basename(source)}{ctx_hint}"[:300],
                           owner))
    return out, skipped


# ------------------------------------------------------------------ SARIF

def findings_from_sarif(doc: dict, root: str, source: str) -> Tuple[List[Finding], int]:
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ValueError("not a SARIF document")
    out: List[Finding] = []
    skipped = 0
    for run in doc["runs"]:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tname = str(driver.get("name") or "sarif")
        if tname == "rsa-2048-audit":
            raise ValueError("this SARIF was written by rsa-2048-audit itself; nothing to import")
        rules: Dict[str, dict] = {}
        for i, r in enumerate(driver.get("rules") or []):
            if isinstance(r, dict):
                rules[str(r.get("id"))] = r
                rules.setdefault(f"#{i}", r)
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            if any(s.get("status", "accepted") == "accepted" for s in res.get("suppressions") or [] if isinstance(s, dict)):
                skipped += 1
                continue
            rid = str(res.get("ruleId") or (res.get("rule") or {}).get("id") or "")
            rule = rules.get(rid) or rules.get(f"#{res.get('ruleIndex')}") or {}
            props = rule.get("properties") or {}
            text = " ".join(str(x) for x in (
                rid, rule.get("name"), (rule.get("shortDescription") or {}).get("text"),
                (rule.get("fullDescription") or {}).get("text"), (res.get("message") or {}).get("text"),
                " ".join(props.get("tags") or []) if isinstance(props.get("tags"), list) else "") if x)
            fam = family_of(text, strict=True)
            if fam is None:
                skipped += 1
                continue
            usage = (SIGNATURE if re.search(r'\bsign|verif|signature|jws|jwt', text, re.I) else
                     KEY_EXCHANGE if re.search(r'encrypt|decrypt|key.?exchange|agreement|kem\b|oaep|tls|handshake', text, re.I) else
                     KEYGEN if re.search(r'generat|keygen|keypair|key.?pair', text, re.I) else
                     CERTIFICATE if re.search(r'certificat|x\.?509', text, re.I) else UNKNOWN)
            locs = [l for l in res.get("locations") or [] if isinstance(l, dict)]
            if not locs:
                skipped += 1
                continue
            pl = locs[0].get("physicalLocation") or {}
            uri = str((pl.get("artifactLocation") or {}).get("uri") or "")
            line = (pl.get("region") or {}).get("startLine")
            msg = re.sub(r'\s+', ' ', (res.get("message") or {}).get("text") or "")[:200]
            out.append(_mk(f"sarif:{tname}", f"IMPORT-SARIF-{fam}", f"{rid or 'result'} (reported by {tname})", fam, usage,
                           Confidence.MEDIUM, _rel(uri, root), line, _sarif_size(text) if fam in (RSA, DSA, DH) else None,
                           f"Imported from {os.path.basename(source)}: {msg}"))
    return out, skipped


# ------------------------------------------------------------------ merge

def merge(own: List[Finding], imported: List[Finding]) -> Tuple[int, int]:
    """Merge imported findings into own (in place). Returns (added, corroborated)."""
    added = corroborated = 0
    idx: Dict[str, List[Finding]] = {}
    for f in own:
        idx.setdefault(f.location, []).append(f)
    for g in imported:
        same = [f for f in idx.get(g.location, [])
                if f.line and g.line and abs(f.line - g.line) <= 3
                and (f.algorithm == g.algorithm or f.algorithm == PK_GENERIC)]
        if not same:
            own.append(g)
            idx.setdefault(g.location, []).append(g)
            added += 1
            continue
        corroborated += 1
        for f in same:
            if g.origin not in f.corroborated_by and g.origin != f.origin:
                f.corroborated_by.append(g.origin)
            if f.algorithm == PK_GENERIC and g.algorithm != PK_GENERIC:
                f.algorithm, f.key_size = g.algorithm, g.key_size or f.key_size
                f.detail = f.detail.replace(" | Algorithm undetermined: treated as RSA-2048 (over-report policy) until inspected.", "")
                f.detail += f" | Family {g.algorithm} from {g.origin}."
                f.remediation = ""
                f.finalize()
            if f.confidence < g.confidence and f.confidence == Confidence.LOW:
                f.confidence = Confidence.MEDIUM if g.confidence >= Confidence.MEDIUM else f.confidence
                f.detail += f" | Promoted from LOW: usage confirmed by {g.origin}."
    return added, corroborated


def load(path: str, kind: str, root: str) -> Tuple[List[Finding], int]:
    with open(path) as fh:
        doc = json.load(fh)
    if kind == "cbom":
        return findings_from_cbom(doc, root, path)
    return findings_from_sarif(doc, root, path)
