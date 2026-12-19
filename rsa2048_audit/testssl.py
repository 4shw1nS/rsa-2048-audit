"""Import (or run) testssl.sh and turn its enumeration into findings.

testssl.sh enumerates what a TLS endpoint ACCEPTS (every cipher, group, protocol, and every certificate it
serves). Our own probe does a handful of targeted handshakes; when testssl.sh output is available it is the
more complete source, so its facts are merged into the same `endpoints` target and the same verdict.

Both output formats are accepted:
  --jsonfile          flat list of {"id", "ip": "host/addr", "port", "finding", ...}
  --jsonfile-pretty   {"scanResult": [{"targetHost", "port", "protocols": [...], "ciphers": [...], ...}]}
Tested with testssl.sh 3.2.5.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional, Tuple

from . import artifacts
from .model import (Finding, Confidence, RSA, ECC, DH, PQC, TLS, KEY_EXCHANGE, CERTIFICATE, PROTOCOL,
                    OWNER_RUNTIME)

TESTSSL = shutil.which("testssl.sh") or shutil.which("testssl")


def _items(doc) -> Iterable[Tuple[str, str, dict]]:
    """Yield (host, port, item) from either format."""
    if isinstance(doc, list):                       # --jsonfile
        for it in doc:
            if isinstance(it, dict) and "id" in it:
                host = str(it.get("ip", "")).split("/")[0]
                yield host, str(it.get("port", "")), it
        return
    for tgt in (doc or {}).get("scanResult", []):   # --jsonfile-pretty
        if not isinstance(tgt, dict):
            continue
        host, port = str(tgt.get("targetHost", "")), str(tgt.get("port", ""))
        for key, val in tgt.items():
            if isinstance(val, list):
                for it in val:
                    if isinstance(it, dict) and "id" in it:
                        yield host, port, it


def _endpoint(host: str, port: str, service: str = "") -> str:
    return f"{host}:{port}" if port else host


def findings_from_doc(doc, source: str) -> List[Finding]:
    by_ep: Dict[str, Dict[str, List[str]]] = {}
    for host, port, it in _items(doc):
        ep = _endpoint(host, port)
        by_ep.setdefault(ep, {}).setdefault(str(it["id"]), []).append(str(it.get("finding", "")))
    out: List[Finding] = []
    for ep, ids in by_ep.items():
        mk = lambda **kw: Finding(layer="network", owner=OWNER_RUNTIME, location=ep, context="production",  # noqa
                                  confidence=Confidence.HIGH, **kw).finalize()
        src = f"testssl.sh ({os.path.basename(source)})"
        # leaf certificates (one per <hostCert#N>: dual RSA+EC deployments show both)
        for k, vals in ids.items():
            if not k.startswith("cert_keySize"):
                continue
            for v in vals:
                m = re.match(r'(RSA|EC|DSA|DH|Ed25519|Ed448)\D*(\d+)', v)
                if not m:
                    continue
                fam = {"RSA": RSA, "DSA": "DSA", "DH": DH}.get(m.group(1), ECC)
                tag = re.search(r'<(hostCert#\d+)>', k)
                out.append(mk(rule_id=f"TESTSSL-CERT-{fam}", title=f"Leaf certificate {m.group(1)}-{m.group(2)}"
                              f"{' (' + tag.group(1) + ')' if tag else ''}", algorithm=fam, usage=CERTIFICATE,
                              key_size=int(m.group(2)), detail=f"{v}. Source: {src}"))
        # intermediates (RSA cross-signs / RSA issuers)
        for k, vals in ids.items():
            if not k.startswith("intermediate_cert") or "<#" not in k or not any("BEGIN CERTIFICATE" in v for v in vals):
                continue
            for v in vals:
                for label, body, _ in artifacts.pem_blocks(v):
                    for r in artifacts.analyze_pem(label, body):
                        if r["family"] in (RSA, ECC) or r.get("sig_family") == RSA:
                            out.extend(artifacts.findings_from_results([r], ep, None, "network", "production",
                                                                       rule_prefix="TESTSSL-CHAIN"))
        # key exchange
        static = sorted({v.split()[1] for k, vals in ids.items() if k.startswith("cipher_x") for v in vals
                         if len(v.split()) > 2 and v.split()[2] == "RSA"})
        if static:
            out.append(mk(rule_id="TESTSSL-KEX-STATIC-RSA", title=f"Server accepts static RSA key exchange ({len(static)} suites)",
                          algorithm=RSA, usage=KEY_EXCHANGE, detail=f"{', '.join(static[:8])}. Source: {src}"))
        kems = " ".join(ids.get("FS_KEMs", []))
        curves = " ".join(ids.get("FS_ECDHE_curves", []))
        if re.search(r'MLKEM|Kyber', kems, re.I):
            out.append(mk(rule_id="TESTSSL-KEX-PQ", title=f"Hybrid PQ key exchange supported ({kems.strip()})",
                          algorithm=PQC, usage=KEY_EXCHANGE, detail=f"Source: {src}"))
        if curves.strip():
            out.append(mk(rule_id="TESTSSL-KEX-CLASSICAL", title=f"Classical (EC)DHE groups accepted ({curves.strip()[:80]})",
                          algorithm=DH if re.search(r'ffdhe', curves) and not re.search(r'X25519|prime|secp', curves) else ECC,
                          usage=KEY_EXCHANGE,
                          detail=f"Clients without ML-KEM use these: harvest-now-decrypt-later exposed. Source: {src}"))
        legacy = [k for k in ("SSLv2", "SSLv3", "TLS1", "TLS1_1") if any(v.startswith("offered") for v in ids.get(k, []))]
        if legacy:
            out.append(mk(rule_id="TESTSSL-TLS-LEGACY", title=f"Legacy protocols offered: {', '.join(legacy)}",
                          algorithm=TLS, usage=PROTOCOL, detail=f"Source: {src}"))
    return out


def import_paths(paths: List[str]) -> Tuple[List[Finding], List[str]]:
    files: List[str] = []
    for p in paths:
        files += sorted(glob.glob(os.path.join(p, "*.json"))) if os.path.isdir(p) else [p]
    out, errors = [], []
    for f in files:
        try:
            with open(f) as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as e:
            errors.append(f"{f}: {e}")
            continue
        got, seen = [], set()
        for x in findings_from_doc(doc, f):      # one testssl run can cover several IPs of the same host
            k = (x.location, x.rule_id, x.title, x.key_size)
            if k not in seen:
                seen.add(k)
                got.append(x)
        if not got:
            errors.append(f"{f}: no testssl.sh findings recognised")
        out.extend(got)
    return out, errors


def run_testssl(targets: List[str], out_dir: str, log=print) -> List[str]:
    """Run testssl.sh (if installed) on host:port targets; returns the JSON files written."""
    if not TESTSSL:
        return []
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for t in targets:
        jf = os.path.join(out_dir, re.sub(r'[^\w.-]', '_', t) + ".testssl.json")
        if os.path.exists(jf):
            os.remove(jf)
        log(f"testssl.sh {t} (full enumeration, ~2 min) …")
        subprocess.run([TESTSSL, "--quiet", "--color", "0", "--warnings", "off", "--protocols", "--server-defaults",
                        "--fs", "--each-cipher", "--jsonfile", jf, t], capture_output=True, timeout=1800)
        if os.path.exists(jf):
            written.append(jf)
    return written
