"""Runtime layer: probe live endpoints. This is the ground truth for whatever
the static layers cannot see (load balancers, CDNs, service meshes, managed
databases, vendor appliances, platform TLS defaults).

Targets file, one per line:
    api.example.com                 -> TLS on 443
    api.example.com:8443            -> TLS
    https://api.example.com         -> TLS
    smtp://mail.example.com:587     -> STARTTLS (smtp, imap, pop3, ftp, ldap, postgres, mysql, xmpp)
    ssh://bastion.example.com:22    -> SSH host keys + negotiated KEX
    jwks+https://idp.example.com/.well-known/jwks.json -> token-signing keys of an IdP/API (OIDC, OAuth)
Only probe systems you are authorised to test.
"""
from __future__ import annotations

import base64
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional, Tuple

from . import artifacts
from .model import (
    Finding, Confidence, RSA, ECC, DH, PQC, TLS, KEY_EXCHANGE, CERTIFICATE, SIGNATURE, PROTOCOL, OWNER_RUNTIME,
)

OPENSSL = shutil.which("openssl")
SSH = shutil.which("ssh")
SSH_KEYSCAN = shutil.which("ssh-keyscan")

STARTTLS = {"smtp": 25, "submission": 587, "imap": 143, "pop3": 110, "ftp": 21, "ldap": 389,
            "postgres": 5432, "mysql": 3306, "xmpp": 5222}
TLS_DEFAULT = {"https": 443, "tls": 443, "wss": 443, "ldaps": 636, "imaps": 993, "pop3s": 995, "smtps": 465,
               "ftps": 990, "rediss": 6380, "amqps": 5671, "mqtts": 8883, "kafka": 9093, "grpcs": 443}
PQ_GROUP = "X25519MLKEM768"


def local_pq_support() -> bool:
    if not OPENSSL:
        return False
    try:
        out = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, timeout=10).stdout.decode()
        return "ML-KEM" in out or "MLKEM" in out
    except Exception:
        return False


def probe_jwks(url: str) -> List[Finding]:
    import json
    import urllib.request
    mk = lambda **kw: Finding(layer="network", owner=OWNER_RUNTIME, location=url, context="production", **kw).finalize()  # noqa
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "rsa-2048-audit"})
        with urllib.request.urlopen(req, timeout=15) as r:
            doc = json.loads(r.read(2_000_000))
    except Exception as e:
        return [mk(rule_id="NET-UNREACHABLE", title="JWKS fetch failed (coverage gap)", algorithm=TLS,
                   usage=PROTOCOL, confidence=Confidence.LOW, detail=str(e)[:200])]
    out = []
    for k in doc.get("keys", []):
        kty, alg, kid = k.get("kty"), k.get("alg", ""), k.get("kid", "")
        if kty == "RSA" and k.get("n"):
            n = base64.urlsafe_b64decode(k["n"] + "=" * (-len(k["n"]) % 4))
            bits = int.from_bytes(n, "big").bit_length()
            out.append(mk(rule_id="NET-JWKS-RSA", title=f"Token-signing key RSA-{bits} ({alg or 'alg unset'})",
                          algorithm=RSA, usage=SIGNATURE, confidence=Confidence.HIGH, key_size=bits,
                          detail=f"kid={kid}. Anyone who factors this key can mint valid tokens for every relying service."))
        elif kty in ("EC", "OKP"):
            out.append(mk(rule_id="NET-JWKS-ECC", title=f"Token-signing key {kty} {k.get('crv', '')} ({alg})",
                          algorithm=ECC, usage=SIGNATURE, confidence=Confidence.HIGH, detail=f"kid={kid}"))
        elif kty:
            out.append(mk(rule_id="NET-JWKS-OTHER", title=f"Token-signing key kty={kty} alg={alg}",
                          algorithm=PQC if re.search(r"ML-DSA|AKP", f"{kty}{alg}") else TLS, usage=SIGNATURE,
                          confidence=Confidence.MEDIUM, detail=f"kid={kid}"))
    return out


def parse_target(line: str) -> Optional[Tuple[str, str, int, Optional[str]]]:
    line = line.split("#", 1)[0].strip()
    if not line:
        return None
    if line.startswith("jwks+"):
        return "jwks", line[5:], 0, None
    scheme = "tls"
    m = re.match(r'^(\w+)://(.+)$', line)
    if m:
        scheme, line = m.group(1).lower(), m.group(2)
    line = line.split("/", 1)[0]
    if line.startswith("["):
        host, _, port = line[1:].partition("]")
        port = port.lstrip(":")
    else:
        host, _, port = line.partition(":")
    if scheme == "ssh":
        return "ssh", host, int(port or 22), None
    if scheme in STARTTLS:
        return "tls", host, int(port or STARTTLS[scheme]), ("smtp" if scheme == "submission" else scheme)
    return "tls", host, int(port or TLS_DEFAULT.get(scheme, 443)), None


def _s_client(host: str, port: int, starttls: Optional[str], groups: Optional[str],
              extra: Optional[List[str]] = None) -> Tuple[int, str]:
    args = [OPENSSL, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"]
    if starttls:
        args += ["-starttls", starttls]
    if groups:
        args += ["-groups", groups]
    args += extra or []
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=25)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 1, "timeout"


def _ok(out: str) -> bool:
    return "CONNECTED" in out and "Cipher is (NONE)" not in out and "BEGIN CERTIFICATE" in out


def _negotiated_group(out: str) -> Optional[str]:
    m = re.search(r'Negotiated TLS1\.3 group: (\S+)', out) or re.search(r'(?:Server|Peer) Temp Key: ([^,\n]+)', out)
    return m.group(1).strip() if m else None


CURVE_BITS = {"prime256v1": 256, "secp256r1": 256, "P-256": 256, "secp384r1": 384, "P-384": 384, "secp521r1": 521,
              "P-521": 521, "ED25519": 256, "Ed25519": 256, "ED448": 448, "Ed448": 448, "secp256k1": 256}
CHAIN_RE = re.compile(r'^\s*(\d+) s:(.*?)\n\s*i:(.*?)\n\s*a:PKEY: ([^,;]+),\s*(?:(\d+) \(bit\)|\(([^)]*)\));\s*sigalg:\s*(\S+)', re.M)
RSA_SIGALGS = "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512"
EC_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448"
CLASSICAL_GROUPS = "X25519:P-256:P-384:P-521:X448"


def _leaf_family(out: str) -> Optional[str]:
    m = CHAIN_RE.search(out)
    return artifacts._family_from_name(m.group(4)) if m else None


def _chain_findings(out: str, mk, loc: str, sigtype: str, tag: str = "", only_leaf: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    chain = CHAIN_RE.findall(out)
    if not chain:
        for label, body, _ in artifacts.pem_blocks(out):
            findings.extend(artifacts.findings_from_results(artifacts.analyze_pem(label, body), loc, None,
                                                           "network", "production", rule_prefix="NET-CERT"))
            if only_leaf:
                break
        return findings
    for depth, subj, _iss, alg, bits, curve, sigalg in chain[:1] if only_leaf else chain:
        fam = artifacts._family_from_name(alg)
        size = int(bits) if bits else CURVE_BITS.get((curve or "").strip())
        findings.append(mk(rule_id=f"NET-CERT-{fam}",
                           title=f"Chain[{depth}] key {alg}{'-' + bits if bits else ' ' + (curve or '')}{tag}",
                           algorithm=fam, usage=CERTIFICATE, confidence=Confidence.HIGH, key_size=size,
                           detail=f"subject={subj.strip()[:100]}; sigalg={sigalg}; peer-sig={sigtype}"))
        sfam = artifacts._family_from_name(sigalg)
        if sfam == RSA and fam != RSA:
            findings.append(mk(rule_id="NET-CERT-SIG-RSA", title=f"Chain[{depth}] signed with RSA ({sigalg}){tag}",
                               algorithm=RSA, usage=CERTIFICATE, confidence=Confidence.HIGH,
                               detail=f"subject={subj.strip()[:100]}; issuer={_iss.strip()[:100]}. Issuer key is not in the "
                                      "served chain; size assumed 2048 (many legacy RSA roots are). Clients that "
                                      "validate via this cross-sign can be fooled by a forged chain: drop the "
                                      "cross-signed certificate from the served chain once clients trust the newer root."))
    return findings


def probe_tls(host: str, port: int, starttls: Optional[str], pq_capable_client: bool,
              enumerate_accepted: bool = True) -> List[Finding]:
    loc = f"{host}:{port}" + (f" (starttls {starttls})" if starttls else "")
    mk = lambda **kw: Finding(layer="network", owner=OWNER_RUNTIME, location=loc, context="production", **kw).finalize()  # noqa
    if not OPENSSL:
        return [mk(rule_id="NET-SKIPPED", title="openssl not installed: TLS endpoint not probed", algorithm=TLS,
                   usage=PROTOCOL, confidence=Confidence.LOW)]
    rc, out = _s_client(host, port, starttls, None)
    if not _ok(out):
        return [mk(rule_id="NET-UNREACHABLE", title="TLS handshake failed / unreachable (coverage gap)", algorithm=TLS,
                   usage=PROTOCOL, confidence=Confidence.LOW, detail=out.strip().splitlines()[-1][:200] if out.strip() else "")]
    findings: List[Finding] = []
    proto = (re.search(r'Protocol\s*:\s*(\S+)', out) or [None, "?"])[1]
    cipher = (re.search(r'Cipher is (\S+)', out) or re.search(r'Cipher\s*:\s*(\S+)', out) or [None, "?"])[1]
    group = _negotiated_group(out)
    sigtype = (re.search(r'Peer signature type: (\S+)', out) or [None, ""])[1]
    static_rsa_negotiated = False
    pq_negotiated = bool(group and re.search(r'MLKEM|Kyber', group, re.I))

    # ---- key exchange (HNDL exposure)
    if pq_negotiated:
        findings.append(mk(rule_id="NET-KEX-PQ", title=f"Hybrid post-quantum key exchange negotiated ({group})",
                           algorithm=PQC, usage=KEY_EXCHANGE, confidence=Confidence.HIGH,
                           detail=f"{proto} {cipher}"))
    else:
        pq_supported = None
        if pq_capable_client and proto == "TLSv1.3":
            _, out2 = _s_client(host, port, starttls, PQ_GROUP)
            g2 = _negotiated_group(out2)
            pq_supported = bool(g2 and "MLKEM" in g2.upper())
        if group is None and not re.search(r'ECDHE|DHE|^TLS_AES|^TLS_CHACHA', cipher):
            fam, title = RSA, f"Static RSA key exchange ({cipher}): all recorded traffic decryptable"
            static_rsa_negotiated = True
        elif group and re.search(r'ffdhe|^DH', group, re.I):
            fam, title = DH, f"Classical finite-field DH key exchange ({group})"
        else:
            fam, title = ECC, f"Classical key exchange only ({group or cipher}): traffic is harvest-now-decrypt-later exposed"
        note = {True: f"Server DOES support {PQ_GROUP} when offered alone: client-side/defaults issue.",
                False: f"Server does NOT accept {PQ_GROUP}: server/LB/CDN must be upgraded.",
                None: "PQ support not tested (TLS<1.3 or local openssl lacks ML-KEM)."}[pq_supported]
        findings.append(mk(rule_id="NET-KEX-CLASSICAL", title=title, algorithm=fam, usage=KEY_EXCHANGE,
                           confidence=Confidence.HIGH, detail=f"{proto} {cipher}. {note}"))
    if proto not in ("TLSv1.3",):
        findings.append(mk(rule_id="NET-TLS-VERSION", title=f"{proto} negotiated: hybrid PQ key exchange requires TLS 1.3",
                           algorithm=TLS, usage=PROTOCOL, confidence=Confidence.HIGH, detail=cipher))

    # ---- certificate chain (authentication / forgery exposure)
    findings.extend(_chain_findings(out, mk, loc, sigtype))
    if not enumerate_accepted:
        return findings

    # ---- what the server still ACCEPTS (one default handshake only shows what a modern client gets; bug 8)
    leaf = _leaf_family(out)
    # (a) a second leaf certificate served to clients that only do RSA (or only ECDSA) signatures
    for want, sigalgs in ((RSA, RSA_SIGALGS), (ECC, EC_SIGALGS)):
        if leaf == want:
            continue
        _, o = _s_client(host, port, starttls, None, ["-sigalgs", sigalgs])
        if not _ok(o) and want == RSA:      # TLS 1.2-only servers: select the RSA certificate via the cipher suite
            _, o = _s_client(host, port, starttls, None, ["-tls1_2", "-cipher", "aRSA:@SECLEVEL=0"])
        if _ok(o) and _leaf_family(o) == want:
            findings.extend(_chain_findings(o, mk, loc, "", tag=" (alternate certificate, served to "
                                            f"{'RSA' if want == RSA else 'ECDSA'}-only clients)", only_leaf=True))
    # (b) static-RSA key exchange still accepted (TLS 1.2 fallback for old clients)
    if not static_rsa_negotiated:
        _, o = _s_client(host, port, starttls, None, ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"])
        if _ok(o):
            c = (re.search(r'Cipher is (\S+)', o) or [None, "kRSA"])[1]
            findings.append(mk(rule_id="NET-KEX-STATIC-RSA", title=f"Server still accepts static RSA key exchange ({c})",
                               algorithm=RSA, usage=KEY_EXCHANGE, confidence=Confidence.HIGH,
                               detail="Any client that negotiates this suite sends session keys under the server's RSA "
                                      "key: recorded traffic is decryptable once RSA is broken. Disable kRSA suites."))
    # (c) classical-only key exchange still accepted while PQ is offered
    if pq_negotiated:
        _, o = _s_client(host, port, starttls, CLASSICAL_GROUPS)
        g = _negotiated_group(o) if _ok(o) else None
        if g:
            findings.append(mk(rule_id="NET-KEX-CLASSICAL-FALLBACK",
                               title=f"Server also accepts classical-only key exchange ({g})",
                               algorithm=DH if re.search(r'ffdhe', g, re.I) else ECC, usage=KEY_EXCHANGE,
                               confidence=Confidence.HIGH,
                               detail="Clients without ML-KEM support fall back to this group: their traffic stays "
                                      "harvest-now-decrypt-later exposed. Track client PQ adoption before disabling."))
    # (d) protocol versions below TLS 1.2
    legacy = []
    for flag, name in (("-tls1_1", "TLSv1.1"), ("-tls1", "TLSv1.0")):
        _, o = _s_client(host, port, starttls, None, [flag, "-cipher", "DEFAULT:@SECLEVEL=0"])
        if _ok(o):
            legacy.append(name)
    if legacy:
        findings.append(mk(rule_id="NET-TLS-LEGACY", title=f"Legacy protocol versions accepted: {', '.join(legacy)}",
                           algorithm=TLS, usage=PROTOCOL, confidence=Confidence.HIGH,
                           detail="No PQ key exchange is possible below TLS 1.3; TLS < 1.2 is also classically deprecated."))
    return findings


def probe_ssh(host: str, port: int) -> List[Finding]:
    loc = f"ssh://{host}:{port}"
    mk = lambda **kw: Finding(layer="network", owner=OWNER_RUNTIME, location=loc, context="production", **kw).finalize()  # noqa
    findings: List[Finding] = []
    if SSH_KEYSCAN:
        try:
            p = subprocess.run([SSH_KEYSCAN, "-T", "8", "-p", str(port), "-t", "rsa,ecdsa,ed25519,dsa", host],
                               capture_output=True, timeout=40)
            for line in p.stdout.decode("utf-8", "replace").splitlines():
                parts = line.split()
                if len(parts) >= 3 and not line.startswith("#"):
                    fam, bits, desc = artifacts.parse_ssh_blob(base64.b64decode(parts[2]))
                    findings.append(mk(rule_id=f"NET-SSH-HOSTKEY-{fam}", title=f"SSH host key {desc}", algorithm=fam,
                                       usage=SIGNATURE, confidence=Confidence.HIGH, key_size=bits, detail=desc))
        except Exception as e:  # pragma: no cover
            findings.append(mk(rule_id="NET-UNREACHABLE", title="ssh-keyscan failed", algorithm=TLS,
                               usage=PROTOCOL, confidence=Confidence.LOW, detail=str(e)))
    if SSH:
        # No authentication is attempted: all auth methods disabled, no config, no agent, no identities.
        args = [SSH, "-v", "-F", "/dev/null", "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no",
                "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
                f"rsa-2048-audit@{host}", "true"]
        try:
            p = subprocess.run(args, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
            m = re.search(r'kex: algorithm: (\S+)', p.stderr.decode("utf-8", "replace"))
            if m:
                kex = m.group(1)
                if re.search(r'mlkem|sntrup|kyber', kex):
                    findings.append(mk(rule_id="NET-SSH-KEX-PQ", title=f"SSH hybrid PQ key exchange ({kex})",
                                       algorithm=PQC, usage=KEY_EXCHANGE, confidence=Confidence.HIGH))
                    # Does the server still accept classical-only kex? (clients without PQ fall back to it; bug 8)
                    classical = ("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
                                 "ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,"
                                 "diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256")
                    p2 = subprocess.run(args[:1] + ["-o", f"KexAlgorithms={classical}"] + args[1:],
                                        capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
                    m2 = re.search(r'kex: algorithm: (\S+)', p2.stderr.decode("utf-8", "replace"))
                    if m2:
                        k2 = m2.group(1)
                        findings.append(mk(rule_id="NET-SSH-KEX-CLASSICAL-FALLBACK",
                                           title=f"SSH server also accepts classical-only key exchange ({k2})",
                                           algorithm=DH if "diffie-hellman" in k2 else ECC, usage=KEY_EXCHANGE,
                                           confidence=Confidence.HIGH,
                                           detail="Clients without PQ kex fall back to this: their sessions stay "
                                                  "harvest-now-decrypt-later exposed."))
                else:
                    findings.append(mk(rule_id="NET-SSH-KEX-CLASSICAL", title=f"SSH classical key exchange ({kex})",
                                       algorithm=DH if "diffie-hellman" in kex else ECC, usage=KEY_EXCHANGE,
                                       confidence=Confidence.HIGH,
                                       detail="Enable mlkem768x25519-sha256 / sntrup761x25519-sha512 (OpenSSH >= 9.9 / 9.0)."))
        except Exception:
            pass
    if not findings:
        findings.append(mk(rule_id="NET-UNREACHABLE", title="SSH endpoint not probed (unreachable or tools missing)",
                           algorithm=TLS, usage=PROTOCOL, confidence=Confidence.LOW))
    return findings


def probe_all(lines: List[str], workers: int = 8) -> List[Finding]:
    targets = [t for t in (parse_target(l) for l in lines) if t]
    pq = local_pq_support()
    def run(t):
        kind, host, port, st = t
        if kind == "jwks":
            return probe_jwks(host)
        return probe_ssh(host, port) if kind == "ssh" else probe_tls(host, port, st, pq)
    out: List[Finding] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(run, targets):
            out.extend(res)
    return out
