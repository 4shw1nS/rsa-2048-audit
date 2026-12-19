"""Artifact layer: parse real key/certificate material to get the *actual*
algorithm and key size instead of guessing from text.

Handles PEM blocks embedded anywhere (source, config, YAML, env files),
DER files, PKCS#7, PKCS#12 (empty password), Java keystores (default
password), SSH public keys / known_hosts / authorized_keys, and OpenSSH
private keys (whose public part is unencrypted even when the key is).

Private key material is NEVER written to reports: only the derived public
parameters (algorithm, size, curve) are recorded.
"""
from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
from typing import Iterable, List, Optional, Tuple

from .model import (
    Finding, Confidence, RSA, ECC, DSA, DH, PQC, PK_GENERIC,
    CERTIFICATE, SIGNATURE, KEY_EXCHANGE, UNKNOWN, OWNER_ARTIFACT,
)

OPENSSL = shutil.which("openssl")
KEYTOOL = shutil.which("keytool")

PEM_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----\s*\n(.*?)-----END \1-----', re.S)
SSH_KEY_RE = re.compile(
    r'(?:^|\s)((?:ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|ssh-ed25519|ssh-ed448|sk-ecdsa-sha2-nistp256@openssh\.com|'
    r'sk-ssh-ed25519@openssh\.com|ssh-rsa-cert-v01@openssh\.com|ecdsa-sha2-nistp\d+-cert-v01@openssh\.com|'
    r'ssh-ed25519-cert-v01@openssh\.com)) +(AAAA[A-Za-z0-9+/]{20,}={0,2})')


def _run(args: List[str], data: bytes = b"", timeout: int = 15) -> Tuple[int, str]:
    try:
        p = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:  # pragma: no cover
        return 1, str(e)


# ------------------------------------------------------------------ helpers

def _family_from_name(name: str) -> str:
    n = name.lower()
    if "ml-dsa" in n or "mldsa" in n or "ml-kem" in n or "mlkem" in n or "slh-dsa" in n or "slhdsa" in n \
            or "dilithium" in n or "falcon" in n or "sphincs" in n or "xmss" in n or "lms" == n:
        return PQC
    if "rsa" in n:
        return RSA
    if ("ec" in n and "dsa" in n) or n.startswith("ec") or "ecpublickey" in n or "ed25519" in n or "ed448" in n or "x25519" in n \
            or "x448" in n or "prime" in n or "secp" in n or "brainpool" in n or "sm2" in n:
        return ECC
    if "dsa" in n:
        return DSA
    if n.startswith("dh") or "dhpublicnumber" in n or "x9.42" in n:
        return DH
    return PK_GENERIC


def describe_pkey_text(text: str) -> Tuple[str, Optional[int], str]:
    """Interpret `openssl pkey -pubin -text` / x509 key section output."""
    size_m = re.search(r'\((\d+) bit\b', text)
    size = int(size_m.group(1)) if size_m else None
    first = text.strip().splitlines()[0] if text.strip() else ""
    if re.search(r'ML-DSA|ML-KEM|SLH-DSA|MLDSA|MLKEM', text):
        m = re.search(r'(ML-DSA-\d+|ML-KEM-\d+|SLH-DSA-[\w-]+)', text)
        return PQC, None, m.group(1) if m else "post-quantum key"
    if "Modulus" in text or "modulus" in text:
        return RSA, size, f"RSA-{size}" if size else "RSA"
    m = re.search(r'ASN1 OID: (\S+)', text) or re.search(r'NIST CURVE: (\S+)', text)
    if m:
        return ECC, size, f"EC {m.group(1)}"
    for name in ("ED25519", "ED448", "X25519", "X448"):
        if name in first.upper():
            return ECC, size, name
    if re.search(r'^\s*Q:', text, re.M) and re.search(r'^\s*pub:', text, re.M):
        return DSA, size, f"DSA-{size}" if size else "DSA"
    if "DH" in first:
        return DH, size, f"DH-{size}" if size else "DH"
    return PK_GENERIC, size, first[:60]


def _cert_fields(text: str) -> dict:
    g = lambda rx: (re.search(rx, text) or [None, None])[1]  # noqa: E731
    key_section = text[text.find("Subject Public Key Info"):] if "Subject Public Key Info" in text else text
    pk_alg = g(r'Public Key Algorithm: (\S+)') or ""
    fam, size, desc = describe_pkey_text(key_section)
    if fam == PK_GENERIC:
        fam = _family_from_name(pk_alg)
    return {
        "family": fam, "size": size, "desc": desc or pk_alg,
        "sigalg": g(r'Signature Algorithm: (\S+)') or "",
        "subject": (g(r'Subject: (.*)') or "").strip()[:120],
        "not_after": (g(r'Not After\s*: (.*)') or "").strip(),
        "is_ca": "CA:TRUE" in text,
    }


# ------------------------------------------------------------------ SSH

def _ssh_string(b: bytes, off: int) -> Tuple[bytes, int]:
    n = int.from_bytes(b[off:off + 4], "big")
    return b[off + 4: off + 4 + n], off + 4 + n


def parse_ssh_blob(blob: bytes) -> Tuple[str, Optional[int], str]:
    try:
        ktype_b, off = _ssh_string(blob, 0)
        ktype = ktype_b.decode()
        if ktype.endswith("-cert-v01@openssh.com"):
            _, off = _ssh_string(blob, off)  # nonce
        if ktype.startswith("ssh-rsa"):
            _e, off = _ssh_string(blob, off)
            n, off = _ssh_string(blob, off)
            bits = int.from_bytes(n, "big").bit_length()
            return RSA, bits, f"{ktype} {bits}-bit"
        if ktype.startswith("ssh-dss"):
            p, off = _ssh_string(blob, off)
            bits = int.from_bytes(p, "big").bit_length()
            return DSA, bits, f"ssh-dss {bits}-bit"
        if "ecdsa" in ktype:
            curve, _ = _ssh_string(blob, off)
            return ECC, int(re.sub(r'\D', '', curve.decode()) or 0) or None, f"{ktype} ({curve.decode()})"
        if "ed25519" in ktype:
            return ECC, 256, ktype
        if "ed448" in ktype:
            return ECC, 456, ktype
        return PK_GENERIC, None, ktype
    except Exception:  # malformed blob
        return PK_GENERIC, None, "unparseable SSH key"


def parse_openssh_private(body_b64: str) -> Tuple[str, Optional[int], str]:
    try:
        raw = base64.b64decode("".join(body_b64.split()))
        magic = b"openssh-key-v1\x00"
        if not raw.startswith(magic):
            return PK_GENERIC, None, "OpenSSH private key (unknown format)"
        off = len(magic)
        cipher, off = _ssh_string(raw, off)
        _kdf, off = _ssh_string(raw, off)
        _kdfopts, off = _ssh_string(raw, off)
        off += 4  # nkeys
        pub, off = _ssh_string(raw, off)
        fam, bits, desc = parse_ssh_blob(pub)
        enc = "" if cipher == b"none" else " (passphrase-protected)"
        return fam, bits, f"OpenSSH private key: {desc}{enc}"
    except Exception:
        return PK_GENERIC, None, "OpenSSH private key (unparseable)"


# ------------------------------------------------------------------ PEM / DER

def analyze_pem(label: str, block: str) -> List[dict]:
    """Return a list of dicts: family,size,desc,usage,private,sig_family."""
    pem = f"-----BEGIN {label}-----\n{block}-----END {label}-----\n".encode()
    out: List[dict] = []
    is_private = "PRIVATE" in label
    if label == "OPENSSH PRIVATE KEY":
        fam, size, desc = parse_openssh_private(block)
        return [dict(family=fam, size=size, desc=desc, usage=SIGNATURE, private=True)]
    if label.startswith("PGP"):
        return [dict(family=PK_GENERIC, size=None, desc=f"OpenPGP {label.lower()} (inspect with gpg --list-packets)",
                     usage=SIGNATURE, private="PRIVATE" in label)]
    if label in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
        size = None
        if OPENSSL:
            rc, t = _run([OPENSSL, "pkeyparam", "-noout", "-text"], pem)
            m = re.search(r'\((\d+) bit\)', t)
            size = int(m.group(1)) if m else None
        return [dict(family=DH, size=size, desc=f"DH parameters {size or '?'}-bit", usage=KEY_EXCHANGE, private=False)]
    if label in ("EC PARAMETERS",):
        return [dict(family=ECC, size=None, desc="EC parameters", usage=KEY_EXCHANGE, private=False)]
    if label in ("X509 CRL",):
        return []

    if not OPENSSL:
        fam = RSA if "RSA" in label else ECC if label.startswith("EC") else DSA if "DSA" in label else PK_GENERIC
        return [dict(family=fam, size=None, desc=f"{label} (openssl unavailable; size unknown)",
                     usage=CERTIFICATE if "CERT" in label else UNKNOWN, private=is_private)]

    if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
        rc, t = _run([OPENSSL, "x509", "-noout", "-text"], pem)
        if rc == 0:
            return [_cert_result(t)]
    if label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
        rc, t = _run([OPENSSL, "req", "-noout", "-text"], pem)
        if rc == 0:
            r = _cert_result(t)
            r["desc"] = "CSR " + r["desc"]
            return [r]
    if label in ("PKCS7",):
        rc, t = _run([OPENSSL, "pkcs7", "-print_certs", "-noout", "-text"], pem)
        if rc == 0:
            return [_cert_result(c) for c in t.split("Certificate:")[1:]]
    if label == "RSA PUBLIC KEY":
        rc, t = _run([OPENSSL, "rsa", "-RSAPublicKey_in", "-noout", "-text"], pem)
        if rc == 0:
            fam, size, desc = describe_pkey_text(t)
            return [dict(family=RSA, size=size, desc=desc, usage=UNKNOWN, private=False)]
    if label == "PUBLIC KEY":
        rc, t = _run([OPENSSL, "pkey", "-pubin", "-noout", "-text"], pem)
        if rc == 0:
            fam, size, desc = describe_pkey_text(t)
            return [dict(family=fam, size=size, desc=desc, usage=UNKNOWN, private=False)]
    if is_private:
        if "ENCRYPTED" in label or "Proc-Type: 4,ENCRYPTED" in block:
            fam = RSA if "RSA" in label else ECC if label.startswith("EC") else PK_GENERIC
            return [dict(family=fam, size=None, desc=f"{label} (encrypted; algorithm/size needs passphrase)",
                         usage=UNKNOWN, private=True)]
        # Derive the PUBLIC key from the private key, then describe that. Private bytes never leave this pipe.
        rc, pub = _run([OPENSSL, "pkey", "-pubout", "-passin", "pass:"], pem)
        if rc == 0 and "BEGIN PUBLIC KEY" in pub:
            pub_pem = pub[pub.find("-----BEGIN PUBLIC KEY-----"):].encode()
            rc2, t = _run([OPENSSL, "pkey", "-pubin", "-noout", "-text"], pub_pem)
            if rc2 == 0:
                fam, size, desc = describe_pkey_text(t)
                return [dict(family=fam, size=size, desc=desc, usage=UNKNOWN, private=True)]
    fam = RSA if "RSA" in label else ECC if label.startswith("EC") else DSA if "DSA" in label else PK_GENERIC
    out.append(dict(family=fam, size=None, desc=f"{label} (could not parse)", usage=UNKNOWN, private=is_private))
    return out


def _cert_result(t: str) -> dict:
    f = _cert_fields(t)
    desc = f"{f['desc']}; sig={f['sigalg']}; subject={f['subject']}; notAfter={f['not_after']}"
    if f["is_ca"]:
        desc += "; CA certificate (root/intermediate: longest migration lead time)"
    return dict(family=f["family"], size=f["size"], desc=desc, usage=CERTIFICATE, private=False,
                sig_family=_family_from_name(f["sigalg"]) if f["sigalg"] else None, sigalg=f["sigalg"])


def analyze_der_file(path: str) -> List[dict]:
    if not OPENSSL:
        return []
    for args in (["x509", "-inform", "DER", "-noout", "-text", "-in", path],
                 ["pkcs7", "-inform", "DER", "-print_certs", "-noout", "-text", "-in", path]):
        rc, t = _run([OPENSSL] + args)
        if rc == 0 and "Public Key" in t:
            return [_cert_result(c) for c in (t.split("Certificate:")[1:] or [t])]
    rc, t = _run([OPENSSL, "pkey", "-inform", "DER", "-pubin", "-noout", "-text", "-in", path])
    if rc == 0:
        fam, size, desc = describe_pkey_text(t)
        return [dict(family=fam, size=size, desc=desc, usage=UNKNOWN, private=False)]
    rc, pub = _run([OPENSSL, "pkey", "-inform", "DER", "-pubout", "-passin", "pass:", "-in", path])
    if rc == 0 and "BEGIN PUBLIC KEY" in pub:
        rc2, t = _run([OPENSSL, "pkey", "-pubin", "-noout", "-text"], pub.encode())
        fam, size, desc = describe_pkey_text(t)
        return [dict(family=fam, size=size, desc=desc, usage=UNKNOWN, private=True)]
    return []


def analyze_keystore(path: str) -> List[dict]:
    """PKCS#12 (try empty password) and JKS/JCEKS (try well-known defaults)."""
    lower = path.lower()
    if lower.endswith((".p12", ".pfx")) and OPENSSL:
        for extra in ([], ["-legacy"]):
            rc, t = _run([OPENSSL, "pkcs12", "-in", path, "-nokeys", "-passin", "pass:"] + extra)
            if rc == 0 and "BEGIN CERTIFICATE" in t:
                res = []
                for label, body in PEM_RE.findall(t):
                    res.extend(analyze_pem(label, body))
                return res
    if KEYTOOL and lower.endswith((".jks", ".jceks", ".keystore", ".truststore", ".bks", "cacerts", ".p12", ".pfx")):
        for pw in ("changeit", "changeme", "password", ""):
            rc, t = _run([KEYTOOL, "-list", "-v", "-keystore", path, "-storepass", pw], timeout=30)
            if rc == 0:
                res = []
                for m in re.finditer(r'Subject Public Key Algorithm: (\d+)-bit (\w+) key|Subject Public Key Algorithm: (\S+)', t):
                    if m.group(2):
                        res.append(dict(family=_family_from_name(m.group(2)), size=int(m.group(1)),
                                        desc=f"keystore entry: {m.group(2)}-{m.group(1)}", usage=CERTIFICATE, private=False))
                    else:
                        res.append(dict(family=_family_from_name(m.group(3)), size=None,
                                        desc=f"keystore entry: {m.group(3)}", usage=CERTIFICATE, private=False))
                return res
    return [dict(family=PK_GENERIC, size=None, usage=UNKNOWN, private=True,
                 desc="password-protected key store: inspect manually (keytool -list -v / openssl pkcs12 -info)")]


PEM_LOOSE_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----(.{16,65536}?)-----END \1-----', re.S)


def _normalize_body(raw: str) -> str:
    """PEM is routinely embedded in YAML (indented), JSON/env (literal \\n),
    or source code (quoted, concatenated). Rebuild a canonical body."""
    parts = re.split(r'\\r\\n|\\n|\r?\n', raw)
    headers, b64 = [], []
    for p in parts:
        # Remove string-literal wrapping ("…" +, '…',) but never bare '+', which is valid base64.
        p = re.sub(r'["\'`]\s*[+,;]?\s*\\?$', '', p.strip())
        p = re.sub(r'^\s*\+?\s*["\'`]', '', p).strip()
        if not p:
            continue
        if ":" in p and not b64:
            headers.append(p)
        else:
            b64.append(re.sub(r'[^A-Za-z0-9+/=]', '', p))
    joined = "".join(b64)
    lines = [joined[i:i + 64] for i in range(0, len(joined), 64)]
    return "\n".join(headers + ([""] if headers else []) + lines) + "\n"


def pem_blocks(text: str) -> Iterable[Tuple[str, str, int]]:
    """Yield (label, normalized body, 1-based line number of BEGIN)."""
    for m in PEM_LOOSE_RE.finditer(text):
        yield m.group(1), _normalize_body(m.group(2)), text.count("\n", 0, m.start()) + 1


# base64 of "-----BEGIN" at the three possible alignments (k8s Secret `data:`, .env, Helm values, CI variables)
B64_PEM_RE = re.compile(r'(?:LS0tLS1CRUdJT|LS0tLUJFR0lO|tLS0tQkVHSU4)[A-Za-z0-9+/=]{60,}')
# Bare base64 DER certificates without PEM armour: SAML metadata / XML-DSig, JWK "x5c" chains
# v1.11: one quoted base64 DER blob (SPKI, PKCS#8, PKCS#1 or certificate), no PEM armour
B64_DER_STR_RE = re.compile(r'["\'`](M[A-Za-z0-9+/]{83,}={0,2})["\'`]')
BARE_CERT_RE = re.compile(r'(?:X509Certificate>|"x5c"\s*:\s*\[\s*")\s*(MII[A-Za-z0-9+/=\s]{200,}?)\s*(?:<|")')


# DER key/cert as a C/C++/Rust/Go byte-array initializer: {0x30, 0x82, ...} (firmware headers, embedded devices)
C_BYTES_RE = re.compile(r'0x30\s*,\s*0x8[12]\s*,(?:\s*0x[0-9a-fA-F]{1,2}\s*,?){100,}')
DER_LABELS = ("CERTIFICATE", "RSA PRIVATE KEY", "PRIVATE KEY", "PUBLIC KEY", "RSA PUBLIC KEY", "EC PRIVATE KEY")


def _der_as_pem(der: bytes) -> Optional[Tuple[str, str]]:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n"
    for label in DER_LABELS:       # accept only a label whose parse yields a real key size (fallbacks don't)
        if any(r.get("size") and r["family"] != PK_GENERIC for r in analyze_pem(label, body)):
            return label, body
    return None


def embedded_blocks(text: str) -> Iterable[Tuple[str, str, int, str]]:
    """Key/cert material that is NOT in PEM armour: yields (label, body, line, how)."""
    for m in B64_PEM_RE.finditer(text):
        tok = m.group(0)
        line = text.count("\n", 0, m.start()) + 1
        for skip in range(0, 4):    # the run may start mid-quantum when the encoder wrapped lines differently
            chunk = tok[skip:]
            chunk = chunk[: len(chunk) - (len(chunk) % 4)] if not chunk.endswith("=") else chunk
            try:
                dec = base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode("utf-8", "replace")
            except Exception:
                continue
            found = list(pem_blocks(dec))
            if found:
                for label, body, _ in found:
                    yield label, body, line, "base64-wrapped PEM"
                break
    if "0x30" in text:
        for m in C_BYTES_RE.finditer(text):
            try:
                der = bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{1,2})', m.group(0)))
            except ValueError:
                continue
            got = _der_as_pem(der)
            if got:
                yield got[0], got[1], text.count("\n", 0, m.start()) + 1, "DER bytes in a source-code array"
    cert_lines = set()
    for m in BARE_CERT_RE.finditer(text):
        b64 = "".join(m.group(1).split())
        body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n"
        cert_lines.add(text.count("\n", 0, m.start()) + 1)
        yield "CERTIFICATE", body, text.count("\n", 0, m.start()) + 1, "bare base64 DER certificate (no PEM armour)"
    if re.search(r'["\'`]M[A-Za-z0-9+/]{83}', text):   # v1.11: base64 DER key/cert as one quoted string constant (`const releaseKeyDER = "MIICIjAN..."`)
        for m in B64_DER_STR_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            if line in cert_lines:
                continue
            try:
                der = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
            except Exception:
                continue
            got = _der_as_pem(der)
            if got:
                yield got[0], got[1], line, "base64 DER in a string constant (no PEM armour)"


def block_hash(label: str, body: str) -> str:
    return hashlib.sha256((label + "".join(body.split())).encode()).hexdigest()[:16]


def findings_from_results(results: List[dict], location: str, line: Optional[int], layer: str,
                          context: str, rule_prefix: str = "ARTIFACT") -> List[Finding]:
    out = []
    for r in results:
        detail = r["desc"]
        if r.get("private"):
            detail += " | PRIVATE KEY STORED HERE: rotate it and move to a secret store/HSM"
        out.append(Finding(
            rule_id=f"{rule_prefix}-{r['family']}", title=f"{'Private key' if r.get('private') else 'Key/certificate'} "
            f"material: {r['family']}{'-' + str(r['size']) if r.get('size') else ''}",
            layer=layer, algorithm=r["family"], usage=r.get("usage") or UNKNOWN, owner=OWNER_ARTIFACT,
            confidence=Confidence.HIGH, location=location, line=line, key_size=r.get("size"),
            detail=detail, context=context).finalize())
        sf = r.get("sig_family")
        if sf and sf != r["family"] and sf in (RSA, ECC, DSA):
            out.append(Finding(
                rule_id=f"{rule_prefix}-SIG-{sf}", title=f"Certificate signed by issuer using {sf} ({r.get('sigalg')})",
                layer=layer, algorithm=sf, usage=CERTIFICATE, owner=OWNER_ARTIFACT, confidence=Confidence.HIGH,
                location=location, line=line, key_size=None,
                detail="Trust in this certificate depends on the issuer's key; issuer key size unknown "
                       "(assumed 2048 until the chain is checked).", context=context).finalize())
    return out
