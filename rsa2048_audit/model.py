"""Core data model: findings, severity, and the risk classification logic.

Every detection layer (source, artifacts, binaries, history, network) emits
`Finding` objects. Severity is *derived* from the algorithm family and key size,
never hand-assigned per rule, so that all layers are scored consistently.
"""
from __future__ import annotations

import dataclasses
import enum
from typing import Optional


class Severity(enum.IntEnum):
    INFO = 0       # PQC already present, or informational control points
    LOW = 1        # classical hygiene (not Shor-related) or test/doc-only hits
    MEDIUM = 2     # TLS/crypto control point that must be reconfigured
    HIGH = 3       # Shor-vulnerable public-key crypto (RSA>2048, ECC, DH, DSA)
    CRITICAL = 4   # RSA <= 2048, or RSA of unknown size (assume 2048)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


class Confidence(enum.IntEnum):
    LOW = 0      # bare mention / dependency present / binary string
    MEDIUM = 1   # strong indicator but usage not proven (e.g. config value)
    HIGH = 2     # API call, parsed key/cert, live handshake

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


# Algorithm families. Everything in SHOR_VULNERABLE is broken by a CRQC.
RSA = "RSA"
ECC = "ECC"          # ECDSA, ECDH, EdDSA, X25519/X448, secp256k1 ...
DH = "DH"            # finite-field Diffie-Hellman
DSA = "DSA"
PK_GENERIC = "PUBLIC-KEY"   # PGP, unspecified X.509 / key container
TLS = "TLS"          # protocol-level control point (cipher/group config)
PQC = "PQC"          # ML-KEM, ML-DSA, SLH-DSA, hybrids ... (good)
SYMMETRIC = "SYMMETRIC-WEAK"  # DES/RC4/MD5/SHA-1/AES-128 (Grover / classical)

SHOR_VULNERABLE = {RSA, ECC, DH, DSA, PK_GENERIC}

# Usage determines urgency under "harvest-now, decrypt-later" (HNDL).
KEY_EXCHANGE = "key-exchange/encryption"   # past recorded traffic/data exposed
SIGNATURE = "signature/authentication"     # forgery from now on
KEYGEN = "key-generation"
CERTIFICATE = "certificate/PKI"
PROTOCOL = "protocol-config"
DEPENDENCY = "dependency"
UNKNOWN = "unknown"

# Who has to make the change.
OWNER_CODE = "CODE"
OWNER_CONFIG = "CONFIG"
OWNER_DEP = "DEPENDENCY"
OWNER_INFRA = "INFRA/IaC"
OWNER_ARTIFACT = "KEY/CERT MATERIAL"
OWNER_VENDOR = "VENDOR/BINARY"
OWNER_RUNTIME = "RUNTIME/ENDPOINT"

PLAUSIBLE_KEY_SIZES = {512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384}


@dataclasses.dataclass
class Finding:
    rule_id: str
    title: str
    layer: str                  # source | dependency | artifact | binary | history | network
    algorithm: str              # one of the families above
    usage: str
    owner: str
    confidence: Confidence
    location: str               # file path (relative to target) or host:port
    line: Optional[int] = None
    key_size: Optional[int] = None
    detail: str = ""            # human-readable specifics (curve, sigalg, expiry...)
    snippet: str = ""           # redacted single-line excerpt
    context: str = "production"  # production | test | docs | third-party | history
    severity: Severity = Severity.INFO
    remediation: str = ""
    # v1.12: CI-gate and import bookkeeping (never change detection; see policy.py / imports.py)
    origin: str = "rsa-2048-audit"       # tool that reported it (imports: cbom:<tool> / sarif:<tool>)
    corroborated_by: list = dataclasses.field(default_factory=list)  # other tools that reported the same site
    fingerprint: str = ""                # line-independent id used by baselines and suppressions
    suppressed: str = ""                 # reason, when a suppression file entry or inline comment applies
    baselined: bool = False              # present in --baseline: reported, but does not fail the gate
    in_diff: Optional[bool] = None       # --changed-since: True/False; None when diff mode is off

    def finalize(self) -> "Finding":
        self.severity = classify(self.algorithm, self.key_size, self.context)
        if self.algorithm == PK_GENERIC and self.severity == Severity.HIGH and (
                self.layer in ("artifact", "history") or self.rule_id == "PK-UNRESOLVED"):
            # Key material whose algorithm could not be determined (password-protected keystore, unparsable
            # blob): same over-report policy as RSA of unknown size -> assume RSA-2048.
            self.severity = Severity.CRITICAL
            self.detail += (" | Algorithm undetermined: treated as RSA-2048 (over-report policy) until inspected."
                            if "treated as RSA-2048" not in self.detail else "")
        if not self.remediation:
            self.remediation = remediation_for(self.algorithm, self.usage)
        return self

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.name
        d["confidence"] = self.confidence.name
        return d


def classify(algorithm: str, key_size: Optional[int], context: str) -> Severity:
    if algorithm == PQC:
        return Severity.INFO
    if algorithm == SYMMETRIC:
        return Severity.LOW
    if algorithm == TLS:
        return Severity.MEDIUM
    if algorithm == RSA:
        # Unknown size => assume 2048: it is the default in almost every library
        # and tool (OpenSSL, JCA, .NET, Go examples, ssh-keygen < 9, cert-manager).
        if key_size is None or key_size <= 2048:
            return Severity.CRITICAL
        return Severity.HIGH
    if algorithm in SHOR_VULNERABLE:
        return Severity.HIGH
    return Severity.INFO


_REMEDIATION = {
    (RSA, KEY_EXCHANGE): "Replace RSA encryption/key-transport with ML-KEM-768 (FIPS 203), ideally hybrid "
                         "(X25519+ML-KEM-768). Data already encrypted under RSA-wrapped keys must be "
                         "treated as exposed: re-encrypt and rotate the wrapped symmetric keys.",
    (RSA, SIGNATURE): "Replace RSA signatures with ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) or LMS/XMSS "
                      "(SP 800-208) for long-lived roots and firmware/code signing. Rotate the key now: "
                      "with RSA-2048 broken, anything it signs can be forged.",
    (ECC, KEY_EXCHANGE): "Move ECDH/X25519 key agreement to hybrid X25519MLKEM768 (TLS) or ML-KEM-768.",
    (ECC, SIGNATURE): "Plan ECDSA/EdDSA -> ML-DSA migration (ECC is equally broken by Shor's algorithm).",
    (DH, KEY_EXCHANGE): "Replace finite-field DH with ML-KEM-768 / hybrid X25519MLKEM768.",
    (DSA, SIGNATURE): "DSA is deprecated even classically; replace with ML-DSA-65.",
    (TLS, PROTOCOL): "Enable hybrid PQ key exchange here (e.g. groups X25519MLKEM768:X25519), require TLS 1.3, "
                     "and remove static-RSA key exchange (TLS_RSA_*, kRSA) cipher suites.",
    (PQC, None): "Post-quantum primitive already present. Verify it is actually on the live path and uses "
                 "NIST-final parameters (ML-KEM/ML-DSA/SLH-DSA, not pre-standard Kyber/Dilithium drafts).",
    (SYMMETRIC, None): "Not Shor-related. Use AES-256 / SHA-256+ ; remove DES/3DES/RC4/MD5/SHA-1.",
}


def remediation_for(algorithm: str, usage: str) -> str:
    for key in ((algorithm, usage), (algorithm, None)):
        if key in _REMEDIATION:
            return _REMEDIATION[key]
    if algorithm == RSA:
        return ("Replace RSA: ML-KEM-768 for encryption/key transport, ML-DSA-65 for signatures. "
                "Until then rotate keys and, as a stopgap only, raise to >=3072 bits.")
    if algorithm in (ECC, DH, DSA, PK_GENERIC):
        return ("Quantum-vulnerable public-key crypto: identify whether this is key exchange "
                "(-> ML-KEM) or signatures (-> ML-DSA / SLH-DSA) and schedule migration.")
    return ""
