"""Language-agnostic detection rules.

Design principle: detect *cryptographic intent* by the names that every stack is
forced to use -- API names, algorithm identifiers, OIDs, PEM armour, JOSE `alg`
values, cloud key specs, CLI flags, cipher-suite strings. These identifiers are
the same whether they appear in Java, Rust, YAML, Terraform, a shell script, or
a Dockerfile, so one rule set covers any language.

Rules are ordered most-specific first. For each line, every matching rule
reports, but the low-confidence generic "mention" rules only fire when no
specific rule matched that line (see textscan.py).
"""
from __future__ import annotations

import dataclasses
import re
from typing import Optional, Pattern

from .model import (
    RSA, ECC, DH, DSA, PK_GENERIC, TLS, PQC, SYMMETRIC,
    KEY_EXCHANGE, SIGNATURE, KEYGEN, CERTIFICATE, PROTOCOL, DEPENDENCY, UNKNOWN,
    OWNER_CODE, OWNER_CONFIG, OWNER_DEP, OWNER_INFRA, OWNER_ARTIFACT,
    Confidence,
)


@dataclasses.dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: Pattern
    algorithm: str
    usage: str
    owner: str
    confidence: Confidence
    generic: bool = False            # only fires if nothing specific matched the line
    optional_group: str = ""         # rule only active when this group is enabled
    files: Optional[Pattern] = None  # restrict to file paths matching this regex


def _r(rx: str, flags: int = 0) -> Pattern:
    return re.compile(rx, flags)


H, M, L = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW
I = re.IGNORECASE

# --------------------------------------------------------------------------- RSA
RSA_RULES = [
    Rule("RSA-KEYGEN", "RSA key generation", _r(
        r'KeyPairGenerator\.getInstance\(\s*"RSA"'                 # Java/Kotlin JCA
        r'|rsa\.generate_private_key\s*\('                         # Python cryptography
        r'|RSA\.generate\s*\(|rsa\.newkeys\s*\('                   # PyCryptodome / python-rsa
        r'|rsa\.GenerateKey\s*\(|rsa\.GenerateMultiPrimeKey'       # Go
        r'|RSA_generate_key(?:_ex)?\b|EVP_RSA_gen\b'               # OpenSSL C
        r'|EVP_PKEY_CTX_set_rsa_keygen_bits|EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_RSA'
        r'|\bRSA\.Create\s*\(|new\s+RSACryptoServiceProvider|\bRSACng\b|\bRSAOpenSsl\b'  # .NET
        r'|RsaPrivateKey::new|RsaPrivateKey::from|rsa::RsaPrivateKey'                     # Rust
        r'|OpenSSL::PKey::RSA\.(?:new|generate)'                   # Ruby
        r'|OPENSSL_KEYTYPE_RSA|phpseclib\d?\\Crypt\\RSA'           # PHP
        r'|\bopenssh_keypair\b[^\n]*\btype\s*[:=]\s*["\']?rsa\b'               # Ansible one-liner form
        r'|generateKeyPair(?:Sync)?\(\s*[\'"]rsa(?:-pss)?[\'"]'    # Node
        r'|pki\.rsa\.generateKeyPair|KEYUTIL\.generateKeypair\(\s*[\'"]RSA'  # forge / jsrsasign
        r'|name\s*:\s*[\'"](?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5)[\'"]'      # WebCrypto
        r'|kSecAttrKeyTypeRSA|KeyProperties\.KEY_ALGORITHM_RSA'    # iOS / Android
        r'|RSAKeyGenParameterSpec|RSAKeyPairGenerator|Crypt::OpenSSL::RSA|\bCrypt::PK::RSA\b'   # Java / BC / Perl
        r'|\bmbedtls_rsa_\w+\s*\(|\bMBEDTLS_PK_RSA\b|\bwc_(?:MakeRsaKey|InitRsaKey\w*|RsaPublicEncrypt|RsaPrivateDecrypt|RsaSSL_\w+|RsaFunction|RsaPSS_\w+)\s*\(|\bbr_rsa_\w+\s*\('  # mbedTLS/wolfSSL/BearSSL
        r'|^\s*(?:Sub)?[Kk]ey-Type:\s*(?:RSA|1)\s*$'                         # GPG --batch key generation
        r'|\bOpenSSL::PKey\.generate_key\(\s*["\']RSA["\']'
        r'|generate_private_key\(\s*(?:public_exponent\s*=\s*)?(?:65537|3)\b'  # pyca RSA via alias/dynamic import (e=65537 is RSA-only)
        r'|\bRSA(?:Private|Public)Numbers\s*\('),                           # pyca RSA key construction
        RSA, KEYGEN, OWNER_CODE, H),
    Rule("RSA-KEY", "RSA key import / handling", _r(
        r'KeyFactory\.getInstance\(\s*"RSA"'                                 # JCA key import
        r'|\bRSA(?:Public|Private)KeySpec\b|\bRSAPrivateCrtKey(?:Spec)?\b'
        r'|\b(?:instanceof|isinstance\([^)]*,)\s*RSA(?:Public|Private)Key\b'
        r'|:\s*RSA(?:Public|Private)Key\b|\bRSA(?:Public|Private)Key\s*\)'    # Python type hints / Java casts
        r'|\brsa\.(?:PublicKey|PrivateKey)\b'                                # Go *rsa.PrivateKey
        # v1.2 (held-out java-jwt): typed declarations, parameters, fields, generics, interfaces
        r'|\bRSA(?:Public|Private)(?:Crt)?Key\s+[a-z_]\w*\s*[=;,)]'            # RSAPublicKey publicKey = / param
        r'|\b[a-z_]\w*\s*:\s*RSA(?:Public|Private)Key\b'                      # Kotlin/TS  key: RSAPublicKey
        r'|<\s*RSA(?:Public|Private)Key\b|\bRSA(?:Public|Private)Key\s*>|\bRSAKey(?:Provider)?\b(?=\s+\w+\s*[=;,)]|\s*[{<])'
        r'|\b(?:class|interface|object|record)\s+\w*?(?:RSA|Rsa)(?:Algorithm|Signer|Verifier|KeyProvider|Key|Cipher|Encrypt\w*|Sign\w*)\b'
        r'|\bRSAParameters\b|\bRSA\s+\w+\s*=\s*RSA\.Create'                    # .NET
        r'|\bcreateRsaKey\b|\bCreateRsaKey(?:Async)?\b|\bKeyType\.RSA(?:_HSM)?\b|\bJsonWebKeyType\.Rsa\w*'  # Azure Key Vault
        r'|JOSE\.JWK\.generate_key\(\s*\{\s*:rsa'                                 # Elixir JOSE
        r'|:public_key\.generate_key\(\s*\{\s*:rsa|:crypto\.generate_key\(\s*:rsa'   # Erlang/Elixir
        # v1.3 (held-out round 2)
        r'|\b(?:class|struct|record|object|interface|trait|type)\s+\w*(?:RSA|Rsa)(?:Key|Keys|KeyPair|Algorithm|Signer|Verifier|Signature|Cipher|PublicKey|PrivateKey|PSS|OAEP|Jwk|JWK|Provider|Util|Utils|Helper)?\s*[(:{<]'   # class _JWARSA: / JWKRSA(JWK)
        r'|\bcase\s+["\']RSA(?:-HSM)?["\']\s*:|["\']RSA(?:-HSM)?["\']\.equals(?:IgnoreCase)?\(\s*[\w.]*(?:kty|[Kk]ey[Tt]ype|[Aa]lg\w*)\b|\b\w*(?:kty|[Kk]ey[Tt]ype|[Aa]lg\w*)\w*(?:\(\))?\.equals(?:IgnoreCase)?\(\s*["\']RSA(?:-HSM)?["\']|\b(?:kty|alg|algorithm|key_?type|keyType|KeyType|key_?family)\b[^=\n]{0,20}(?:===?|!==?)\s*["\']RSA(?:-HSM)?["\']|["\']RSA(?:-HSM)?["\']\s*(?:===?|!==?)\s*[^=\n]{0,20}\b(?:kty|alg|algorithm|key_?type|keyType|KeyType|key_?family)\b'  # kty dispatch
        r'|(?:^\s*|[(,<]\s*|\b(?:private|public|protected|internal|static|readonly|final|const|out|ref|in|this|params|var|let)\s+)RSA\??\s+[a-z_]\w*\s*[=;,)]|\bRSACryptoServiceProvider\s+\w+'                  # C# RSA rsa = / (RSA key)
        r'|\bx509\.(?:ParsePKCS1PrivateKey|ParsePKCS1PublicKey|MarshalPKCS1PrivateKey|MarshalPKCS1PublicKey)\b'
        r'|\b\w*RSA\w*_?(?:MIN|MAX)\w*_?(?:LENGTH|SIZE|BITS)\b|\b(?:MIN|MAX)_\w*RSA\w*\b'       # RSA_KEY_MIN_LENGTH
        # v1.4 (held-out round 3)
        r'|\bcertmagic\.RSA(?:2048|4096|8192)\b|\bx509\.(?:RSA|SHA\d+WithRSA(?:PSS)?)\b'
        r'|\b(?:EncodingKey|DecodingKey)::from_rsa_(?:pem|der|components)\b|\bRsa::(?:generate|private_key_from_pem|public_key_from_pem\w*|private_key_from_der|public_key_from_der\w*)\b'
        r'|\bRsa(?:Private|Public)Key::(?:new|from_\w+|read_\w+)\b'
        r'|2a864886f70d010101'                                                         # rsaEncryption OID as hex (DER in hex dumps)
        r'|\bIN\s+DNSKEY\s+\d+\s+3\s+(?:5|7|8|10)\b|^\s*Algorithm:\s*(?:5|7|8|10)\s*\('
        # v1.5 (held-out round 4)
        r'|\b\w*(?:Kty|KeyType|KeyPairType|KeyFamily)::(?:RSA|Rsa)\b'),                             # Rust enum-path kty
        RSA, KEYGEN, OWNER_CODE, M),
    Rule("RSA-ENCRYPT", "RSA encryption / key transport", _r(
        r'Cipher\.getInstance\(\s*"RSA'
        r'|RSA_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt)\b'
        r'|\b(?:publicEncrypt|privateDecrypt)\s*\('
        r'|rsa\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15(?:SessionKey)?)\b'
        r'|PKCS1_OAEP\.new|PKCS1_v1_5\.new|padding\.OAEP\s*\('
        r'|openssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt)'
        r'|RSAEncryptionPadding|RSA_PKCS1_OAEP_PADDING|RSA_PKCS1_PADDING|RSA_NO_PADDING'
        r'|\bOaep::new|\bPkcs1v15Encrypt\b|kSecKeyAlgorithmRSAEncryption'
        r'|[\'"]RSA-OAEP(?:-256|-384|-512)?[\'"]|[\'"]RSA1_5[\'"]'
        r'|[\'"]RSA/(?:ECB|NONE|None)/[\w-]+[\'"]'
        r'|\bRSAES_OAEP_SHA_\d+\b|\.rsaEncryption(?:OAEP|PKCS1|Raw)\w*'),                         # AWS KMS / Apple                           # JCA transformation string anywhere
        RSA, KEY_EXCHANGE, OWNER_CODE, H),
    Rule("RSA-SIGN", "RSA signature / verification", _r(
        r'Signature\.getInstance\(\s*"\w*with(?:RSA|RSAandMGF1)'
        r'|\bSHA(?:1|224|256|384|512)with(?:RSA|RSAandMGF1)\b'
        r'|rsa\.(?:SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS)\b'
        r'|\bRSA_(?:sign|verify)\b|padding\.PSS\s*\(|padding\.PKCS1v15\s*\('
        r'|\bpkcs1_15\.new|\bpss\.new\s*\(|RSASignaturePadding|RSAPKCS1Signature'
        r'|RSA_PKCS1_(?:SHA|2048)|RSA_PSS_(?:SHA|2048)'           # ring
        r'|kSecKeyAlgorithmRSASignature|\.rsaSignature(?:Message|Digest)\w+|sha\d+WithRSAEncryption|rsassa-pss|RSASSA-PSS'
        r'|\bRSASSA_(?:PSS|PKCS1_V1_5)_SHA_\d+\b'
        r'|createSign\(\s*[\'"]RSA-SHA'
        r'|xmldsig(?:-more|11)?#(?:rsa-(?:sha\d+|ripemd160|md5)|sha\d+-rsa-MGF1)|xmlenc(?:11)?#rsa-(?:oaep(?:-mgf1p)?|1_5)'),   # v1.5 XML-DSig/Enc URIs
        RSA, SIGNATURE, OWNER_CODE, H),
    Rule("RSA-JOSE", "JWT/JOSE RSA algorithm (RS*/PS*)", _r(
        r'[\'"`](?:RS|PS)(?:256|384|512)[\'"`]'
        r'|\b(?:alg|algorithm|algorithms|signing_alg|jwt_algorithm|signingAlgorithm)\b\s*[:=]\s*\[?\s*(?:RS|PS)(?:256|384|512)\b'
        r'|SignatureAlgorithm\.(?:RS|PS)(?:256|384|512)|JWSAlgorithm\.(?:RS|PS)(?:256|384|512)'
        r'|Algorithm\.RSA(?:256|384|512)|SecurityAlgorithms\.RsaSha'
        r'|(?:\b\w*(?:Algorithm|Alg|jwa|JWA|algorithms)(?:::|\.)|\balg::)(?:RS|PS)(?:256|384|512)\b'   # v1.4: Algorithm::RS256, jwa.RS256
        # v1.6: JOSE constant under any module alias (jose.RS256, josepy.PS384), Lua/table keys, anchored strings
        r'|\b[A-Za-z_]\w*\.(?:RS|PS)(?:256|384|512)\b(?!\s*[(=])|^\s*\[?["\']?(?:RS|PS)(?:256|384|512)["\']?\]?\s*=\s*function\b'
        r'|[\'"`]\^(?:RS|PS)(?:256|384|512)\$?[\'"`]', re.M),
        RSA, SIGNATURE, OWNER_CODE, H),
    Rule("RSA-CLI", "RSA key/cert created by CLI or script", _r(
        r'openssl\s+genrsa|-newkey\s+rsa\b|-newkey\s+rsa:\d+|-algorithm\s+RSA\b|rsa_keygen_bits:\d+'
        r'|ssh-keygen\b[^\n]*-t\s+rsa\b|keytool\b[^\n]*-keyalg\s+RSA\b|--rsa-key-size'
        r'|--key-type[=\s]+rsa\b|default-new-key-algo\s+["\']?rsa|gpg\b[^\n]*\brsa\d{4}'
        r'|["\']-keyalg["\']\s*,\s*["\']RSA["\']|["\']rsa(?:-enc)?-generated["\']', I),
        RSA, KEYGEN, OWNER_CONFIG, H),
    Rule("RSA-IAC", "RSA key spec in cloud/IaC/K8s", _r(
        r'\bRSA_(?:2048|3072|4096)\b'                                   # AWS KMS / ACM
        r'|\bRSA_(?:SIGN|DECRYPT)_\w*?(?:2048|3072|4096)\w*'          # GCP KMS
        r'|\brsa_bits\s*='                                             # terraform tls_private_key
        r'|\b(?:key_?algorithm|algorithm|keyAlgorithm)\s*[:=]\s*["\']?RSA["\']?\s*(?:$|[,}#])'
        r'|\bkey_?type\s*[:=]\s*["\']?RSA(?:-HSM)?["\']?'            # Azure Key Vault
        r'|"kty"\s*:\s*"RSA"|\bKeySpec\s*:\s*RSA'
        r'|^\s*(?:type|key_?type|kty|algorithm)\s*:\s*["\']?rsa(?:-hsm)?["\']?\s*(?:#.*|//.*)?$', I | re.M),   # Ansible/cert-manager YAML
        RSA, KEYGEN, OWNER_INFRA, H),
    Rule("RSA-PEM", "RSA key in PKCS#1 PEM armour", _r(
        r'-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----'),
        RSA, UNKNOWN, OWNER_ARTIFACT, H),
    Rule("RSA-SSH", "SSH RSA key / algorithm", _r(
        r'\bssh-rsa\b|\brsa-sha2-(?:256|512)\b'),
        RSA, SIGNATURE, OWNER_CONFIG, H),
    Rule("RSA-OID", "RSA object identifier / name", _r(
        r'\b1\.2\.840\.113549\.1\.1\.(?:1|4|5|7|10|11|12|13|14)\b|\brsaEncryption\b'),
        RSA, UNKNOWN, OWNER_CODE, M),
    Rule("RSA-TLS", "TLS cipher suite using RSA (kex or auth)", _r(
        r'\bTLS_RSA_WITH_\w+|\bkRSA\b|\baRSA\b|\bECDHE-RSA-[\w-]+|\bTLS_ECDHE_RSA_WITH_\w+|\bDHE-RSA-[\w-]+'
        r'|\bTLS_DHE_RSA_WITH_\w+|\bRSA_WITH_AES'),
        RSA, KEY_EXCHANGE, OWNER_CONFIG, H),
    Rule("RSA-TLS-STATIC", "Static RSA key exchange suites enabled in cipher configuration", _r(
        r'(?i:ssl_ciphers|SSLCipherSuite|CipherString|cipher_?suites?|set_ciphers|ciphers?)\s*[:=( ]\s*["\']?[^\n]*?'
        r'(?<![\w-])(?:AES(?:128|256)(?:-GCM)?-SHA(?:256|384)?|DES-CBC3-SHA|RC4-(?:SHA|MD5)|CAMELLIA(?:128|256)-SHA(?:256)?'
        r'|SEED-SHA|IDEA-CBC-SHA|TLS_RSA_WITH_\w+|kRSA|\+?RSA(?=[:\s"\']|$))(?![\w-])'),
        RSA, KEY_EXCHANGE, OWNER_CONFIG, H),
    Rule("RSA-CONST", "RSA algorithm name held in a constant", _r(
        r'\b(?:final|const|static|readonly|let|var|val)\b[^=\n;]*=\s*["\'](?:RSA|RSA/[\w/-]+|RSASSA-PSS)["\']'
        r'|^\s*[A-Z][A-Z0-9_]*\s*(?::\s*\w+\s*)?=\s*["\'](?:RSA|RSASSA-PSS)["\']\s*$', re.M),
        RSA, UNKNOWN, OWNER_CODE, M),
    Rule("RSA-MENTION", "RSA referenced (usage unconfirmed)", _r(
        r'(?<![A-Za-z0-9])(?:RSA|Rsa|rsa)(?![a-z])'),
        RSA, UNKNOWN, OWNER_CODE, L, generic=True),
]

# --------------------------------------------------------------------------- ECC
ECC_RULES = [
    Rule("ECC-KEYGEN", "Elliptic-curve key generation / use", _r(
        r'KeyPairGenerator\.getInstance\(\s*"(?:EC|ECDSA|Ed25519|Ed448|EdDSA|X25519|X448|XDH)"'
        r'|\bec\.generate_private_key\s*\(|\bec\.(?:SECP\d+[RK]1|BrainpoolP\d+R1)\b'
        r'|\b(?:ed25519|ed448|x25519|x448)\.(?:Ed25519|Ed448|X25519|X448)?(?:PrivateKey|PublicKey|GenerateKey|NewKeyFromSeed|Sign|Verify)'
        r'|\becdsa\.(?:GenerateKey|Sign|Verify|SignASN1|VerifyASN1)\b|\becdh\.(?:P256|P384|P521|X25519)\(\)'
        r'|\belliptic\.P(?:224|256|384|521)\(\)'
        r'|EC_KEY_new_by_curve_name|EC_KEY_generate_key|\bEVP_PKEY_EC\b|\bEVP_EC_gen\b|\bECDSA_(?:sign|verify|do_sign)\b'
        r'|\bEVP_PKEY_(?:ED25519|ED448|X25519|X448)\b|\bNID_(?:X9_62_prime256v1|secp\d+[rk]1)\b'
        r'|\bECDsa(?:Cng|OpenSsl)?\.Create\b|\bECDiffieHellman\w*|ECCurve\.NamedCurves'
        r'|generateKeyPair(?:Sync)?\(\s*[\'"](?:ec|ed25519|ed448|x25519|x448)[\'"]|\bcreateECDH\s*\('
        r'|kSecAttrKeyTypeECSECPrimeRandom|kSecAttrKeyTypeEC\b|KeyProperties\.KEY_ALGORITHM_EC'
        r'|\bP(?:256|384|521)\.(?:Signing|KeyAgreement)\b|\bCurve25519\.(?:Signing|KeyAgreement)\b'
        r'|ECGenParameterSpec|OpenSSL::PKey::EC\b|\bECDSA_P(?:256|384)_SHA(?:256|384)|agreement::(?:X25519|ECDH_P256|ECDH_P384)'
        r'|\b(?:p256|p384|p521|k256)::|ed25519_dalek|x25519_dalek|curve25519_dalek|\bsecp256k1\b'
        r'|name\s*:\s*[\'"](?:ECDSA|ECDH|Ed25519|X25519)[\'"]'
        r'|\bcrypto_(?:box|sign|kx|scalarmult)(?:_\w+)?\s*\(|\bsodium_crypto_(?:box|sign|kx)|\bnacl\.(?:box|sign|public)\b'
        r'|\b(?:X25519|X448|Ed25519|Ed448)(?:Private|Public)Key\b'             # pyca / JCA-style classes
        r'|\bSECP(?:192|224|256|384|521)R1\s*\(|\bSECP256K1\s*\(|\bBrainpoolP\d+R1\s*\('
        r'|\bEllipticCurve(?:Private|Public)(?:Key|Numbers)\b|\bderive_private_key\s*\('
        r'|\bmbedtls_(?:ecp|ecdsa|ecdh)_\w+\s*\(|\bMBEDTLS_(?:PK_ECKEY|PK_ECDSA|ECP_DP_\w+)\b|\bwc_(?:ecc|ed25519|ed448|curve25519|curve448)_\w+\s*\(|\bbr_ec_\w+\s*\('
        r'|^\s*(?:Sub)?[Kk]ey-Type:\s*(?:ECDSA|EDDSA|ECDH|22|19|18)\s*$|^\s*(?:Sub)?[Kk]ey-Curve:\s*\w+'),
        ECC, KEYGEN, OWNER_CODE, H),
    Rule("ECC-KEY", "EC key import / handling", _r(
        r'KeyFactory\.getInstance\(\s*"(?:EC|ECDSA|Ed25519|Ed448|EdDSA|X25519|X448|XDH)"'
        r'|\bEC(?:Public|Private)KeySpec\b|\bECParameterSpec\b|\bECNamedCurveSpec\b'
        r'|\b(?:instanceof|isinstance\([^)]*,)\s*(?:EC(?:Public|Private)Key|EllipticCurve\w+)\b'
        r'|\becdsa\.(?:PublicKey|PrivateKey)\b'
        # v1.2: typed declarations / params / generics / interfaces / classes
        r'|\bEC(?:Public|Private)Key\s+[a-z_]\w*\s*[=;,)]|\b[a-z_]\w*\s*:\s*EC(?:Public|Private)Key\b'
        r'|<\s*EC(?:Public|Private)Key\b|\bEC(?:Public|Private)Key\s*>|\bECKey\s+\w+\s*[=;,)]'
        r'|\b(?:class|interface|object|record)\s+\w*?(?:ECDSA|Ecdsa|ECDH|Ecdh|EdDSA|EdDsa|Ed25519)\w*\b'
        r'|\bECDsa\s+\w+\s*=|\bECParameters\b'                                        # .NET
        r'|\bcreateEcKey\b|\bCreateEcKey(?:Async)?\b|\bKeyType\.EC(?:_HSM)?\b|\bKeyCurveName\.P_?\d+'  # Azure
        r'|JOSE\.JWK\.generate_key\(\s*\{\s*:(?:ec|okp)'                                # Elixir JOSE
        r'|:crypto\.generate_key\(\s*:(?:ecdh|eddsa)|:public_key\.generate_key\(\s*\{\s*:namedCurve'
        r'|\bOPENSSL_KEYTYPE_EC\b'                                                     # PHP
        r'|\bopenssh_keypair\b[^\n]*\btype\s*[:=]\s*["\']?(?:ecdsa|ed25519)\b'
        # v1.3
        r'|\b(?:class|struct|record|object|interface|trait|type)\s+\w*(?:JWKEC|JWAEC|ECKey|ECDSA|Ecdsa|ECDH|Ecdh|EdDSA|EdDsa|Ed25519|Ed448|X25519|ECPublic|ECPrivate|EllipticCurve)\w*\s*[(:{<]'
        r'|\bcase\s+["\'](?:EC|EC-HSM|OKP)["\']\s*:|["\'](?:EC|EC-HSM|OKP)["\']\.equals(?:IgnoreCase)?\(\s*[\w.]*(?:kty|[Kk]ey[Tt]ype|[Aa]lg\w*)\b|\b\w*(?:kty|[Kk]ey[Tt]ype|[Aa]lg\w*)\w*(?:\(\))?\.equals(?:IgnoreCase)?\(\s*["\'](?:EC|EC-HSM|OKP)["\']|\b(?:kty|alg|algorithm|key_?type|keyType|KeyType|key_?family)\b[^=\n]{0,20}(?:===?|!==?)\s*["\'](?:EC|EC-HSM|OKP)["\']|["\'](?:EC|EC-HSM|OKP)["\']\s*(?:===?|!==?)\s*[^=\n]{0,20}\b(?:kty|alg|algorithm|key_?type|keyType|KeyType|key_?family)\b'
        r'|(?:^\s*|[(,<]\s*|\b(?:private|public|protected|internal|static|readonly|final|const|out|ref|in|this|params|var|let)\s+)(?:ECDsa|ECDiffieHellman)\??\s+[a-z_]\w*\s*[=;,)]'                            # C#
        r'|\bx509\.(?:ParseECPrivateKey|MarshalECPrivateKey)\b'
        r'|\b(?:signatureToDER|signatureFromDER|DERToJOSE|JOSEToDER|derToJose|joseToDer|decode_dss_signature|encode_dss_signature|transcodeSignatureToDER|transcodeSignatureToConcat)\b'
        # v1.4 (held-out round 3)
        r'|\bcertmagic\.(?:P256|P384|ED25519)\b|\bx509\.(?:ECDSA|Ed25519|ECDSAWithSHA\d+|PureEd25519)\b|\btls\.(?:CurveP256|CurveP384|CurveP521|X25519)\b(?!MLKEM)'
        r'|\b(?:p256|p384|p521|secp256k1|secp256r1|k256|ed25519|ed448|x25519|x448)\.(?:sign|verify|getPublicKey|getSharedSecret|utils\.randomPrivateKey|utils\.randomSecretKey|ProjectivePoint|Point|Signature|keygen)\b'
        r'|\b(?:EncodingKey|DecodingKey)::from_(?:ec|ed)_(?:pem|der|components)\b|\brcgen::(?:generate_simple_self_signed|KeyPair)\b|\bKeyPair::generate(?:_for)?\(\s*(?:&rcgen::PKCS_ECDSA\w*)?\s*\)'
        r'|2a8648ce3d0201'                                                             # id-ecPublicKey OID as hex
        r'|\bIN\s+DNSKEY\s+\d+\s+3\s+(?:13|14|15|16)\b|^\s*Algorithm:\s*(?:13|14|15|16)\s*\('
        r'|^\s*(?:PrivateKey|PublicKey|PresharedKeyX)\s*=\s*[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\s*$'      # WireGuard (X25519)
        r'|\bOpenSSL::PKey\.generate_key\(\s*["\'](?:EC|ED25519|X25519|ED448|X448)["\']'
        r'|\b(?:\w+_)?(?:proposals|ike|esp)\s*=\s*[^\n]*\b(?:ecp\d{3}(?:bp)?|curve25519|x25519|curve448)\b'   # v1.5: esp_proposals
        # v1.5 (held-out round 4)
        r'|\bpublic_key:generate_key\(\s*\{\s*namedCurve\b'                                         # Erlang
        r'|\b\w*(?:Kty|KeyType|KeyPairType|KeyFamily)::(?:EC|Ec|OKP|Okp)\b'                           # Rust enum-path kty
        r'|xmldsig(?:-more|11)?#(?:ecdsa-(?:sha\d+|ripemd160)|eddsa-ed(?:25519|448))|xmlenc11#ECDH-ES|xmldsig-more#ecdh-es'
        # v1.6: Perl CryptX / Crypt::OpenSSL EC
        r'|\bCrypt::PK::(?:ECC|Ed25519|X25519)\b|\bCrypt::OpenSSL::EC\b', re.M),
        ECC, KEYGEN, OWNER_CODE, M),
    Rule("ECC-SIGN", "ECDSA / EdDSA signature", _r(
        r'Signature\.getInstance\(\s*"(?:\w*with(?:ECDSA|PLAIN-ECDSA|CVC-ECDSA)|Ed25519|Ed448|EdDSA)"|\bSHA(?:1|224|256|384|512)withECDSA\b'
        r'|\b(?:ec\.)?ECDSA\s*\(\s*(?:self\.|hashes\.|[\w.]*hash|[A-Z])|\bECDSA_sign\b|\bECDSA_SIG_\w+|\bSignData\b[^\n]*ECDsa'
        r'|kSecKeyAlgorithmECDSASignature\w*|\.ecdsaSignature(?:Message|Digest)\w+|\bECDSA_SHA_(?:256|384|512)\b|\bcreateSign\([^)]*\)[^\n]*ec'),
        ECC, SIGNATURE, OWNER_CODE, H),
    Rule("ECC-KEX", "ECDH / X25519 key agreement", _r(
        r'KeyAgreement\.getInstance\(\s*"(?:ECDH|X25519|X448|XDH)"|\bECDH_compute_key\b|\bderiveBits\b[^\n]*ECDH'
        r'|\bexchange\(\s*ec\.ECDH\(\)|\bECDH\(\)|\.exchange\(\s*\w*(?:peer|public)\w*\s*\)'),
        ECC, KEY_EXCHANGE, OWNER_CODE, H),
    Rule("ECC-JOSE", "JWT/JOSE elliptic-curve algorithm (ES*/EdDSA/ECDH-ES)", _r(
        r'[\'"`](?:ES(?:256K?|384|512)|EdDSA|Ed25519|ECDH-ES(?:\+A(?:128|192|256)KW)?)[\'"`]'
        r'|\b(?:alg|algorithm|algorithms)\b\s*[:=]\s*\[?\s*(?:ES(?:256|384|512)|EdDSA)\b'
        r'|SignatureAlgorithm\.ES(?:256|384|512)|JWSAlgorithm\.(?:ES(?:256|384|512)|EdDSA)'
        r'|SecurityAlgorithms\.EcdsaSha'
        r'|(?:\b\w*(?:Algorithm|Alg|jwa|JWA|algorithms)(?:::|\.)|\balg::)(?:ES(?:256K?|384|512)|EdDSA)\b'   # v1.4
        r'|\b[A-Za-z_]\w*\.(?:ES(?:256K?|384|512)|EdDSA)\b(?!\s*[(=])|^\s*\[?["\']?(?:ES(?:256|384|512)|EdDSA)["\']?\]?\s*=\s*function\b'   # v1.6
        r'|[\'"`]\^(?:ES(?:256K?|384|512)|EdDSA)\$?[\'"`]', re.M),
        ECC, SIGNATURE, OWNER_CODE, H),
    Rule("ECC-CLI", "EC key created by CLI or script", _r(
        r'openssl\s+ecparam\b[^\n]*-genkey|-newkey\s+(?:ec|ed25519|ed448)\b|-algorithm\s+(?:EC|ED25519|ED448|X25519|X448)\b'
        r'|ssh-keygen\b[^\n]*-t\s+(?:ecdsa|ed25519)(?:-sk)?\b|keytool\b[^\n]*-keyalg\s+EC\b|--key-type[=\s]+ecdsa\b'
        r'|["\']-keyalg["\']\s*,\s*["\']EC["\']|["\'](?:ecdsa|eddsa|ecdh)-generated["\']', I),
        ECC, KEYGEN, OWNER_CONFIG, H),
    Rule("ECC-IAC", "EC key spec in cloud/IaC/K8s", _r(
        r'\bECC_(?:NIST_P(?:256|384|521)|SECG_P256K1)\b|\bEC_SIGN_(?:P256|P384|SECP256K1)_\w+'
        r'|\bEC_(?:prime256v1|secp384r1|secp521r1)\b'
        r'|\b(?:key_?algorithm|algorithm|keyAlgorithm)\s*[:=]\s*["\']?(?:ECDSA|Ed25519|EC)["\']?\s*(?:$|[,}#])'
        r'|\bkey_?type\s*[:=]\s*["\']?EC(?:-HSM)?["\']?\s*(?:$|[,}#])|"kty"\s*:\s*"(?:EC|OKP)"|\becdsa_curve\s*=' 
        r'|^\s*(?:type|key_?type|kty)\s*:\s*["\']?(?:ecdsa|ecc|ec-hsm|ed25519|okp)["\']?\s*(?:#.*|//.*)?$', I | re.M),
        ECC, KEYGEN, OWNER_INFRA, H),
    Rule("ECC-PEM", "EC key in PEM armour", _r(r'-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----'),
         ECC, UNKNOWN, OWNER_ARTIFACT, H),
    Rule("ECC-SSH", "SSH ECDSA/Ed25519 key or ECDH kex", _r(
        r'\becdsa-sha2-nistp(?:256|384|521)\b|\b(?:sk-)?ssh-ed25519\b|\bcurve25519-sha256\b|\becdh-sha2-nistp\d+\b'),
        ECC, SIGNATURE, OWNER_CONFIG, H),
    Rule("ECC-OID", "EC object identifier / curve name", _r(
        r'\b1\.2\.840\.10045\.(?:2\.1|4\.3\.[1-4])\b|\b1\.3\.101\.11[0-3]\b|\b1\.3\.132\.0\.(?:10|34|35)\b'
        r'|\b(?:prime256v1|secp(?:256|384|521)r1|nistp(?:256|384|521)|ecdsa-with-SHA\d+)\b'),
        ECC, UNKNOWN, OWNER_CODE, M),
    Rule("ECC-TLS", "TLS cipher suite / group using ECDHE or ECDSA", _r(
        r'\bTLS_ECDHE_\w+|\bECDHE-ECDSA-[\w-]+|\bTLS_ECDH_\w+|\bssl_ecdh_curve\b|\bCurvePreferences\b'
        r'|tls\.(?:X25519|CurveP256|CurveP384|CurveP521)\b'),
        ECC, KEY_EXCHANGE, OWNER_CONFIG, H),
    Rule("ECC-CONST", "EC algorithm name held in a constant", _r(
        r'\b(?:final|const|static|readonly|let|var|val)\b[^=\n;]*=\s*["\'](?:EC|ECDSA|ECDH|Ed25519|EdDSA|X25519)["\']', re.M),
        ECC, UNKNOWN, OWNER_CODE, M),
    Rule("ECC-MENTION", "ECDSA/ECDH/EdDSA referenced (usage unconfirmed)", _r(
        r'(?<![A-Za-z0-9])(?:ECDSA|ECDH|ECDHE|EdDSA|Ed25519|X25519|ecdsa|ecdh|ed25519|x25519)(?![a-z])'),
        ECC, UNKNOWN, OWNER_CODE, L, generic=True),
]

# --------------------------------------------------------------------- DH / DSA
DH_DSA_RULES = [
    Rule("DH-KEX", "Finite-field Diffie-Hellman", _r(
        r'KeyAgreement\.getInstance\(\s*"(?:DH|DiffieHellman)"|KeyPairGenerator\.getInstance\(\s*"(?:DH|DiffieHellman)"'
        r'|\bdh\.generate_parameters\s*\(|\bDH_(?:generate_key|generate_parameters_ex|compute_key|new)\b'
        r'|\bcreateDiffieHellman(?:Group)?\s*\(|\bgetDiffieHellman\s*\(|\bdiffie-hellman-group[\w-]*'
        r'|\bffdhe(?:2048|3072|4096|6144|8192)\b|\bssl_dhparam\b|\bdhparam\b|\bTLS_DHE_\w+|\bDHE-(?:RSA|DSS)-[\w-]+'
        r'|-----BEGIN DH PARAMETERS-----|\bEVP_PKEY_DH\b|KeyFactory\.getInstance\(\s*"(?:DH|DiffieHellman)"|\bDHParameterSpec\b'
        r'|\bOPENSSL_KEYTYPE_DH\b|:crypto\.generate_key\(\s*:dh\b'
        r'|\bpkinit_dh_min_bits\b|\b(?:\w+_)?(?:proposals|ike|esp)\s*=\s*[^\n]*\bmodp\d{3,4}\b|\bOpenSSL::PKey\.generate_(?:key|parameters)\(\s*["\']DH["\']'),   # v1.4
        DH, KEY_EXCHANGE, OWNER_CODE, H),
    Rule("DH-OPENVPN", "OpenVPN finite-field DH parameters (v1.5)", _r(r'^\s*dh\s+(?!none\b)\S+', re.M),
         DH, KEY_EXCHANGE, OWNER_CONFIG, H, files=_r(r'(?:\.ovpn$|(?:^|/)[^/]*openvpn[^/]*/.*\.conf$|(?:^|/)(?:server|client)\.conf$)', I)),
    Rule("DSA-SIGN", "DSA signatures", _r(
        r'KeyPairGenerator\.getInstance\(\s*"DSA"|\bSHA\d*withDSA\b|\bdsa\.generate_private_key\s*\('
        r'|\bDSA\.(?:generate|Create)\s*\(|\bDSA_(?:generate_key|sign|verify)\b|\bEVP_PKEY_DSA\b'
        r'|\bssh-dss\b|-----BEGIN DSA PRIVATE KEY-----|\bdsa\.GenerateKey\b|\bDSACryptoServiceProvider\b|KeyFactory\.getInstance\(\s*"DSA"'
        r'|\bOPENSSL_KEYTYPE_DSA\b|xmldsig(?:11)?#dsa-sha\d+|\bCrypt::(?:PK|OpenSSL)::DSA\b'),
        DSA, SIGNATURE, OWNER_CODE, H),
]

# ------------------------------------------------- generic public key / PKI / PGP
GENERIC_RULES = [
    Rule("PK-PEM", "Key / certificate in PEM armour (parsed in artifact layer)", _r(
        r'-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----|-----BEGIN PUBLIC KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----'
        r'|-----BEGIN CERTIFICATE(?: REQUEST)?-----|-----BEGIN NEW CERTIFICATE REQUEST-----|-----BEGIN X509 CRL-----'),
        PK_GENERIC, CERTIFICATE, OWNER_ARTIFACT, M),
    Rule("PK-PGP", "OpenPGP keys / signing", _r(
        r'-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----|-----BEGIN PGP SIGNATURE-----|\bopenpgp\b|\bgpgme\b|\bpython-gnupg\b'
        r'|\bgpg\s+--(?:sign|detach-sign|clearsign|encrypt|verify)\b', I),
        PK_GENERIC, SIGNATURE, OWNER_CODE, M),
    Rule("PK-X509", "X.509 certificate / CSR handling in code", _r(
        r'\bload_pem_x509_certificate\b|\bx509\.(?:CreateCertificate|ParseCertificate|CreateCertificateRequest)\b'
        r'|\bCertificateFactory\.getInstance\(\s*"X\.509"|\bX509Certificate2?\b|\bX509_(?:sign|verify|new)\b'
        r'|\bCertificateBuilder\s*\(|\bJcaX509v3CertificateBuilder\b|\bcrypto\.X509Certificate\b'),
        PK_GENERIC, CERTIFICATE, OWNER_CODE, M),
    Rule("PK-UNRESOLVED", "Asymmetric crypto with the algorithm chosen at runtime (unresolved)", _r(
        r'\b(?:KeyPairGenerator|KeyFactory|KeyAgreement|Signature)\.getInstance\(\s*(?!["\s])'  # non-literal JCA algorithm
        r'|Class\.forName\(\s*"java\.security\.(?:KeyPairGenerator|KeyFactory|KeyAgreement|Signature)"'
        r'|import_module\(\s*["\']cryptography\.hazmat\.primitives\.asymmetric'                # dynamic import
        r'|__import__\(\s*["\']cryptography\.hazmat\.primitives\.asymmetric'
        # v1.3: generic key loaders: asymmetric key material whose family is decided by the data
        r'|\b(?:load_pem_private_key|load_der_private_key|load_pem_public_key|load_der_public_key|load_ssh_private_key|load_ssh_public_key)\s*\('
        r'|\bx509\.(?:ParsePKCS8PrivateKey|ParsePKIXPublicKey|MarshalPKCS8PrivateKey|MarshalPKIXPublicKey)\b|\b(?:PEM_read_bio_PrivateKey|PEM_read_bio_PUBKEY|d2i_PrivateKey|d2i_PUBKEY)\b'
        r'|\bnew\s+(?:PKCS8EncodedKeySpec|X509EncodedKeySpec)\b|\bopenssl_pkey_get_(?:private|public)\s*\(|\bOpenSSL::PKey\.read\b'
        r'|\bcrypto\.create(?:Private|Public)Key\s*\(|\bImport(?:SubjectPublicKeyInfo|Pkcs8PrivateKey|FromPem|FromEncryptedPem)\s*\('
        r'|\bmbedtls_pk_(?:setup|parse_key|parse_public_key|sign|verify)\s*\('
        r'|\btls\.(?:X509KeyPair|LoadX509KeyPair)\s*\(|\bautocert\.Manager\b'
        # v1.5 (held-out round 4): JWKS-based verification, SAML signing certs, Erlang/Elixir public_key generic ops
        r'|\bcreate(?:Remote|Local)JWKSet\s*\(|\b(?:signingCert|encryptCert)\s*:\s*(?!["\'][^"\']*["\']\s*[,}])'
        r'|(?::public_key\.|\bpublic_key:)(?:sign|verify|encrypt_private|decrypt_public|encrypt_public|decrypt_private|pem_decode|pem_entry_decode|der_decode|pkix_sign|pkix_verify)\s*\('
        # v1.6 (held-out round 5): generic public-key operations whose algorithm comes from the key or the caller
        r'|\bJWS\.sign\s*\(|\.verify\(\s*key\s*=|\.sign\(\s*(?:self\.)?\w*(?:private_key|signing_key|ca_key|issuer_key|priv_key|privkey)\w*\s*,\s*(?:hashes\.|algorithm\b)'
        r'|\bEVP_PKEY_CTX_new_from_name\s*\(|\bEVP_PKEY_Q_keygen\s*\(|\bOpenSSL::PKey\.const_get\b'),
        PK_GENERIC, KEYGEN, OWNER_CODE, M),
    Rule("PK-KEYSTORE", "Key store / HSM / KMS public-key operation", _r(
        r'KeyStore\.getInstance\(\s*"(?:JKS|PKCS12|PKCS11|BKS)"|\bkms\.(?:sign|verify|decrypt|get_public_key|GetPublicKey|Sign|Decrypt)\b'
        r'|\bAsymmetricSign\b|\bAsymmetricDecrypt\b|\bCKM_(?:RSA|ECDSA|EC_KEY_PAIR_GEN)\w*|\bC_GenerateKeyPair\b'
        r'|\bSigningAlgorithmSpec\b|\bEncryptionAlgorithmSpec\b'),
        PK_GENERIC, UNKNOWN, OWNER_CODE, M),
]

# ------------------------------------------------------------- TLS control points
TLS_RULES = [
    Rule("TLS-CONFIG", "TLS protocol/cipher/group configuration point", _r(
        r'\bssl_(?:protocols|ciphers|conf_command|ecdh_curve)\b|\bSSLCipherSuite\b|\bSSLProtocol\b|\bSSLOpenSSLConfCmd\b'
        r'|\bCipherString\b|^\s*Groups\s*=|\bcurves_list\b|\bSSL_CTX_set1_(?:groups|curves)(?:_list)?\b|\bSSL_CTX_set_cipher_list\b'
        r'|\bjdk\.tls\.(?:namedGroups|disabledAlgorithms|client\.protocols)\b|\btls_(?:cipher_suites|min_version|curves)\b'
        r'|\bmin_tls_version\b|\bMinVersion\s*:\s*tls\.|\bssl_policy\b|\bSslPolicy\b|\bsecurity_policy\b|\bELBSecurityPolicy-[\w-]+'
        r'|\bminimumProtocolVersion\b|\bKexAlgorithms\b|\bHostKeyAlgorithms\b|\bPubkeyAcceptedAlgorithms\b|\bCASignatureAlgorithms\b'
        r'|\bssl_context\.set_ciphers\b|\bset_ecdh_curve\b|\bSslProtocols\.|\bTlsCipherSuite\b', re.M),
        TLS, PROTOCOL, OWNER_CONFIG, M),
]

# ------------------------------------------------------------- PQC (positive)
PQC_RULES = [
    Rule("PQC-PRESENT", "Post-quantum algorithm present", _r(
        r'\bML-?KEM(?:-?(?:512|768|1024))?\b|\bmlkem(?:512|768|1024)?\b|\bMLKEM\w*|\bX25519MLKEM768\b|\bSecP(?:256|384)r1MLKEM\d+\b'
        r'|\b[Kk]yber(?:512|768|1024)?\b|\bX25519Kyber768\w*|\bML-?DSA(?:-?(?:44|65|87))?\b|\bmldsa\d*\b'
        r'|\b[Dd]ilithium[2-5]?\b|\bSLH-?DSA\b|\bslh_dsa\b|\bSPHINCS\+?|\bsphincs\w*|\bFN-DSA\b|\bFalcon-?(?:512|1024)\b'
        r'|\bsntrup761\w*|\bmlkem768x25519-sha256\b|\bliboqs\b|\boqs-?provider\b|\boqsprovider\b|\bliboqs-\w+'
        r'|\bXMSS(?:MT)?\b|\bHSS[_/-]?LMS\b|\bpqcrypto\b|\bpost[-_ ]?quantum\b|@noble/post-quantum|\bcircl/(?:kem|sign)\b'),
        PQC, UNKNOWN, OWNER_CODE, M),
]

# ----------------------------------------------- symmetric hygiene (opt-in group)
SYMMETRIC_RULES = [
    Rule("SYM-WEAK", "Weak symmetric cipher / hash (classical or Grover)", _r(
        r'\b(?:DESede|TripleDES|3DES|DES-EDE3?|DES/(?:CBC|ECB)|RC4|ARCFOUR|Blowfish)\b|\bMD5\b|\bmd5\s*\('
        r'|\bSHA-?1\b|\bsha1\s*\(|\bAES-?128\b|\baes128\b|\bAES/ECB\b'),
        SYMMETRIC, UNKNOWN, OWNER_CODE, M, optional_group="symmetric"),
]

GENERIC_RULES.append(Rule("PK-UNRESOLVED", "lua-resty-openssl key object (algorithm from the key; unresolved)", _r(
    r'\b\w*pkey\.new\s*\((?![^)\n]*\btype\s*=)'), PK_GENERIC, KEYGEN, OWNER_CODE, M, files=_r(r'\.lua$')))    # v1.6
# v1.6: Python SigningKey / VerifyKey (PyNaCl, python-ecdsa, ed25519 packages are all elliptic-curve only)
ECC_RULES.append(Rule("ECC-PY-SIGNKEY", "EC/Ed25519 signing key object (PyNaCl / python-ecdsa)", _r(
    r'\b(?:SigningKey|VerifyKey|VerifyingKey)(?:\.(?:generate|from_string|from_pem|from_der|from_secret_exponent)\s*\(|\s*\(\s*\S)'),
    ECC, SIGNATURE, OWNER_CODE, H, files=_r(r'\.pyi?$'))),
DH_DSA_RULES[0] = dataclasses.replace(DH_DSA_RULES[0], pattern=_r(DH_DSA_RULES[0].pattern.pattern + r'|\bCrypt::(?:PK::DH|DH)\b|\bgenerate_key\(\s*[\'"](?:ike|modp)\d{3,4}[\'"]'))   # v1.6 Perl CryptX
# ------------------------------------------------------------------------ v1.7
# Upper-case EdDSA/XDH spellings in identifiers (`KeyType_ED25519`, `ED448`) count as mentions too.
_i = next(i for i, r in enumerate(ECC_RULES) if r.id == "ECC-MENTION")
ECC_RULES[_i] = dataclasses.replace(ECC_RULES[_i], pattern=_r(
    r'(?<![A-Za-z0-9])(?:ECDSA|ECDH|ECDHE|EdDSA|Ed25519|ED25519|Ed448|ED448|X25519|X448|ecdsa|ecdh|ed25519|ed448|x25519|x448)(?![a-z])'))
# Object identifiers written as integer arrays (Go asn1.ObjectIdentifier{...}, Java/C int[] / byte tables, Python tuples)
_OID_SEP = r'\s*,\s*'
RSA_RULES.append(Rule("RSA-OID", "RSA object identifier as an integer array (v1.7)", _r(
    r'\b1' + _OID_SEP + r'2' + _OID_SEP + r'840' + _OID_SEP + r'113549' + _OID_SEP + r'1' + _OID_SEP + r'1'
    + _OID_SEP + r'(?:1|4|5|7|10|11|12|13|14)\b(?!\s*,\s*\d)'), RSA, UNKNOWN, OWNER_CODE, H))
ECC_RULES.append(Rule("ECC-OID", "EC / EdDSA object identifier as an integer array (v1.7)", _r(
    r'\b1' + _OID_SEP + r'2' + _OID_SEP + r'840' + _OID_SEP + r'10045' + _OID_SEP + r'(?:2' + _OID_SEP + r'1|3' + _OID_SEP
    + r'1' + _OID_SEP + r'7|4' + _OID_SEP + r'3' + _OID_SEP + r'[1-4])\b(?!\s*,\s*\d)'
    + r'|\b1' + _OID_SEP + r'3' + _OID_SEP + r'101' + _OID_SEP + r'11[0-3]\b(?!\s*,\s*\d)'
    + r'|\b1' + _OID_SEP + r'3' + _OID_SEP + r'132' + _OID_SEP + r'0' + _OID_SEP + r'(?:10|34|35)\b(?!\s*,\s*\d)'
    + r'|\b1' + _OID_SEP + r'3' + _OID_SEP + r'6' + _OID_SEP + r'1' + _OID_SEP + r'4' + _OID_SEP + r'1' + _OID_SEP + r'11591'
    + _OID_SEP + r'15' + _OID_SEP + r'1\b'), ECC, UNKNOWN, OWNER_CODE, H))
# Go RSA-PSS salt-length constants are only meaningful for RSA-PSS signing
RSA_RULES.append(Rule("RSA-SIGN", "RSA-PSS salt-length constant (v1.7)", _r(r'\brsa\.PSSSaltLength(?:Auto|EqualsHash)\b'),
                      RSA, SIGNATURE, OWNER_CODE, H))
# Signing through an abstract signer: the key type is fixed elsewhere, so the family stays unresolved
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Signing via an abstract signer or a key held elsewhere (v1.7)", _r(
    r'(?<![\w.])(?!(?:rsa|ecdsa|ed25519|dsa)\.)[A-Za-z_]\w*(?:\.\w+)*\.Sign\(\s*(?:crypto/)?rand\.Reader\s*,'  # Go crypto.Signer (not the package funcs)
    r'|\.sign\(\s*[@\w.]+\s*,\s*OpenSSL::Digest'                       # Ruby X509::Certificate/Request#sign(key, digest)
    r'|\bParsePublicKeyPEM\s*\('),                                     # peer public key of unknown type
    PK_GENERIC, SIGNATURE, OWNER_CODE, M))
# paramiko DSA keys; Ansible community.crypto DH parameters and DSA private keys
DH_DSA_RULES.append(Rule("DSA-SIGN", "paramiko DSA key (v1.7)", _r(r'\bDSSKey\b(?:\.(?:generate|from_private_key(?:_file)?)\s*\()?'),
                         DSA, SIGNATURE, OWNER_CODE, H, files=_r(r'\.pyi?$')))
DH_DSA_RULES.append(Rule("DSA-SIGN", "DSA private key in config / IaC (v1.7)", _r(r'^\s*-?\s*(?:type|key_type|keyType)\s*:\s*["\']?DSA["\']?\s*$', re.M),
                         DSA, SIGNATURE, OWNER_CONFIG, H, files=_r(r'\.ya?ml$', I)))
DH_DSA_RULES[0] = dataclasses.replace(DH_DSA_RULES[0], pattern=_r(DH_DSA_RULES[0].pattern.pattern + r'|\bopenssl_dhparam\b'))
# ------------------------------------------------------------------------ v1.8
# JOSE algorithm names inside identifiers: Rust compact_jwt (`JwsEs256Signer::generate_es256`, `KeyUsage::JwsRs256`,
# `jws_es256_object`) and similar ES*/RS*/PS* key-object types (`Es256Signer`, `Rs256Verifier`).
_JW = r'(?:Jw[stk]|JW[STK]|jw[stk]_?)'
ECC_RULES.append(Rule("ECC-JOSE", "JWS/JWT ES*/EdDSA key object (algorithm in the identifier) (v1.8)", _r(
    r'(?<!Error::)\b\w*?' + _JW + r'(?:Es|ES|es)(?:256[Kk]?|384|512)(?!\d)\w*'
    r'|\b(?:Es|ES)(?:256|384|512)(?:Signer|Verifier|SigningKey|VerifyingKey|PrivateKey|PublicKey|KeyPair)\b'
    r'|\b(?:from|generate|new)_es(?:256|384|512)\w*\s*\('),
    ECC, SIGNATURE, OWNER_CODE, M))
RSA_RULES.append(Rule("RSA-JOSE", "JWS/JWT RS*/PS* key object (algorithm in the identifier) (v1.8)", _r(
    r'(?<!Error::)\b\w*?' + _JW + r'(?:Rs|RS|rs|Ps|PS|ps)(?:256|384|512)(?!\d)\w*'
    r'|\b(?:Rs|RS|Ps|PS)(?:256|384|512)(?:Signer|Verifier|SigningKey|VerifyingKey|PrivateKey|PublicKey|KeyPair)\b'
    r'|\b(?:from|generate|new)_(?:rs|ps)(?:256|384|512)\w*\s*\('),
    RSA, SIGNATURE, OWNER_CODE, M))
# PEM type names without the armour (C/C++ type tags and their constants), DER OIDs in byte arrays, JWK modulus,
# quoted curve names
RSA_RULES.append(Rule("RSA-KEY", "RSA PEM type name / DER OID bytes / JWK modulus (v1.8)", _r(
    r'["\']RSA (?:PRIVATE|PUBLIC) KEY["\']|\b[A-Z0-9_]*(?<![A-Z0-9])RSA_(?:PRIVATE|PUBLIC)(?:_KEY)?\b'
    r'|(?i:0x2a\s*,\s*0x86\s*,\s*0x48\s*,\s*0x86\s*,\s*0xf7\s*,\s*0x0d\s*,\s*0x01\s*,\s*0x01\s*,\s*0x0?1\b)'
    r'|["\']n["\']\s*:\s*["\'][A-Za-z0-9_-]{300,}["\']'),
    RSA, KEYGEN, OWNER_CODE, M))
ECC_RULES.append(Rule("ECC-KEY", "EC PEM type name / DER OID bytes / curve name string (v1.8)", _r(
    r'["\']EC PRIVATE KEY["\']'
    r'|(?i:0x2a\s*,\s*0x86\s*,\s*0x48\s*,\s*0xce\s*,\s*0x3d\s*,\s*0x0?2\s*,\s*0x0?1\b)'
    r'|(?i:0x06\s*,\s*0x03\s*,\s*0x2b\s*,\s*0x65\s*,\s*0x7[01]\b)'
    r'|["\'](?:SECP|secp)(?:256|384|521)[RrKk]1["\']|["\']crv["\']\s*:\s*["\'](?:P-(?:256|384|521)|secp256k1|Ed25519|X25519)["\']'),
    ECC, KEYGEN, OWNER_CODE, M))
DH_DSA_RULES.append(Rule("DSA-SIGN", "DSA PEM type name (v1.8)", _r(
    r'["\']DSA PRIVATE KEY["\']|\b[A-Z0-9_]*(?<![A-Z0-9])DSA_PRIVATE(?:_KEY)?\b'),
    DSA, SIGNATURE, OWNER_CODE, M))
# Operations whose algorithm comes from the key or the caller
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Signature check / signing / key import with the algorithm from the key (v1.8)", _r(
    r'\.CheckSignature(?:From)?\s*\('                                  # Go x509 (and look-alikes): verify with the issuer key
    r'|\bCertPath(?:Builder|Validator)\.getInstance\s*\('              # Java PKIX chain validation
    r'|\bopenssl_(?:sign|verify)\s*\('                                  # PHP
    r'|\bimport(?:JWK|SPKI|PKCS8|X509)\s*\('),                          # JS jose
    PK_GENERIC, SIGNATURE, OWNER_CODE, M))
# ------------------------------------------------------------------------ v1.9
# Lower-case key-type switch labels (`case "rsa":`, `case "ecdsa":`), as in Boulder's ceremony key config
RSA_RULES.append(Rule("RSA-KEY", "RSA key-type switch label (v1.9)", _r(r'(?i:\bcase\s+["\']rsa(?:-hsm|-pss)?["\']\s*:)'),
                      RSA, KEYGEN, OWNER_CODE, M))
ECC_RULES.append(Rule("ECC-KEY", "EC key-type switch label (v1.9)", _r(
    r'(?i:\bcase\s+["\'](?:ecdsa|ecdh|eddsa|ed25519|ed448|x25519|x448|ec-hsm)["\']\s*:)|\bcase\s+["\'](?:ec|okp)["\']\s*:'),
    ECC, KEYGEN, OWNER_CODE, M))
DH_DSA_RULES.append(Rule("DSA-SIGN", "DSA key-type switch label (v1.9)", _r(r'(?i:\bcase\s+["\']dsa["\']\s*:)'),
                         DSA, SIGNATURE, OWNER_CODE, M))
# PKCS#11 mechanisms, key types and attributes name the family (they were only PUBLIC-KEY via PK-KEYSTORE)
RSA_RULES.append(Rule("RSA-KEY", "PKCS#11 RSA mechanism / key type / attribute (v1.9)", _r(
    r'\bCK[MK]_RSA\w*|\bCKA_(?:MODULUS(?:_BITS)?|PUBLIC_EXPONENT)\b'), RSA, KEYGEN, OWNER_CODE, H))
ECC_RULES.append(Rule("ECC-KEY", "PKCS#11 EC mechanism / key type / attribute (v1.9)", _r(
    r'\bCKM_(?:EC_KEY_PAIR_GEN|ECDSA\w*|ECDH\w*|EC_EDWARDS\w*|EC_MONTGOMERY\w*|EDDSA)\b|\bCKK_(?:EC|ECDSA|EC_EDWARDS|EC_MONTGOMERY)\b'
    r'|\bCKA_EC_(?:PARAMS|POINT)\b'), ECC, KEYGEN, OWNER_CODE, H))
# JWK object literals with an unquoted `kty` key (JS/TS), e.g. `{ kty: "EC", crv: "P-256", ... }`
_NOT_DTS = _r(r'^(?!.*\.d\.[mc]?ts$)')   # v1.9: a TS declaration file's `{ kty: 'EC' }` is a type, not a key
RSA_RULES.append(Rule("RSA-IAC", "JWK object literal with kty RSA (v1.9)", _r(r'\bkty\s*:\s*["\'`]RSA["\'`]'),
                      RSA, KEYGEN, OWNER_CODE, H, files=_NOT_DTS))
ECC_RULES.append(Rule("ECC-IAC", "JWK object literal with kty EC/OKP (v1.9)", _r(r'\bkty\s*:\s*["\'`](?:EC|OKP)["\'`]'),
                      ECC, KEYGEN, OWNER_CODE, H, files=_NOT_DTS))
# Operations whose algorithm comes from the key: CRL signature checks, CMS key transport, JJWT signing/parsing,
# configured JWT algorithm lookup, Go CRL signing
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Signature check / key transport / JWT signing with the algorithm from the key (v1.9)", _r(
    r'\b\w*(?:crl|CRL|Crl)\w*\.verify\s*\('
    r'|\bJceKeyTrans(?:Enveloped|Authenticated)Recipient\b|\bJceKeyTransRecipientInfoGenerator\b|\bKeyTransRecipientInfoGenerator\b'
    r'|\.(?:setSigningKey|signWith|verifyWith)\s*\((?!\s*(?:[\w.]*(?:[Ss]ecret|[Hh]mac|HMAC|SECRET)\w*))|\.(?:parseClaimsJws|parseSignedClaims)\s*\('   # not an HMAC secret
    r'|\bSignatureAlgorithm\.forName\s*\('
    r'|\bJca(?:Simple)?SignerInfo(?:Verifier|Generator)Builder\b'   # BouncyCastle CMS/S-MIME signer (algorithm from the cert/key)
    r'|\bx509\.CreateRevocationList\b'),
    PK_GENERIC, SIGNATURE, OWNER_CODE, M))
# Certificate-typed plumbing (casts, declarations, collections, signatures) names no algorithm and performs no key
# operation: LOW (v1.9). Certificate creation/signing and parsing (`x509.ParseCertificate`, `new X509Certificate(`,
# `CertificateFactory`) stay MEDIUM in PK-X509: the audit rubric counts a certificate parse as a site.
_i = next(i for i, r in enumerate(GENERIC_RULES) if r.id == "PK-X509")
GENERIC_RULES[_i] = dataclasses.replace(GENERIC_RULES[_i], pattern=_r(
    r'\bload_pem_x509_certificate\b|\bx509\.(?:CreateCertificate|ParseCertificate|CreateCertificateRequest)\b'
    r'|\bCertificateFactory\.getInstance\(\s*"X\.509"|\bnew\s+(?:[\w.]+\.)?X509Certificate2?\s*\(|\bX509Certificate2?\.(?:Create\w*|Load\w*)\s*\('
    r'|\bX509_(?:sign|verify|new)\b|\bCertificateBuilder\s*\(|\bJcaX509v3CertificateBuilder\b|\bcrypto\.X509Certificate\b'
    r'|\b(?:create|generate|make|build)(?:X509\w*|SelfSigned\w*)Cert\w*\s*\('))        # v1.9: certificate creation helpers
GENERIC_RULES.append(Rule("PK-X509-TYPE", "X.509 certificate-typed value (no key operation) (v1.9)", _r(
    r'\bX509Certificate2?\b'), PK_GENERIC, CERTIFICATE, OWNER_CODE, L))
# Algorithm chosen at runtime: a key pair generated for a variable algorithm, a signature algorithm built from the key
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Key generation / signature algorithm chosen at runtime (v1.9)", _r(
    r'\bgenerateKeyPair\s*\(\s*(?![\'"`\s{)])[\w.]+(?:\(\))?(?:\.to(?:Upper|Lower)Case\(\))?\s*,'
    r'|(?i:["\']SHA-?\d+WITH["\'])\s*\+'), PK_GENERIC, KEYGEN, OWNER_CODE, M))
# ------------------------------------------------------------------------ v1.10 (from the round-9 gap list)
# Library helpers whose names fix the family: golang-jwt, RustCrypto `rsa` padding schemes, Botan padding strings,
# Node `dsaEncoding: 'ieee-p1363'` (ECDSA/DSA only), C X25519 (WireGuard/embedded) and WireGuard's tunnel entry point.
RSA_RULES.append(Rule("RSA-SIGN", "RSA via a family-named library helper (v1.10)", _r(
    r'\bjwt\.Parse(?:RSA)(?:Private|Public)KeyFromPEM\w*\s*\(|\bjwt\.SigningMethod(?:RS|PS)(?:256|384|512)\b'
    r'|\.GetRSA(?:Public|Private)Key\s*\(|\bPkcs1v15Sign\b|\bpss::(?:Signing|Verifying|BlindedSigning)Key\b|\bPss::new(?:_with_salt)?\b'
    r'|["\'](?:PSS|EMSA4|EMSA-PSS|PSSR|EMSA3|EMSA-PKCS1-v1_5|PKCS1v15|EME-OAEP|OAEP|EME1|EME-PKCS1-v1_5)\((?:SHA|MD5)[^"\']*\)["\']'),
    RSA, SIGNATURE, OWNER_CODE, M))
ECC_RULES.append(Rule("ECC-SIGN", "EC/EdDSA/X25519 via a family-named library helper (v1.10)", _r(
    r'\bjwt\.Parse(?:EC|Ed)(?:Private|Public)KeyFromPEM\w*\s*\(|\bjwt\.SigningMethod(?:ES(?:256|384|512)|EdDSA)\b'
    r'|\bdsaEncoding\s*:\s*["\'](?:ieee-p1363|der)["\']'
    r'|(?<!func )(?<!void )(?<!int )\bcurve25519_(?:generate_private_key|generate_public_key|derive_public_key|generate_secret|shared_secret|scalarmult\w*)\s*\('
    r'|(?<!func )(?<!void )(?<!int )\bwgTurnOn\s*\(|\.Get(?:ECDSA|EC|Ed25519|ECDH)(?:Public|Private)Key\s*\('),
    ECC, SIGNATURE, OWNER_CODE, M))
# A JCA key-factory/generator algorithm list names every family it supports: one claim per family on the line
RSA_RULES.append(Rule("RSA-KEY", "RSA in a JCA key-factory algorithm list (v1.10)", _r(
    r'(?i:key(?:factor(?:y|ies)|pairgenerators?))[^\n]*"RSA"'), RSA, KEYGEN, OWNER_CODE, M))
ECC_RULES.append(Rule("ECC-KEY", "EC in a JCA key-factory algorithm list (v1.10)", _r(
    r'(?i:key(?:factor(?:y|ies)|pairgenerators?))[^\n]*"EC"'), ECC, KEYGEN, OWNER_CODE, M))
DH_DSA_RULES.append(Rule("DSA-SIGN", "DSA in a JCA key-factory algorithm list (v1.10)", _r(
    r'(?i:key(?:factor(?:y|ies)|pairgenerators?))[^\n]*"DSA"'), DSA, SIGNATURE, OWNER_CODE, M))
# Operations whose algorithm comes from the key or the platform: Go crypto.Signer / x/crypto/ssh / piv-go,
# C# SignData/VerifyData, Node crypto.sign / Sign objects, Botan PK_* operations, Apple SecKey, Java TLS managers
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Sign/verify/key handling with the algorithm from the key or platform (v1.10)", _r(
    r'(?<![\w.])(?!(?:rsa|ecdsa|ed25519|dsa)\.)[A-Za-z_]\w*(?:\.\w+)*\.Sign\(\s*(?:[\w.()]+\s*,\s*){0,4}(?:rand|random|rng|r|rand\.Reader)\s*,\s*\w*(?:digest|Digest|hash|hashed|msg)\w*\s*,'
    r'|\bssh\.(?:NewPublicKey|ParseRawPrivateKey\w*|ParsePrivateKey\w*|NewSignerFromKey|NewSignerFromSigner|ParsePublicKey|ParseAuthorizedKey)\s*\('
    r'|\bpiv\.Verify\s*\(|\.(?:PrivateKey|GenerateKey|Attest)\(\s*\w*[Ss]lot\w*\s*,|\.GenerateKey\(\s*\w+\s*,\s*\w*[Ss]lot\w*\s*,'
    r'|\.(?:SignData|VerifyData|SignHash|VerifyHash)\s*\([^\n]*\b(?:HashAlgorithmName|HashAlgorithm|hashAlgorithm|hashAlg|SHA\d+|CryptoConfig)'   # v1.10: needs a hash argument (bitwarden `license.VerifyData(user, principal)` is not crypto)
    r'|\bcrypto\.(?:sign|verify)\s*\(|\b\w*(?:[Ss]igner|[Vv]erifier)\.(?:sign|verify)\(\s*[\w.]*(?:[Kk]ey|pem|PEM)\w*\s*[,)]'
    r'|\bBotan::PK_(?:Signer|Verifier|Encryptor_EME|Decryptor_EME|Key_Agreement)\b'
    r'|\bSecKey(?:CreateRandomKey|CreateSignature|VerifySignature|CreateEncryptedData|CreateDecryptedData|CopyKeyExchangeResult)\s*\('
    r'|\b\w*(?:KeyManagerFactory|TrustManagerFactory)\w*\.getInstance\s*\(|\.setEnabledCipherSuites\s*\('
    r'|(?<!void )\b\w*\.check(?:Client|Server)Trusted\s*\('),
    PK_GENERIC, SIGNATURE, OWNER_CODE, M))
# Generic PKIX/PKCS#8 marshalling hands key bytes on without choosing an algorithm (round-9 AUDIT_LOCK): LOW
_i = next(i for i, r in enumerate(GENERIC_RULES) if r.id == "PK-UNRESOLVED")
GENERIC_RULES[_i] = dataclasses.replace(GENERIC_RULES[_i], pattern=_r(GENERIC_RULES[_i].pattern.pattern.replace(
    r'\bx509\.(?:ParsePKCS8PrivateKey|ParsePKIXPublicKey|MarshalPKCS8PrivateKey|MarshalPKIXPublicKey)\b',
    r'\bx509\.(?:ParsePKCS8PrivateKey|ParsePKIXPublicKey)\b')))
assert "MarshalPKIXPublicKey" not in GENERIC_RULES[_i].pattern.pattern
GENERIC_RULES.append(Rule("PK-MARSHAL", "Generic PKIX/PKCS#8 key marshalling (no algorithm choice) (v1.10)", _r(
    r'\bx509\.(?:MarshalPKCS8PrivateKey|MarshalPKIXPublicKey)\b'), PK_GENERIC, UNKNOWN, OWNER_CODE, L))
# ---------------------------------------------------------------- v1.11 (held-out round-10 gaps)
# Gaps 2-4, 6: TLS contexts, X.509 parse/verify and sign/verify calls whose public-key family comes from the key or
# store (ANY): Netty/JDK TLS context setup, configured cipher suites, Rust x509-parser/rcgen, Go CRL/CA-pool parsing,
# OpenSSL X509_REQ/X509 sign+verify and EVP_PKEY operations, Crypto++ signer/verifier filters, Swift CryptoKit
# signature(for:)/isValidSignature, Python cryptography sign/verify with a hash argument.
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "TLS context / certificate / sign-verify call with the algorithm from the key or store (v1.11)", _r(
    r'\bSslContextBuilder\.for(?:Client|Server)\s*\(|\b\w*[Ss]sl\w*[Bb]uilder\w*\.(?:keyManager|trustManager|ciphers)\s*\('
    r'|\bnew\s+JdkSslContext\s*\(|\bSSLContext\.getInstance\s*\(|\.setCipherSuites\s*\('
    r'|\.parse_x509\s*\(|\bX509Certificate::from_der\s*\(|\bSubjectPublicKeyInfo::from_der\s*\(|\.verify_signature\s*\(\s*(?:None|Some)\b'
    r'|\brcgen::KeyPair::(?:try_from|from_der|from_pem|generate\w*)\s*\(|\.self_signed\s*\(\s*&|\.signed_by\s*\(\s*&'
    r'|\bx509\.Parse(?:RevocationList|CRL|DERCRL)\s*\(|\.AppendCertsFromPEM\s*\('
    r'|\bX509(?:_REQ|_CRL)?_(?:sign|verify)\s*\(|\bEVP_Digest(?:Sign|Verify)(?:Init(?:_ex)?)?\s*\(|\bEVP_PKEY_(?:sign|verify|encrypt|decrypt|derive)(?:_init)?\s*\('
    r'|\bCryptoPP::(?:SignerFilter|SignatureVerificationFilter|PK_EncryptorFilter|PK_DecryptorFilter)\b'
    r'|\.signature\s*\(\s*for\s*:|\.isValidSignature\s*\(\s*\w+\s*,\s*for\s*:'
    r'|\b\w*(?:key|Key|signer)\.(?:sign|verify)\s*\([^)\n]*\bhashes\.\w+\s*\('),
    PK_GENERIC, SIGNATURE, OWNER_CODE, M))
# Gap 4 / 7: X25519 and Ed25519 through NaCl/libsodium names, crypto/ecdh curves, and wrapper methods named for them
ECC_RULES.append(Rule("ECC-SIGN", "X25519/Ed25519 via NaCl box, crypto/ecdh or a libsodium-named wrapper (v1.11)", _r(
    r'\bbox\.(?:SealAnonymous|OpenAnonymous|GenerateKey|Precompute)\s*\(|\bcurve25519\.(?:ScalarBaseMult|ScalarMult|X25519)\s*\('
    r'|\becdh\.(?:X25519|P256|P384|P521)\s*\(\s*\)|\b\w*(?:[Cc]urve|ecdh)\w*\.New(?:Public|Private)Key\s*\('
    r'|\.\w*[Ss]odium[Cc]rypto(?:Box|Sign)\w*\s*\(|\bsodium_crypto_(?:box|sign)\w*\s*\('),
    ECC, KEY_EXCHANGE, OWNER_CODE, M))
# Gap 5: Ansible community.crypto, Clojure buddy-sign algorithm keywords, Python RSA public exponent
GENERIC_RULES.append(Rule("PK-UNRESOLVED", "Ansible community.crypto key/CSR/certificate module (v1.11)", _r(
    r'\bcommunity\.crypto\.(?:openssl_privatekey|openssl_csr|openssl_publickey|x509_certificate|openssh_keypair|openssl_pkcs12)\w*\s*:'),
    PK_GENERIC, KEYGEN, OWNER_CONFIG, M, files=_r(r'\.ya?ml$', I)))
DH_DSA_RULES.append(Rule("DSA-SIGN", "DSA key type in an Ansible task (v1.11)", _r(r'^\s*type:\s*["\']?dsa["\']?\s*$', I),
    DSA, SIGNATURE, OWNER_CONFIG, M, files=_r(r'(?:ansible|playbook|/roles/|/tasks/)[^/]*.*\.ya?ml$', I)))
RSA_RULES.append(Rule("RSA-KEY", "RSA key type in an Ansible task (v1.11)", _r(r'^\s*type:\s*["\']?rsa["\']?\s*$', I),
    RSA, KEYGEN, OWNER_CONFIG, M, files=_r(r'(?:ansible|playbook|/roles/|/tasks/)[^/]*.*\.ya?ml$', I)))
RSA_RULES.append(Rule("RSA-JOSE", "Clojure buddy-sign RSA algorithm keyword (v1.11)", _r(r':alg\s+:(?:rs|ps)(?:256|384|512)\b'),
    RSA, SIGNATURE, OWNER_CODE, M, files=_r(r'\.(?:clj|cljs|cljc|edn)$')))
ECC_RULES.append(Rule("ECC-JOSE", "Clojure buddy-sign EC/EdDSA algorithm keyword (v1.11)", _r(r':alg\s+:(?:es(?:256|384|512)|eddsa)\b'),
    ECC, SIGNATURE, OWNER_CODE, M, files=_r(r'\.(?:clj|cljs|cljc|edn)$')))
RSA_RULES.append(Rule("RSA-KEY", "RSA public exponent passed to a key generator (v1.11)", _r(r'\bpublic_exponent\s*=\s*(?:65537|0x10001|3)\b'),
    RSA, KEYGEN, OWNER_CODE, M))
ALL_RULES = RSA_RULES + ECC_RULES + DH_DSA_RULES + GENERIC_RULES + TLS_RULES + PQC_RULES + SYMMETRIC_RULES

# v1.4: a generic mention on a real code/config line (not a comment, import or message string) is promoted to a claim
# when the rest of the line also shows a crypto operation or key material (same test for RSA and EC tokens: an
# identifier like `ecdsaLikeName` alone is not a claim). These rules are never matched directly.
MENTION_CONTEXT = re.compile(
    r'(?i)generat|keygen|gen_?key|sign|verif|encrypt|decrypt|(?<![a-z])pem(?![a-z])|(?<![a-z])der(?![a-z])|pkcs'
    r'|key|cert|(?<![a-z])jw[tsk](?![a-z])|(?<![a-z])bits(?![a-z])|modulus|exponent|oaep|(?<![a-z])pss(?![a-z])|padding'
    r'|x509|(?<![a-z])kty(?![a-z])|(?<![a-z])alg(?![a-z])|cipher|curve|handshake|(?<![a-z])tls(?![a-z])|(?<![a-z])ssh(?![a-z])'
    r'|\b65537\b|\b0x0?10001\b')   # v1.9: RSA public exponent
PROMOTED = {
    "RSA-MENTION": Rule("RSA-CONTEXT", "RSA used with key/sign/encrypt context (promoted mention)", re.compile(r"(?!)"),
                        RSA, UNKNOWN, OWNER_CODE, M),
    "ECC-MENTION": Rule("ECC-CONTEXT", "ECDSA/ECDH/EdDSA used in code (promoted mention)", re.compile(r"(?!)"),
                        ECC, UNKNOWN, OWNER_CODE, M),
}

# ----------------------------------------------------------- dependency layer
# Matched against manifest + lockfile contents. Each entry: regex -> (family, note)
# Packages are matched by name only; transitive deps are covered by scanning lockfiles.
MANIFEST_FILES = re.compile(
    r'(?:^|/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?'
    r'|requirements[\w.-]*\.(?:txt|in)|Pipfile(?:\.lock)?|pyproject\.toml|poetry\.lock|uv\.lock|setup\.(?:py|cfg)|environment\.ya?ml'
    r'|pom\.xml|build\.gradle(?:\.kts)?|gradle\.lockfile|libs\.versions\.toml|ivy\.xml|build\.sbt|deps\.edn|project\.clj'
    r'|go\.mod|go\.sum|Cargo\.(?:toml|lock)|Gemfile(?:\.lock)?|\w+\.gemspec|composer\.(?:json|lock)'
    r'|[\w.-]+\.csproj|[\w.-]+\.fsproj|[\w.-]+\.vbproj|packages\.config|packages\.lock\.json|Directory\.Packages\.props|paket\.(?:dependencies|lock)'
    r'|Package\.swift|Package\.resolved|Podfile(?:\.lock)?|Cartfile(?:\.resolved)?|pubspec\.(?:yaml|lock)|mix\.(?:exs|lock)'
    r'|conanfile\.(?:txt|py)|conan\.lock|vcpkg\.json|CMakeLists\.txt|meson\.build|Makefile|configure\.ac|BUILD(?:\.bazel)?|WORKSPACE|MODULE\.bazel'
    r'|rebar\.config|stack\.yaml|[\w.-]+\.cabal|cpanfile|DESCRIPTION|renv\.lock|Dockerfile[\w.-]*|Containerfile|apk-packages|\w+\.spec)$')

DEPENDENCY_PATTERNS = [
    # (regex, family, description)
    (r'\bopenssl\b|\blibssl\b|\blibcrypto\b|\bboringssl\b|\blibressl\b|\bpyopenssl\b|\bopenssl-sys\b|\brust-openssl\b', PK_GENERIC, "OpenSSL-family TLS/crypto library"),
    (r'\bbcprov\b|\bbcpkix\b|\bbcpg\b|\bbctls\b|\bbouncycastle\b|\bBouncyCastle\.Cryptography\b|\bPortable\.BouncyCastle\b', PK_GENERIC, "Bouncy Castle"),
    (r'(?<![\w-])cryptography(?![\w-])|\bpycryptodomex?\b|\bpycrypto\b|(?<![\w-])rsa(?:\s*[=<>~!]|\s*$|["\'])|\bpython-jose\b|\bpyjwt\b|\bjwcrypto\b|\bauthlib\b|\bparamiko\b|\becdsa\b|\bpynacl\b|\bfido2\b', PK_GENERIC, "Python public-key crypto library"),
    (r'\bnode-forge\b|\bjsonwebtoken\b|(?<![\w-])jose(?![\w-])|\bjsrsasign\b|\bnode-rsa\b|\belliptic\b|\btweetnacl\b|\blibsodium(?:-wrappers)?\b|\bssh2\b|\bopenpgp\b|\b@peculiar/\w+|\bpkijs\b|\bjwks-rsa\b|\b@noble/(?:curves|ed25519|secp256k1)\b|\bethers\b|\bweb3\b|\bsecp256k1\b', PK_GENERIC, "JavaScript public-key crypto library"),
    (r'golang\.org/x/crypto|github\.com/golang-jwt/jwt|github\.com/lestrrat-go/jwx|github\.com/go-jose/go-jose|gopkg\.in/square/go-jose|github\.com/cloudflare/circl|github\.com/ProtonMail/go-crypto', PK_GENERIC, "Go public-key crypto library"),
    (r'(?<![\w-])(?:rsa|ring|rustls|ed25519-dalek|x25519-dalek|p256|p384|k256|ecdsa|jsonwebtoken|josekit|openssl|sequoia-openpgp|pgp|ssh-key|russh|aws-lc-rs|aws-lc-sys)\s*=', PK_GENERIC, "Rust public-key crypto crate"),
    (r'\bnimbus-jose-jwt\b|\bjjwt\b|com\.auth0[:/]java-jwt|\bjose4j\b|\bjsch\b|\bsshj\b|\bmina-sshd\b|\bconscrypt\b|\btink\b|\bwolfssl\b|\bmbedtls\b|\bbearssl\b|\bnss\b|\bgnutls\b|\blibgcrypt\b|\bnettle\b|\bbotan\b|\bcrypto\+\+|\bcryptopp\b|\blibtomcrypt\b', PK_GENERIC, "Public-key / TLS library"),
    (r'\bSystem\.IdentityModel\.Tokens\.Jwt\b|\bMicrosoft\.IdentityModel\.\w+|\bjose-jwt\b|\bSSH\.NET\b|\bnet-ssh\b|\bjwt\b|\bphpseclib\b|\bfirebase/php-jwt\b|\blcobucci/jwt\b|\bweb-token/\w+', PK_GENERIC, "Token / SSH library (usually RSA/ECDSA)"),
    (r'\bliboqs\b|\boqs-provider\b|\boqs\b|\bliboqs-python\b|\bpqcrypto\w*|@noble/post-quantum|\bbcpqc\b|\bml-kem\b|\bml-dsa\b|\bpqclean\b|\bkyber\w*\b|\bdilithium\w*\b', PQC, "Post-quantum library (good)"),
]
DEPENDENCY_PATTERNS = [(re.compile(rx, re.I if fam != PQC else re.I), fam, desc) for rx, fam, desc in DEPENDENCY_PATTERNS]

# ----------------------------------------------------------- binary layer
# Byte signatures that survive compilation/minification/stripping (string
# tables, dynamic symbol imports, embedded DER OIDs, Java class constants).
BINARY_SIGNATURES = [
    (b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", RSA, "DER rsaEncryption OID (embedded RSA key/cert)"),
    (b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", RSA, "DER sha256WithRSAEncryption OID (RSA-signed cert)"),
    (b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01", ECC, "DER id-ecPublicKey OID (embedded EC key/cert)"),
    (b"-----BEGIN RSA PRIVATE KEY-----", RSA, "Embedded RSA private key"),
    (b"-----BEGIN PRIVATE KEY-----", PK_GENERIC, "Embedded PKCS#8 private key"),
    (b"-----BEGIN CERTIFICATE-----", PK_GENERIC, "Embedded PEM certificate"),
    (b"RSA_generate_key_ex", RSA, "OpenSSL RSA keygen symbol"),
    (b"RSA_public_encrypt", RSA, "OpenSSL RSA encrypt symbol"),
    (b"RSA_private_decrypt", RSA, "OpenSSL RSA decrypt symbol"),
    (b"EVP_PKEY_CTX_set_rsa_keygen_bits", RSA, "OpenSSL RSA keygen symbol"),
    (b"mbedtls_rsa_", RSA, "mbedTLS RSA symbol"),
    (b"wc_MakeRsaKey", RSA, "wolfSSL RSA keygen symbol"),
    (b"br_rsa_", RSA, "BearSSL RSA symbol"),
    (b"SHA256withRSA", RSA, "Java RSA signature algorithm constant"),
    (b"RSA/ECB/", RSA, "Java RSA cipher transformation constant"),
    (b"RSA/None/", RSA, "Java RSA cipher transformation constant"),
    (b"crypto/rsa", RSA, "Go crypto/rsa package compiled in"),
    (b"crypto/ecdsa", ECC, "Go crypto/ecdsa package compiled in"),
    (b"ECDSA_do_sign", ECC, "OpenSSL ECDSA symbol"),
    (b"EC_KEY_generate_key", ECC, "OpenSSL EC keygen symbol"),
    (b"SHA256withECDSA", ECC, "Java ECDSA signature algorithm constant"),
    (b"DH_generate_key", DH, "OpenSSL DH symbol"),
    (b"ssh-rsa", RSA, "SSH RSA algorithm string"),
    (b"org/bouncycastle/", PK_GENERIC, "Bouncy Castle classes bundled"),
    (b"OpenSSL 1.0.", PK_GENERIC, "Bundled OpenSSL 1.0.x (EOL, no PQC)"),
    (b"OpenSSL 1.1.", PK_GENERIC, "Bundled OpenSSL 1.1.x (EOL, no PQC)"),
    (b"OpenSSL 3.", PK_GENERIC, "Bundled OpenSSL 3.x (PQC only in >= 3.5)"),
    (b"X25519MLKEM768", PQC, "Hybrid PQ TLS group compiled in (good)"),
    (b"ML-KEM", PQC, "ML-KEM compiled in (good)"),
    (b"ML-DSA", PQC, "ML-DSA compiled in (good)"),
]

BINARY_EXTENSIONS = re.compile(
    r'\.(?:so(?:\.\d+)*|dylib|dll|exe|a|lib|o|bin|elf|wasm|class|node|pyd|framework|apk|ipa|aab|aar|jar|war|ear|'
    r'nupkg|whl|egg|zip|tar|tgz|gz|img|iso|deb|rpm|msi|dmg|hex|fw|rom)$', I)
ARCHIVE_EXTENSIONS = re.compile(r'\.(?:jar|war|ear|aar|apk|ipa|aab|nupkg|whl|egg|zip)$', I)
TAR_EXTENSIONS = re.compile(r'\.(?:tar|tgz|tar\.gz|tar\.bz2|tar\.xz)$', I)

# Files where the key/cert material itself lives (parsed by artifacts.py).
KEY_MATERIAL_EXTENSIONS = re.compile(
    r'(?:\.(?:pem|crt|cer|cert|der|key|pub|csr|p7b|p7c|p8|pk8|p12|pfx|jks|jceks|bks|keystore|truststore|kdb|asc|gpg|pgp|ppk|jwk|jwks)$'
    r'|(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|authorized_keys2?|known_hosts|ssh_host_\w+_key(?:\.pub)?|cacerts)$)', I)

CONTEXT_TEST = re.compile(r'(?:^|/)(?:tests?|spec|specs|__tests__|testdata|test_data|fixtures?|mocks?|examples?|samples?|demo|benchmarks?)(?:/|$)|(?:_test|\.test|\.spec|Test|Tests|_spec)\.\w+$'
                          r'|(?:^|/)Mock(?:ed)?[A-Z]\w*\.\w+$|(?:_mocks?|\.mocks?)\.\w+$')   # v1.11: jest/Go mock helpers (MockedCrypto.ts)
CONTEXT_DOCS = re.compile(r'\.(?:md|markdown|rst|adoc|html?|ipynb)$|(?:^|/)(?:docs?|documentation)/|(?:^|/)(?![^/]*\.(?:py|pyi|js|mjs|cjs|jsx|ts|tsx|java|kt|kts|scala|go|rb|php|cs|fs|vb|rs|c|cc|cpp|cxx|h|hpp|m|mm|swift|dart|ex|exs|erl|clj|sh|bash|ps1|pl|lua|sql|ya?ml|json|toml|tf|bicep)$)(?:README|CHANGELOG|HISTORY|NEWS|LICEN[CS]E|COPYING|NOTICE|AUTHORS)(?:[-_.][^/]*)?$', I)
CONTEXT_THIRD_PARTY = re.compile(r'(?:^|/)(?:node_modules|vendor|third[_-]?party|external|deps|\.venv|venv|site-packages|bower_components|Pods|Carthage|\.cargo|go/pkg/mod)(?:/|$)')

# Tokens whose digits are NOT an RSA modulus size: hash names (SHA-512, rsa-sha2-512, RS512, PS512, RSA-OAEP-512),
# curve names, AES/AEAD sizes. extract_key_size() blanks these out before looking for a size.
NON_KEY_SIZE_TOKENS = re.compile(
    r'(?i)sha-?(?:1|224|256|384|512)(?:/\d+)?|sha2-(?:256|512)|sha3-\d+|\b(?:RS|PS|ES|HS)(?:256|384|512)\b|OAEP-(?:256|384|512)'
    r'|\w*with(?:RSA|ECDSA|DSA)\w*|with-?sha-?\d+|mgf1\w*|\bAES-?\d+\w*|\bA(?:128|192|256)(?:KW|GCM|CBC)\w*|-HS(?:256|384|512)'
    r'|\bP-?(?:256|384|521)\b|secp\d+[rk]1|nistp\d+|prime\d+v1|ed(?:25519|448)|x(?:25519|448)|\bmd5\b|blake2\w*|\bkeccak\w*')

KEY_SIZE_PATTERNS = [
    re.compile(r'(?i)\brsa[:_\s-]?(\d{3,5})\b|\bRSA_\w*?_(\d{4,5})(?:_|\b)|\brsa(\d{4})\b'),
    re.compile(r'(?i)(?:key[_-]?size|keysize|key[_-]?length|keyLength|modulus_?length|modulusLength|rsa_?bits|key_?bits|private_key_bits|bits|nbits|size|-b|-keysize|--rsa-key-size|rsa_key_size)\s*[:=(]?\s*["\']?(\d{3,5})\b'),
    re.compile(r'(?:RSA|rsa|Rsa)[\w.:]*\(\s*(?:[^,()]{1,40},\s*)*(\d{3,5})\b'),  # rsa.GenerateKey(rand.Reader, 2048) / RSA.Create(2048)
    re.compile(r'\b(?:initialize|init)\(\s*(\d{3,5})\b'),                     # kpg.initialize(2048)
    re.compile(r'\b(512|768|1024|1536|2048|3072|4096|8192)\b'),
]
