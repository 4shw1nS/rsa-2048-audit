"""Self-test: build a corpus of KNOWN quantum-vulnerable usages across many
languages and artifact types (real keys/certs generated on the fly), scan it,
and fail loudly on any miss or any false positive in the negative controls.

A clean audit result is only meaningful if this passes on the same machine
and tool versions that produced it.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

from . import history
from .scanner import Scanner

CODE = {
    "src/java/Crypto.java": '''
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(2048);
Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
Signature s = Signature.getInstance("SHA256withECDSA");
KeyAgreement ka = KeyAgreement.getInstance("ECDH");
''',
    "src/py/app.py": '''
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ct = key.public_key().encrypt(msg, padding.OAEP(mgf=m, algorithm=h, label=None))
token = jwt.encode(payload, priv, algorithm="RS256")
eck = ec.generate_private_key(ec.SECP256R1())
''',
    "src/go/main.go": '''
priv, _ := rsa.GenerateKey(rand.Reader, 3072)
cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
dk, _ := mlkem.GenerateKey768()
''',
    "src/node/index.js": '''
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ct = crypto.publicEncrypt(publicKey, buf);
jwt.sign(p, k, { algorithm: 'ES256' });
''',
    "src/c/main.c": '''
EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);
DH_generate_key(dh);
''',
    "src/cs/Program.cs": '''
using var rsa = RSA.Create(2048);
var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
''',
    "src/rs/main.rs": '''
let key = RsaPrivateKey::new(&mut rng, 2048)?;
''',
    "src/rb/sign.rb": '''
key = OpenSSL::PKey::RSA.new(2048)
''',
    "src/php/enc.php": '''
$res = openssl_pkey_new(["private_key_bits" => 2048, "private_key_type" => OPENSSL_KEYTYPE_RSA]);
''',
    "src/swift/Keys.swift": '''
let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
''',
    "infra/main.tf": '''
resource "aws_kms_key" "k" { customer_master_key_spec = "RSA_2048" }
resource "tls_private_key" "t" {
  algorithm = "RSA"
  rsa_bits  = 4096
}
resource "google_kms_crypto_key" "g" { version_template { algorithm = "RSA_SIGN_PSS_2048_SHA256" } }
''',
    "deploy/cert.yaml": '''
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey:
    algorithm: RSA
    size: 2048
''',
    "deploy/nginx.conf": '''
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;
ssl_ecdh_curve X25519MLKEM768:X25519;
''',
    "scripts/gen.sh": '''
openssl req -x509 -newkey rsa:2048 -keyout k.pem -out c.pem -days 365 -nodes
ssh-keygen -t rsa -b 2048 -f id_deploy
''',
    "package.json": '{"dependencies": {"jsonwebtoken": "^9.0.0", "node-forge": "1.3.1"}}\n',
    "requirements.txt": "cryptography==41.0.0\nrequests==2.31.0\n",
    # ---- v1.1 regressions (from the 2026-12-06 benchmark, bugs 1-12)
    "src/java/KeyImport.java": '''
KeyFactory ecf = KeyFactory.getInstance("EC");
PrivateKey p = KeyFactory.getInstance("RSA").generatePrivate(spec);
KeyPairGenerator g = KeyPairGenerator.getInstance("R" + "SA");
String jcaName = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
KeyPairGenerator dyn = KeyPairGenerator.getInstance(algName);
''',
    "src/py/modern.py": '''
sig = key.sign(msg, ECDSA(hashes.SHA256()))
eph = X25519PrivateKey.generate()
''',
    "src/py/ssh_algos.py": '''
PREFERRED = ["rsa-sha2-512", "rsa-sha2-256"]
''',
    "deploy/nginx-legacy.conf": '''
server { listen 443 ssl; ssl_ciphers AES256-SHA:AES128-SHA; }
''',
    "src/py/commented.py": '''
# key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
def f():
    """Sign with ``"ES256"`` or RS256; see KeyPairGenerator.getInstance("RSA")."""
    return 1
''',
    # ---- v1.2 regressions (from the held-out java-jwt audit and the independent canaries)
    "src/java/RsaSigner.java": '''
class RsaSigner {
    boolean verify(RSAPublicKey publicKey, byte[] data) {
        final Signature s = Signature.getInstance(algorithm);
        ECPrivateKey ecKey = provider.getPrivateKey();
        throw new IllegalStateException("The given RSAPublicKey is null.");
    }
}
''',
    "src/php/EcKeys.php": '''
$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "secp384r1"]);
''',
    "lib/signer.ex": '''
jwk = JOSE.JWK.generate_key({:ec, "P-256"})
''',
    "src/java/KvSigner.java": '''
KeyVaultKey k = client.createRsaKey(new CreateRsaKeyOptions("signer").setKeySize(2048));
''',
    "ansible/roles/pki/tasks/keys.yml": '''
- community.crypto.openssh_keypair:
    path: /etc/ssh/deploy
    type: rsa
''',
    "src/py/aliased.py": '''
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP521R1 as _CURVE,
    generate_private_key as _new_key,
)
def mk():
    return _new_key(_CURVE())
''',
    # ---- v1.3 regressions (held-out round 2 gaps)
    "src/py/jwa.py": '''
class _JWARSA:
    pass
''',
    "src/php/JWK.php": '''
switch ($jwk['kty']) {
    case 'EC':
        return self::createPemFromCrvAndXYCoordinates($jwk);
}
''',
    "src/cs/RS256Algorithm.cs": '''
public RS256Algorithm(RSA publicKey, RSA privateKey) { }
''',
    "firmware/c/keygen.c": '''
ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &ctr);
''',
    "ops/gpg/keyparams.txt": '''
%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: Release Signing
''',
    "src/py/kms_sign.py": '''
resp = kms.sign(KeyId=key_id, Message=digest, MessageType="DIGEST",
    SigningAlgorithm="ECDSA_SHA_384",
)
''',
    "src/py/load.py": '''
key = serialization.load_pem_private_key(pem_bytes, password=None)
''',
    "services/license-server/src/licenseSigner.ts": '''
export const mk = () => generateKeyPairSync("rsa", { modulusLength: 3072 });
''',
    # ---- v1.4 regressions (held-out round 3 gaps)
    "server/src/auth.rs": '''
const JWT_ALGORITHM: Algorithm = Algorithm::RS256;
fn init() { let rsa_key = Rsa::generate(2048).unwrap(); }
''',
    "web/src/sign.ts": '''
export const sig = async (h: Uint8Array, k: Uint8Array) => k256.sign(h, k, { lowS: true })
''',
    "tls/values.go": '''
var keyTypes = map[string]certmagic.KeyType{"rsa2048": certmagic.RSA2048}
''',
    "deploy/wg0.conf": '''
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
''',
    "deploy/swanctl.conf": '''
      proposals = aes256-sha384-modp3072
''',
    "lua/assert.lua": '''
local key = pkey.new({ type = "RSA", bits = 2048 })
''',
    "src/util/naming.go": '''
var ecdsaLikeName = "not-crypto"
func fail() error { return fmt.Errorf("unsupported RSA key: %s", name) }
''',
    # ---- v1.5 regressions (held-out round 4 gaps)
    "vpn/gw/openvpn/server.conf": '''
proto udp
dh /etc/openvpn/keys/dh4096.pem
''',
    "ipsec/conf.d/site.conf": '''
         esp_proposals = aes128gcm16-ecp384
''',
    "internal/sign/sign.go": '''
import (
	pk "crypto/ecdsa"
	"crypto/rand"
)
func New() (*pk.PrivateKey, error) { return pk.GenerateKey(curve(), rand.Reader) }
''',
    "apps/keys/src/keys.erl": '''
new() -> public_key:generate_key({namedCurve, ?EDGE_CURVE}).
''',
    "lib/acme/keys.ex": '''
  def load(pem), do: pem |> :public_key.pem_decode() |> hd() |> :public_key.pem_entry_decode()
''',
    "src/sso/verify.ts": '''
const jwks = createRemoteJWKSet(new URL(issuer.jwks_uri));
''',
    "src/sso/saml.ts": '''
export const SIG_ALG = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
''',
    "src/jwk.rs": '''
fn thumb(k: &Jwk) -> &str { match k.kty { JwkKeyType::OKP => "okp", _ => "" } }
''',
    # ---- v1.6 regressions (held-out round 5 gaps)
    "svc/acme_net.py": '''
net = ClientNetwork(key, alg=josepy.PS384)
''',
    "gateway/auth/algs.lua": '''
local signers = {
  RS512 = function(data, key) return sign(data, key) end,
  ES384 = function(data, key) return sign(data, key) end,
}
''',
    "gateway/auth/schema.lua": '''
local rsa_algs = { patterns = { "^PS256$" } }
''',
    "gateway/auth/load.lua": '''
local pk = openssl_pkey.new(pem)
''',
    "svc/webhooks/verify.py": '''
vk = VerifyKey(bytes.fromhex(PUBLIC_HEX))
''',
    "lib/Legacy/Kex.pm": '''
my $dh = Crypt::PK::DH->new();
my $rsa = Crypt::PK::RSA->new($pem);
''',
    "native/keys.c": '''
EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, profile->name, profile->bits);
''',
    "svc/csr.py": '''
csr = builder.sign(issuer_private_key, hashes.SHA384())
''',
    "gateway/auth/notes.lua": '''
-- The ECDSA P-384 signature is validated like RSA PKCS#1 keys
--[[ RSA keys are rotated weekly;
     ECDSA keys monthly ]]
local x = 1 -- uses RSA under the hood
''',
    "svc/tokens/ssh_doc.py": '''
__doc__ = """SSH key tokens for
the admin UI.
"""
def update(param):
    """
    The key probably is of the form "ssh-rsa BASE64 comment"
    """
    assert param.sig_alg  # set for RSA and ECDSA certificates
    return param
''',
    # ---- v1.7 regressions (held-out round 6 gaps)
    "keysutil/oids.go": '''
var (
	oidPublicKeyECDSA  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSignatureRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)
''',
    "keysutil/types.go": '''
func (kt KeyType) DerivationSupported() bool {
	switch kt {
	case KeyType_ED25519:
		return true
	}
	return false
}
''',
    "keysutil/pss.go": '''
opts := &rsa.PSSOptions{Hash: algo}
opts.SaltLength = rsa.PSSSaltLengthAuto
''',
    "utils/render.go": '''
func Render(s crypto.Signer, url string) ([]byte, error) {
	sum := sha256.Sum256([]byte(url))
	return s.Sign(rand.Reader, sum[:], crypto.SHA256)
}
''',
    "config/initializers/saml.rb": '''
cert.sign(sp_key, OpenSSL::Digest.new("SHA256"))
''',
    "ops/sftp/transport.py": '''
host_key = paramiko.DSSKey.from_private_key_file(KEY_FILE)
''',
    "ansible/roles/vpn/tasks/pki.yml": '''
- name: DH parameters
  community.crypto.openssl_dhparam:
    path: /etc/openvpn/dh.pem
- name: Legacy signing key
  community.crypto.openssl_privatekey:
    path: /etc/openvpn/legacy.key
    type: DSA
''',
    "reports/sales_rollup.py": '''
def busiest_hub(by_area):
    out = {}
    for rsa, hubs in by_area.items():
        out[rsa] = max(hubs.items(), key=lambda kv: kv[1])
    return out
''',
    "src/negative/clean.py": '''
# This parser is universal and versatile; diversity matters. Persian rsync parsable.
# v1.5 negatives: `dh` outside OpenVPN config, a literal signingCert label, esp_* settings without curves
def transverse(versa): return versa
url = "https://localhost:8443/health"
dh = compute_dh(height)
labels = {"signingCert": "Signing certificate"}
esp_mode = "tunnel"
''',
}

# (path, rule_id, expected key size or None, expected severity name or None)
EXPECT = [
    ("src/java/Crypto.java", "RSA-KEYGEN", 2048, "CRITICAL"),
    ("src/java/Crypto.java", "RSA-ENCRYPT", None, None),
    ("src/java/Crypto.java", "ECC-SIGN", None, "HIGH"),
    ("src/java/Crypto.java", "ECC-KEX", None, "HIGH"),
    ("src/py/app.py", "RSA-KEYGEN", 2048, "CRITICAL"),
    ("src/py/app.py", "RSA-ENCRYPT", None, None),
    ("src/py/app.py", "RSA-JOSE", None, None),
    ("src/py/app.py", "ECC-KEYGEN", None, "HIGH"),
    ("src/go/main.go", "RSA-KEYGEN", 3072, "HIGH"),
    ("src/go/main.go", "ECC-TLS", None, None),
    ("src/go/main.go", "PQC-PRESENT", None, "INFO"),
    ("src/node/index.js", "RSA-KEYGEN", 2048, "CRITICAL"),
    ("src/node/index.js", "RSA-ENCRYPT", None, None),
    ("src/node/index.js", "ECC-JOSE", None, None),
    ("src/c/main.c", "RSA-KEYGEN", 1024, "CRITICAL"),
    ("src/c/main.c", "DH-KEX", None, "HIGH"),
    ("src/cs/Program.cs", "RSA-KEYGEN", 2048, None),
    ("src/cs/Program.cs", "ECC-KEYGEN", None, None),
    ("src/rs/main.rs", "RSA-KEYGEN", 2048, None),
    ("src/rb/sign.rb", "RSA-KEYGEN", 2048, None),
    ("src/php/enc.php", "RSA-KEYGEN", 2048, None),
    ("src/swift/Keys.swift", "RSA-KEYGEN", 2048, None),
    ("infra/main.tf", "RSA-IAC", 2048, None),
    ("infra/main.tf", "RSA-IAC", 4096, "HIGH"),
    ("deploy/cert.yaml", "RSA-IAC", 2048, "CRITICAL"),
    ("deploy/nginx.conf", "RSA-TLS", None, None),
    ("deploy/nginx.conf", "TLS-CONFIG", None, "MEDIUM"),
    ("deploy/nginx.conf", "PQC-PRESENT", None, None),
    ("scripts/gen.sh", "RSA-CLI", 2048, None),
    ("package.json", "DEP-CRYPTO-LIB", None, None),
    ("requirements.txt", "DEP-CRYPTO-LIB", None, None),
    # artifacts (generated below)
    ("keys/server.key", "ARTIFACT-RSA", 2048, "CRITICAL"),
    ("certs/server.crt", "ARTIFACT-RSA", 2048, "CRITICAL"),
    ("certs/ec.crt", "ARTIFACT-ECC", 256, "HIGH"),
    ("certs/server.der", "ARTIFACT-RSA", 2048, None),
    ("keys/id_rsa.pub", "ARTIFACT-SSH-RSA", 2048, "CRITICAL"),
    ("keys/id_ed25519", "ARTIFACT-ECC", 256, None),
    ("config/app.yaml", "ARTIFACT-RSA", 2048, None),
    ("config/jwks.json", "ARTIFACT-RSA", 2048, None),
    ("lib/vendor.jar", "BIN-RSA", None, None),
    ("lib/vendor.jar!/META-INF/app.properties", "RSA-JOSE", None, None),
]
NEGATIVE_FILES = ["src/negative/clean.py"]
LOW_ONLY_FILES = ["src/py/commented.py"]
EXPECT_LOW = [("src/java/RsaSigner.java", 6), ("src/util/naming.go", 2), ("src/util/naming.go", 3),
              # v1.6: Lua comments, block comments and trailing comment; docstring after a mid-line opening; trailing `#`
              ("gateway/auth/notes.lua", 2), ("gateway/auth/notes.lua", 3), ("gateway/auth/notes.lua", 4),
              ("gateway/auth/notes.lua", 5), ("svc/tokens/ssh_doc.py", 7), ("svc/tokens/ssh_doc.py", 9)]        # (path, line): an error-message string must be LOW, never a claim          # comments/docstrings: mentions allowed, claims are not
EXPECT += [
    ("src/java/KeyImport.java", "ECC-KEY", None, "HIGH"),
    ("src/java/KeyImport.java", "RSA-KEY", None, "CRITICAL"),
    ("src/java/KeyImport.java", "RSA-KEYGEN", None, "CRITICAL"),     # "R" + "SA"
    ("src/java/KeyImport.java", "RSA-ENCRYPT", None, "CRITICAL"),    # RSA/ECB/... string
    ("src/java/KeyImport.java", "PK-UNRESOLVED", None, "CRITICAL"),  # runtime algorithm: over-reported as RSA-2048 (v1.3)
    ("src/py/modern.py", "ECC-SIGN", None, "HIGH"),
    ("src/py/modern.py", "ECC-KEYGEN", None, "HIGH"),
    ("src/py/ssh_algos.py", "RSA-SSH", None, "CRITICAL"),            # size must NOT be read as 512
    ("deploy/nginx-legacy.conf", "RSA-TLS-STATIC", None, "CRITICAL"),
    ("deploy/k8s-secret.yaml", "ARTIFACT-RSA", 2048, "CRITICAL"),    # base64-wrapped PEM
    ("config/idp-metadata.xml", "ARTIFACT-RSA", 2048, "CRITICAL"),   # bare base64 DER cert
    # v1.2
    ("src/java/RsaSigner.java", "RSA-KEY", None, "CRITICAL"),        # typed parameter / class
    ("src/java/RsaSigner.java", "PK-UNRESOLVED", None, "CRITICAL"),  # Signature.getInstance(variable) (v1.3)
    ("src/java/RsaSigner.java", "ECC-KEY", None, "HIGH"),            # typed local variable
    ("src/php/EcKeys.php", "ECC-KEY", None, "HIGH"),                 # OPENSSL_KEYTYPE_EC
    ("lib/signer.ex", "ECC-KEY", None, "HIGH"),                      # Elixir JOSE
    ("src/java/KvSigner.java", "RSA-KEY", 2048, "CRITICAL"),         # Azure Key Vault + setKeySize(2048)
    ("ansible/roles/pki/tasks/keys.yml", "RSA-IAC", None, "CRITICAL"),
    ("src/py/aliased.py", "ECC-KEYGEN", None, "HIGH"),              # aliased imports resolved
    ("firmware/factory_key.h", "ARTIFACT-RSA", 2048, "CRITICAL"),    # DER in a C byte array
    # v1.3
    ("src/py/jwa.py", "RSA-KEY", None, "CRITICAL"),                  # Python RSA class declaration
    ("src/php/JWK.php", "ECC-KEY", None, "HIGH"),                    # case 'EC': JWK branch
    ("src/cs/RS256Algorithm.cs", "RSA-KEY", None, "CRITICAL"),       # C# plain RSA type
    ("firmware/c/keygen.c", "ECC-KEYGEN", None, "HIGH"),             # mbedTLS
    ("ops/gpg/keyparams.txt", "RSA-KEYGEN", 3072, "HIGH"),           # GPG batch params: 3072 is not 2048
    ("src/py/kms_sign.py", "ECC-SIGN", None, "HIGH"),                # AWS KMS signing spec
    ("src/py/load.py", "PK-UNRESOLVED", None, "CRITICAL"),           # generic loader -> over-report
    ("services/license-server/src/licenseSigner.ts", "RSA-KEYGEN", 3072, "HIGH"),  # "license*" code is not docs
    # v1.4
    ("server/src/auth.rs", "RSA-JOSE", None, "CRITICAL"),            # Algorithm::RS256 enum
    ("server/src/auth.rs", "RSA-KEY", 2048, "CRITICAL"),             # Rust openssl Rsa::generate
    ("web/src/sign.ts", "ECC-KEY", None, "HIGH"),                    # noble-curves
    ("tls/values.go", "RSA-KEY", 2048, "CRITICAL"),                  # certmagic.RSA2048
    ("deploy/wg0.conf", "ECC-KEY", None, "HIGH"),                    # WireGuard X25519 private key
    ("deploy/swanctl.conf", "DH-KEX", None, "HIGH"),                 # strongSwan modp3072
    ("lua/assert.lua", "RSA-CONTEXT", 2048, "CRITICAL"),             # promoted mention (pkey + bits)
    # v1.5
    ("vpn/gw/openvpn/server.conf", "DH-OPENVPN", None, "HIGH"),      # OpenVPN dh <file>
    ("ipsec/conf.d/site.conf", "ECC-KEY", None, "HIGH"),             # strongSwan esp_proposals ecp384
    ("internal/sign/sign.go", "ECC-KEYGEN", None, "HIGH"),           # Go aliased crypto/ecdsa import
    ("apps/keys/src/keys.erl", "ECC-KEY", None, "HIGH"),             # Erlang public_key namedCurve
    ("lib/acme/keys.ex", "PK-UNRESOLVED", None, "CRITICAL"),         # Elixir generic PEM decode
    ("src/sso/verify.ts", "PK-UNRESOLVED", None, "CRITICAL"),        # jose remote JWKS verification
    ("src/sso/saml.ts", "RSA-SIGN", None, "CRITICAL"),               # XML-DSig rsa-sha512 URI
    ("src/jwk.rs", "ECC-KEY", None, "HIGH"),                         # Rust enum-path kty OKP
    # v1.6
    ("svc/acme_net.py", "RSA-JOSE", None, "CRITICAL"),               # JOSE constant under a module alias
    ("gateway/auth/algs.lua", "RSA-JOSE", None, "CRITICAL"),         # Lua table key RS512 = function
    ("gateway/auth/algs.lua", "ECC-JOSE", None, "HIGH"),             # Lua table key ES384 = function
    ("gateway/auth/schema.lua", "RSA-JOSE", None, "CRITICAL"),       # anchored "^PS256$"
    ("gateway/auth/load.lua", "PK-UNRESOLVED", None, "CRITICAL"),    # lua-resty-openssl key object
    ("svc/webhooks/verify.py", "ECC-PY-SIGNKEY", None, "HIGH"),      # PyNaCl VerifyKey
    ("lib/Legacy/Kex.pm", "DH-KEX", None, "HIGH"),                   # Perl CryptX DH
    ("lib/Legacy/Kex.pm", "RSA-KEYGEN", None, "CRITICAL"),           # Perl CryptX RSA
    ("native/keys.c", "PK-UNRESOLVED", None, "CRITICAL"),            # OpenSSL 3 EVP_PKEY_Q_keygen by name
    ("svc/csr.py", "PK-UNRESOLVED", None, "CRITICAL"),               # cryptography builder.sign(key, hashes.X)
    # v1.7
    ("keysutil/oids.go", "ECC-OID", None, "HIGH"),                   # integer-array EC OID
    ("keysutil/oids.go", "RSA-OID", None, "CRITICAL"),               # integer-array RSA-PSS OID
    ("keysutil/types.go", "ECC-CONTEXT", None, "HIGH"),              # upper-case KeyType_ED25519
    ("keysutil/pss.go", "RSA-SIGN", None, "CRITICAL"),               # rsa.PSSSaltLengthAuto
    ("utils/render.go", "PK-UNRESOLVED", None, "CRITICAL"),          # crypto.Signer.Sign(rand.Reader, ...)
    ("config/initializers/saml.rb", "PK-UNRESOLVED", None, "CRITICAL"),  # Ruby cert.sign(key, OpenSSL::Digest)
    ("ops/sftp/transport.py", "DSA-SIGN", None, "HIGH"),             # paramiko DSSKey
    ("ansible/roles/vpn/tasks/pki.yml", "DH-KEX", None, "HIGH"),     # community.crypto.openssl_dhparam
    ("ansible/roles/vpn/tasks/pki.yml", "DSA-SIGN", None, "HIGH"),   # openssl_privatekey type: DSA
]
# v1.7: a variable named `rsa` next to a sort key (`key=lambda`) is not key-material context: LOW only
EXPECT_LOW += [("reports/sales_rollup.py", 4), ("reports/sales_rollup.py", 5)]

# ------------------------------------------------------------------ v1.8 (held-out round-7 gaps)
_N = "0BnS8Q1DFFLyvL7xNaflaJoLalvZZooOvdPL5bxOA0zTcg1PdcxRVIcalXPcJd5ac86z9MlSpY9zE1iOv_vgbQSM4g_qwarbEaNSjB8JIvcQl7US" * 3
CODE.update({
    "server/keys/internal.rs": '''
fn rotate(&mut self) -> Result<(), OperationError> {
    let signer = JwsEs256Signer::generate_es256().map_err(|_| OperationError::Gen)?;
    let legacy = JwsRs256Signer::from_rs256_der(der)?;
    Ok(())
}
''',
    "src/sshagent/OpenSSHKey.cpp": '''
const QString OpenSSHKey::TYPE_DSA_PRIVATE = "DSA PRIVATE KEY";
if (m_rawType == TYPE_RSA_PRIVATE) { return parse(); }
''',
    "include/attest_root.h": '''
static const uint8_t k_root_spki[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
};
''',
    "config/trusted-issuers.json": '{\n  "issuer": "https://idp.example",\n  "n": "' + _N + '",\n  "e": "AQAB"\n}\n',
    "pki/TrustCheck.java": '''
CertPathValidator validator = CertPathValidator.getInstance("PKIX");
''',
    "web/RequestSigner.php": '''
<?php
if (!openssl_sign($canonical, $signature, $this->key, OPENSSL_ALGO_SHA256)) { throw new Exception("sign"); }
''',
    "cert/ca_pool.go": '''
func (p *Pool) verify(c *Cert, signer *Cert) bool {
	return c.CheckSignature(signer.PublicKey())
}
''',
    # LOW-only controls
    "pq/curve_ed25519_mlkem768_mldsa65.go": '''
func compositeSign(edSK ed25519.PrivateKey, mp []byte) []byte {
	return ed25519.Sign(edSK, mp)
}
''',
    "web/crypto/types.ts": '''
export interface IRsaParams {
  readonly name: 'RSA-OAEP';
}
''',
    "svc/grid.py": '''
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def load(key: Ed25519PrivateKey) -> bytes:
    return b""
grid_keys : list[Ed25519PublicKey] = attr.ib(default=attr.Factory(list))
''',
    "agent/SSHAgent.cpp": '''
#include "OpenSSHKey.h"
request.write(SSH_AGENTC_REMOVE_ALL_RSA_IDENTITIES);
key.setComment("id_rsa");
''',
    "connections/names.go": '''
var suiteNames = map[uint16]string{
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
}
''',
    "openfire/Binding.java": '''
Log.trace("Failed to parse RSASSA-PSS parameters", e);
''',
})
EXPECT += [
    ("server/keys/internal.rs", "ECC-JOSE", None, "HIGH"),            # compact_jwt JwsEs256Signer::generate_es256
    ("server/keys/internal.rs", "RSA-JOSE", None, "CRITICAL"),        # compact_jwt JwsRs256Signer::from_rs256_der
    ("src/sshagent/OpenSSHKey.cpp", "DSA-SIGN", None, "HIGH"),        # "DSA PRIVATE KEY" type tag
    ("src/sshagent/OpenSSHKey.cpp", "RSA-KEY", None, "CRITICAL"),     # TYPE_RSA_PRIVATE dispatch
    ("include/attest_root.h", "ECC-KEY", None, "HIGH"),               # id-ecPublicKey OID as C byte array
    ("config/trusted-issuers.json", "RSA-KEY", None, "CRITICAL"),     # JWK "n" modulus
    ("pki/TrustCheck.java", "PK-UNRESOLVED", None, "CRITICAL"),       # CertPathValidator PKIX
    ("web/RequestSigner.php", "PK-UNRESOLVED", None, "CRITICAL"),     # PHP openssl_sign
    ("cert/ca_pool.go", "PK-UNRESOLVED", None, "CRITICAL"),           # CheckSignature with the issuer key
]
EXPECT_LOW += [("pq/curve_ed25519_mlkem768_mldsa65.go", 3),          # classical half of a PQ hybrid file
               ("web/crypto/types.ts", 3),                            # TS type member
               ("svc/grid.py", 3), ("svc/grid.py", 5),                # annotation-only lines
               ("agent/SSHAgent.cpp", 3), ("agent/SSHAgent.cpp", 4),  # SSH-1 message id, default key comment
               ("connections/names.go", 3),                           # cipher-suite name table
               ("openfire/Binding.java", 2)]                          # Log.trace message


# ------------------------------------------------------------------ v1.9 (held-out round-8 gaps)
CODE.update({
    "src/lib_crypto/p256.ml": '''
(* Wrapper over Hacl P-256: (* nested *) comment mentions ECDSA *)
let sign ?watermark sk msg =
  let msg = Hacl.Blake2b.direct msg 32 in
  Hacl.P256.sign ~sk ~msg

let pk, sk = keypair () in
''',
    "src/lib_crypto/ed25519.ml": '''
open Hacl.Ed25519
''',
    "types/jwk.d.ts": '''
export type JWK_Private =
  | (JWK_EC_Private & { kty: 'EC' })
''',
    "src/lib_crypto/p256.mli": '''
val sign : ?watermark:bytes -> Secret_key.t -> bytes -> t
''',
    "src/lib_crypto/signature.ml": '''
let ed25519_public_key = "\\013\\015" (* edpk(54) *)
(* generate_key returns an Ed25519 key pair *)
''',
    "cmd/ceremony/key.go": '''
func generateKey(t string) {
	switch t {
	case "rsa":
		rsaGen()
	case "ecdsa":
		ecGen()
	}
}
''',
    "cmd/ceremony/pkcs11args.go": '''
var m = []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)}
var a = pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, encodedCurve)
''',
    "cmd/ceremony/rsa.go": '''
const (
	rsaExp = 65537
)
''',
    "cmd/ceremony/crl.go": '''
	crlBytes, err := x509.CreateRevocationList(&failReader{}, template, issuer, signer)
''',
    "mailet/KeyStoreHolder.java": '''
    crl.verify(issuerKey, BC);
    JceKeyTransEnvelopedRecipient recipient = new JceKeyTransEnvelopedRecipient(privateKey);
    JwtBuilder builder = Jwts.builder().setSubject(subject).signWith(signingKey);
''',
    "checkout-web/src/lib/attestation/clientKey.ts": '''
const KIOSK_JWK: JsonWebKey = {
  kty: "EC",
  crv: "P-256",
};
''',
    # LOW-only controls
    "broker/ServiceConfiguration.java": '''
    @FieldContext(
        doc = "Specify the tls cipher the broker will use to negotiate during TLS Handshake.\\n\\n"
            + "Example:- [TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]"
    )
''',
    "mailet/Holder.java": '''
    List<X509Certificate> path = (List<X509Certificate>) result.getCertPath().getCertificates();
''',
    "keystore/IdentityStore.java": '''
            final KeyPair keyPair = generateKeyPair( algorithm.toUpperCase(), keySize );
            final String signAlgorithm = "SHA256WITH" + publicKey.getAlgorithm();
''',
    "gnupg/_util.py": '''
_user = "/tmp/python-gnupg"
# This file is part of python-gnupg, a Python interface to GnuPG.
''',
})
EXPECT += [
    ("src/lib_crypto/p256.ml", "ECC-FILE-SCOPE", None, None),          # `let sign ...` in a file named for P-256
    ("src/lib_crypto/signature.ml", "ECC-CONTEXT", None, None),        # code before a trailing OCaml comment still counts
    ("cmd/ceremony/key.go", "RSA-KEY", None, None),                    # lower-case `case "rsa":`
    ("cmd/ceremony/key.go", "ECC-KEY", None, None),                    # lower-case `case "ecdsa":`
    ("cmd/ceremony/pkcs11args.go", "RSA-KEY", None, None),             # CKM_RSA_PKCS_KEY_PAIR_GEN
    ("cmd/ceremony/pkcs11args.go", "ECC-KEY", None, None),             # CKA_EC_PARAMS
    ("cmd/ceremony/rsa.go", "RSA-CONTEXT", None, None),                # rsaExp = 65537
    ("cmd/ceremony/crl.go", "PK-UNRESOLVED", None, None),              # x509.CreateRevocationList with a signer
    ("mailet/KeyStoreHolder.java", "PK-UNRESOLVED", None, None),       # crl.verify / CMS key transport / JJWT signWith
    ("checkout-web/src/lib/attestation/clientKey.ts", "ECC-IAC", None, None),   # JWK literal `kty: "EC"`
    ("firmware/assets/devkey.bin", "ARTIFACT-ECC", 256, None),         # raw SEC1 DER EC key, no PEM armour
    ("keystore/IdentityStore.java", "PK-UNRESOLVED", None, None),      # generateKeyPair(variable alg) / "SHA256WITH" + alg
]
EXPECT_LOW += [("src/lib_crypto/p256.ml", 2),                         # nested OCaml comment
               ("src/lib_crypto/p256.mli", 2),                        # interface declaration
               ("src/lib_crypto/ed25519.ml", 2),                      # OCaml `open` is an import
               ("types/jwk.d.ts", 3),                                 # TS declaration file
               ("src/lib_crypto/signature.ml", 3),                    # OCaml comment line
               ("broker/ServiceConfiguration.java", 4),               # example cipher suite in a doc string
               ("mailet/Holder.java", 2),                             # certificate-typed cast: no key operation
               ("gnupg/_util.py", 2), ("gnupg/_util.py", 3)]          # library name in a path string / a comment

# ------------------------------------------------------------------ v1.10 (held-out round-9 gaps)
CODE.update({
    "orders-api/pkg/authz/tokens.go": '''
	key, err := jwt.ParseECPrivateKeyFromPEM(privPEM)
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	sig, err := h.service.Sign(ctx, ref, info, rand, digest, opts)
	sshPub, err := ssh.NewPublicKey(signer.Public())
''',
    "licensegen/src/main.rs": '''
    let sig = signing_key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)?;
''',
    "DocVault/ManifestSigner.cs": '''
        var sig = _signingKey.SignData(data, HashAlgorithmName.SHA512);
''',
    "fwupd/signing_service.cpp": '''
    Botan::PK_Signer signer(*manifest_key_, *rng_, "SHA-256");
''',
    "WireGuardKit/PrivateKey.swift": '''
            curve25519_generate_private_key(privateKeyBytes)
''',
    "kafka/DefaultSslEngineFactory.java": '''
    private static final List<KeyFactory> KEY_FACTORIES = keyFactories(List.of("RSA", "DSA", "EC"));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(tmfAlgorithm);
''',
    # LOW-only controls
    "twilio/rest/credential.py": '''
    def create(self, private_key=None):
        """
        :param private_key: The private key. For example, `-----BEGIN RSA PRIVATE KEY----- MIIEpQIBAAKCAQEAuyf/lNrH-----END RSA PRIVATE KEY-----`
        """
''',
    "logpipe/scrubber.rb": '''
    PEM_BLOCK = /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----.*?-----END (?:RSA |EC )?PRIVATE KEY-----/m
''',
    "salesreports/rsa_quota.py": '''
"""Quota roll-up per Regional Sales Area (RSA)."""
def generate_rsa_key_accounts(rows, key_size=2048):
''',
    "crypto/src/backend/agree.rs": '''
    pub(crate) fn name(self) -> &'static str {
        match self {
            Curve::X25519 => "X25519",
        }
    }
    pub(crate) fn encrypt_pkcs1(
        ecdh_ciphertext: &[u8],
    ) {}
''',
})
EXPECT += [
    ("orders-api/pkg/authz/tokens.go", "ECC-SIGN", None, None),        # golang-jwt ParseECPrivateKeyFromPEM
    ("orders-api/pkg/authz/tokens.go", "RSA-SIGN", None, None),        # golang-jwt SigningMethodRS256
    ("orders-api/pkg/authz/tokens.go", "PK-UNRESOLVED", None, None),   # crypto.Signer-style Sign(..., rand, digest, opts) / ssh.NewPublicKey
    ("licensegen/src/main.rs", "RSA-SIGN", None, None),                # RustCrypto Pkcs1v15Sign
    ("DocVault/ManifestSigner.cs", "PK-UNRESOLVED", None, None),       # .NET SignData with the key's algorithm
    ("fwupd/signing_service.cpp", "PK-UNRESOLVED", None, None),        # Botan PK_Signer
    ("WireGuardKit/PrivateKey.swift", "ECC-SIGN", None, None),         # C X25519 key generation
    ("kafka/DefaultSslEngineFactory.java", "ECC-KEY", None, None),     # "EC" in a key-factory list
    ("kafka/DefaultSslEngineFactory.java", "DSA-SIGN", None, None),    # "DSA" in a key-factory list
]
EXPECT_LOW += [("twilio/rest/credential.py", 4),                      # truncated example PEM in a docstring
               ("logpipe/scrubber.rb", 2),                            # PEM header inside a regex literal
               ("salesreports/rsa_quota.py", 3),                      # RSA spelled out as an acronym; name being defined
               ("crypto/src/backend/agree.rs", 4),                    # display label in `fn name()`
               ("crypto/src/backend/agree.rs", 7),                    # first line of a multi-line signature
               ("crypto/src/backend/agree.rs", 8)]                    # parameter line of a multi-line signature

# v1.10 sample-1 tuning (devcheck seed 10)
CODE.update({
    "server/lib/src/keys/object.rs": '''
pub trait KeyObjectT {
    fn jws_rs256_sign(
        &self,
        jws: &Jws,
    ) -> Result<JwsSigned, OperationError>;
}
impl KeyObjectT for KeyObjectInternal {
    fn jws_rs256_sign(
        &self,
        jws: &Jws,
    ) -> Result<JwsSigned, OperationError> {
        todo!()
    }
}
''',
    "WireGuardKitGo/wireguard.h": '''
extern int wgTurnOn(const char *settings, int32_t tun_fd);
void curve25519_generate_private_key(unsigned char private_key[32]);
''',
    "WireGuardKitGo/api-apple.go": '''
func wgTurnOn(settings *C.char, tunFd int32) int32 {
''',
    "JWT/Algorithms/LegacySigner.cs": '''
            ((RSACryptoServiceProvider)_privateKey).SignData(bytesToSign, this.HashAlgorithmName.Name);
''',
    "Billing/LicensingService.cs": '''
        if (!license.VerifyData(user, claimsPrincipal))
''',
    "server/lib/src/valueset/jws.rs": '''
    fn as_jws_key_rs256_set(&self) -> Option<&HashSet<JwsRs256Signer>> {
''',
    "transport/CertReloadMultiTest.java": '''
        writeFileAndBumpMtime(certFile, "-----BEGIN CERTIFICATE-----\\nMODIFIED\\n-----END CERTIFICATE-----\\n", baseline);
        for (int i = 0; i < 5; i++) { run(); }
        writeFileAndBumpMtime(certFile, "-----BEGIN CERTIFICATE-----\\nBAD\\n-----END CERTIFICATE-----\\n", baseline);
''',
    "auth/keyexport.js": '''
  const privatePem = `-----BEGIN PRIVATE KEY-----\\n${exportedAsBase64}\\n-----END PRIVATE KEY-----`
''',
    "transport/CertReloadTest.java": '''
        Files.writeString(certFile, "-----BEGIN CERTIFICATE-----\\nTEST_CERT_V1\\n-----END CERTIFICATE-----\\n");
''',
})
EXPECT += [("server/lib/src/keys/object.rs", "RSA-JOSE", None, None),   # impl `fn jws_rs256_sign(` (JOSE id in the name)
           ("auth/keyexport.js", "ARTIFACT-PUBLIC-KEY", None, None),
           ("JWT/Algorithms/LegacySigner.cs", "RSA-CONTEXT", None, None)]   # family mention still resolves a PK-UNRESOLVED line   # PEM armour around a runtime key value stays a claim
EXPECT_LOW += [("server/lib/src/keys/object.rs", 3),                  # trait method declaration (ends with `;`)
               ("WireGuardKitGo/wireguard.h", 2),                     # C prototype, not a call
               ("WireGuardKitGo/wireguard.h", 3),
               ("WireGuardKitGo/api-apple.go", 2),                    # Go definition of the exported entry point
               ("transport/CertReloadTest.java", 2),                  # placeholder PEM body
               ("Billing/LicensingService.cs", 2),                    # domain VerifyData(user, principal): no hash argument
               ("server/lib/src/valueset/jws.rs", 2),                 # one-line accessor: JOSE id only in name and return type
               ("transport/CertReloadMultiTest.java", 2)]             # placeholder the block parser runs on into the next block

# ------------------------------------------------------------------ v1.11 (held-out round-10 gaps)
CODE.update({
    "zkclient/NettyTls.java": """
        SslContextBuilder sslContextBuilder = SslContextBuilder.forClient();
        SSLContext serverCtx = SSLContext.getInstance(protocol);
        sslParameters.setCipherSuites(cipherSuites);
""",
    "peer/src/verify.rs": """
    let (_, parsed_cert) = X509Certificate::from_der(&cert)?;
    cert.verify_signature(None)?;
""",
    "proxy/pkg/kek/kek.go": """
	opened, ok := box.OpenAnonymous(nil, ciphertext, &public.data, &private.data)
	ok := rootCAs.AppendCertsFromPEM(data)
""",
    "notes/src/Asymmetric.ts": """
    const plaintext = this.crypto.sodiumCryptoBoxEasyDecrypt(ciphertext, nonce, senderPub, recipientSecret)
""",
    "edge-ansible/playbooks/pki.yml": """
    - name: CSR
      community.crypto.openssl_csr:
        path: /etc/pki/edge.csr
    - name: legacy key
      community.crypto.openssl_privatekey:
        type: dsa
""",
    "ledger-clj/src/ledger/auth.clj": """
  (jwt/unsign token @public-key {:alg :es256 :iss "https://login.example"})
""",
    "updater/verify.go": """
const releaseKeyDER = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZCom/bMxvt6EyF+IsEL4eDxsLhjhiJ0MfawD80oqZFrAM86INyKMIGi2ABSg19a24u/EtltcHSUgA9iLcEBuCg=="
""",
    "iot/src/csr.c": """
    if (X509_REQ_sign(req, pkey, EVP_sha256()) > 0)
""",
    "licensor/signer.py": """
    signature = key.sign(body, hashes.SHA256())
""",
    "attest/Attestation.swift": """
        let signature = try signingKey.signature(for: nonce)
""",
    # LOW-only controls
    "docs/admin/ssl.md": """
ssl.quorum.ciphersuites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
""",
    "ci/verify-ca.sh": """
cert_start="-----BEGIN CERTIFICATE-----"
""",
    "pkg/tlspolicy/policy.go": """
		cfg.CurvePreferences = nil
""",
    "agent/crypto_utils.py": """
def rsa_export_pubkey(private_key: RSAPrivateKey) -> bytes:
    return private_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
class Recorder:
    def __init__(self):
        self.priv_key: Optional[RSAPrivateKey] = None
SupportedKeyTypes = Union[RSAPublicKey, EllipticCurvePublicKey]
DEFAULT_KEYPATH = "keylime-ecdsa-key"
""",
})
EXPECT += [
    ("zkclient/NettyTls.java", "PK-UNRESOLVED", None, None),     # Netty SslContextBuilder / SSLContext / setCipherSuites
    ("peer/src/verify.rs", "PK-UNRESOLVED", None, None),         # x509-parser from_der / verify_signature
    ("proxy/pkg/kek/kek.go", "ECC-SIGN", None, None),            # NaCl box (X25519)
    ("proxy/pkg/kek/kek.go", "PK-UNRESOLVED", None, None),       # AppendCertsFromPEM
    ("notes/src/Asymmetric.ts", "ECC-SIGN", None, None),         # libsodium-named wrapper method
    ("edge-ansible/playbooks/pki.yml", "PK-UNRESOLVED", None, None),   # community.crypto module
    ("edge-ansible/playbooks/pki.yml", "DSA-SIGN", None, None),        # type: dsa
    ("ledger-clj/src/ledger/auth.clj", "ECC-JOSE", None, None),        # buddy-sign :alg :es256
    ("updater/verify.go", "ARTIFACT-ECC", None, None),                 # base64 DER SPKI in a string constant
    ("iot/src/csr.c", "PK-UNRESOLVED", None, None),                    # X509_REQ_sign
    ("licensor/signer.py", "PK-UNRESOLVED", None, None),               # key.sign(..., hashes.X())
    ("attest/Attestation.swift", "PK-UNRESOLVED", None, None),         # CryptoKit signature(for:)
]
EXPECT_LOW += [("docs/admin/ssl.md", 2),                  # cipher suites quoted in a documentation file
               ("ci/verify-ca.sh", 2),                    # PEM marker string only
               ("pkg/tlspolicy/policy.go", 2),            # curve preferences reset to nil
               ("agent/crypto_utils.py", 6),              # attribute annotation
               ("agent/crypto_utils.py", 7),              # Union type alias
               ("agent/crypto_utils.py", 8)]              # default key file name

def _sh(args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def build_corpus(root: str) -> list:
    problems = []
    for rel, body in CODE.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(body)
    for d in ("keys", "certs", "config", "lib"):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    ossl = shutil.which("openssl")
    if not ossl:
        problems.append("openssl missing: artifact expectations will fail")
        return problems
    k = lambda *a: os.path.join(root, *a)  # noqa: E731
    _sh([ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", k("keys", "server.key")])
    _sh([ossl, "req", "-x509", "-key", k("keys", "server.key"), "-subj", "/CN=selftest", "-days", "2",
         "-out", k("certs", "server.crt")])
    _sh([ossl, "x509", "-in", k("certs", "server.crt"), "-outform", "DER", "-out", k("certs", "server.der")])
    _sh([ossl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", k("keys", "ec.key"), "-subj", "/CN=selftest-ec", "-days", "2", "-out", k("certs", "ec.crt")])
    pub = subprocess.run([ossl, "pkey", "-in", k("keys", "server.key"), "-pubout"], capture_output=True).stdout.decode()
    with open(k("config", "app.yaml"), "w") as fh:  # PEM indented inside YAML
        fh.write("auth:\n  publicKey: |\n" + "".join("    " + l + "\n" for l in pub.strip().splitlines()))
    import base64 as _b64
    crt = open(k("certs", "server.crt")).read()
    os.makedirs(k("deploy"), exist_ok=True)
    with open(k("deploy", "k8s-secret.yaml"), "w") as fh:   # kubernetes.io/tls Secret: base64 of the PEM
        fh.write("kind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: " + _b64.b64encode(crt.encode()).decode() + "\n")
    with open(k("config", "idp-metadata.xml"), "w") as fh:  # SAML metadata: bare base64 DER, no PEM armour
        fh.write("<ds:X509Data><ds:X509Certificate>" + "".join(crt.strip().splitlines()[1:-1]) +
                 "</ds:X509Certificate></ds:X509Data>\n")
    der = subprocess.run([ossl, "pkey", "-in", k("keys", "server.key"), "-traditional", "-outform", "DER"],
                         capture_output=True).stdout
    os.makedirs(k("firmware"), exist_ok=True)
    with open(k("firmware", "factory_key.h"), "w") as fh:   # DER private key as a C byte array (v1.2)
        fh.write("static const unsigned char FACTORY_KEY[] = {\n    " + ", ".join(f"0x{b:02x}" for b in der) + "\n};\n")
    os.makedirs(k("firmware", "assets"), exist_ok=True)   # v1.9: raw SEC1 DER EC key in a .bin file
    _sh([ossl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-outform", "DER", "-out", k("firmware", "assets", "devkey.bin")])
    with open(k("config", "jwks.json"), "w") as fh:  # PEM with escaped newlines inside JSON
        fh.write('{"pem": "' + pub.strip().replace("\n", "\\n") + '"}\n')
    sshkg = shutil.which("ssh-keygen")
    if sshkg:
        _sh([sshkg, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", k("keys", "id_rsa")])
        _sh([sshkg, "-q", "-t", "ed25519", "-N", "", "-f", k("keys", "id_ed25519")])
        os.remove(k("keys", "id_rsa"))  # keep only the .pub for the RSA case
    else:
        problems.append("ssh-keygen missing: SSH expectations will fail")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("com/acme/Signer.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x01\x00\x0dSHA256withRSA\x00")
        z.writestr("META-INF/app.properties", "jwt.algorithm=\"RS256\"\n")
    with open(k("lib", "vendor.jar"), "wb") as fh:
        fh.write(buf.getvalue())
    return problems


def check_history(tmp: str) -> str:
    git, ossl = shutil.which("git"), shutil.which("openssl")
    if not git or not ossl:
        return "SKIP (git/openssl missing)"
    repo = os.path.join(tmp, "histrepo")
    os.makedirs(repo)
    env = ["-c", "user.email=selftest@invalid", "-c", "user.name=selftest", "-c", "commit.gpgsign=false"]
    _sh([git, "init", "-q"], cwd=repo)
    _sh([ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", os.path.join(repo, "leak.pem")])
    _sh([git, *env, "add", "."], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "add key"], cwd=repo)
    _sh([git, *env, "rm", "-q", "leak.pem"], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "remove key"], cwd=repo)
    import base64 as _b64
    k2 = os.path.join(tmp, "k2.pem")
    _sh([ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", k2])
    with open(os.path.join(repo, ".env"), "w") as fh:     # base64-wrapped PEM (v1.1)
        fh.write("JWT_KEY_B64=" + _b64.b64encode(open(k2, "rb").read()).decode() + "\n")
    _sh([git, *env, "add", "-f", ".env"], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "add env"], cwd=repo)
    _sh([git, *env, "rm", "-q", ".env"], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "remove env"], cwd=repo)
    # v1.11.2: a deleted key whose PEM has a base64 line starting with "++". Its diff line reads "+++...", which
    # v1.11.0 mistook for a file header (about 1 random key in 230 was missed). Wrap a fresh key's body so that a
    # line starts at a natural "++" (the body is re-joined before parsing, so the key stays valid).
    pp = None
    k3 = os.path.join(tmp, "k3.pem")
    for _ in range(64):                    # ~1 in 3 keys has "++" somewhere in its body
        _sh([ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", k3])
        lines = open(k3).read().strip().split("\n")
        body = "".join(lines[1:-1])
        i = body.find("++", 1)
        if i > 0:
            pp = "\n".join([lines[0], *(body[j:min(j + 64, i)] for j in range(0, i, 64)),
                            *(body[j:j + 64] for j in range(i, len(body), 64)), lines[-1]]) + "\n"
            break
    if pp is None:
        return "FAIL (could not build a key with a '++' line)"
    with open(os.path.join(repo, "plusplus.pem"), "w") as fh:
        fh.write(pp)
    _sh([git, *env, "add", "plusplus.pem"], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "add pp key"], cwd=repo)
    _sh([git, *env, "rm", "-q", "plusplus.pem"], cwd=repo)
    _sh([git, *env, "commit", "-q", "-m", "remove pp key"], cwd=repo)
    hf = history.scan_history(repo, set())
    ok = any(f.algorithm == "RSA" and f.key_size == 2048 and f.location.startswith("leak.pem") for f in hf)
    ok_b64 = any(f.algorithm == "RSA" and f.location.startswith(".env") for f in hf)
    ok_pp = any(f.algorithm == "RSA" and f.key_size == 2048 and f.location.startswith("plusplus.pem") for f in hf)
    if not ok:
        return "FAIL (deleted RSA key not found in history)"
    if not ok_pp:
        return "FAIL (deleted key with a '++' base64 line not found in history)"
    return "PASS" if ok_b64 else "FAIL (base64-wrapped key in history not found)"


def check_testssl_import(tmp: str) -> str:
    from . import testssl
    doc = [{"id": "cert_keySize <hostCert#1>", "ip": "svc.example/192.0.2.1", "port": "443", "finding": "RSA 2048 bits"},
           {"id": "cipher_x35", "ip": "svc.example/192.0.2.1", "port": "443",
            "finding": "x35     AES256-SHA                        RSA        AES         256      TLS_RSA_WITH_AES_256_CBC_SHA"},
           {"id": "FS_KEMs", "ip": "svc.example/192.0.2.1", "port": "443", "finding": "X25519MLKEM768"}]
    p = os.path.join(tmp, "t.json")
    with open(p, "w") as fh:
        json.dump(doc, fh)
    fs, _ = testssl.import_paths([p])
    got = {(f.rule_id, f.key_size, f.severity.name) for f in fs}
    want = {("TESTSSL-CERT-RSA", 2048, "CRITICAL"), ("TESTSSL-KEX-STATIC-RSA", None, "CRITICAL"), ("TESTSSL-KEX-PQ", None, "INFO")}
    return "PASS" if want <= got else f"FAIL (testssl import: got {sorted(got)})"


def run(keep: bool = False) -> int:
    tmp = tempfile.mkdtemp(prefix="rsa-2048-selftest-")
    corpus = os.path.join(tmp, "corpus")
    os.makedirs(corpus)
    problems = build_corpus(corpus)
    findings, cov = Scanner(set()).scan_tree(corpus)
    fails = []
    for path, rule, size, sev in EXPECT:
        hits = [f for f in findings if f.location == path and f.rule_id == rule
                and (size is None or f.key_size == size) and (sev is None or f.severity.name == sev)]
        status = "PASS" if hits else "MISS"
        if not hits:
            near = [(f.rule_id, f.key_size, f.severity.name) for f in findings if f.location == path]
            fails.append(f"{path} expected {rule} size={size} sev={sev}; got {near}")
        print(f"  [{status}] {path:45} {rule:20} size={size} sev={sev}")
    for neg in NEGATIVE_FILES:
        fp = [f for f in findings if f.location == neg]
        print(f"  [{'PASS' if not fp else 'FALSE+'}] {neg:45} (negative control: expect no findings)")
        if fp:
            fails.append(f"false positives in {neg}: {[(f.rule_id, f.snippet) for f in fp]}")
    for low in LOW_ONLY_FILES:
        claims = [f for f in findings if f.location == low and f.confidence.name != "LOW"]
        print(f"  [{'PASS' if not claims else 'CLAIM+'}] {low:45} (comments/docstrings: only LOW mentions allowed)")
        if claims:
            fails.append(f"claims from comments in {low}: {[(f.rule_id, f.line) for f in claims]}")
    for path, line in EXPECT_LOW:
        claims = [f for f in findings if f.location == path and f.line == line and f.confidence.name != "LOW"]
        print(f"  [{'PASS' if not claims else 'CLAIM+'}] {path + ':' + str(line):45} (error-message string: LOW only)")
        if claims:
            fails.append(f"error-message string produced claims at {path}:{line}: {[f.rule_id for f in claims]}")
    sizes = [f.key_size for f in findings if f.location == "src/py/ssh_algos.py" and f.key_size]
    if sizes:
        fails.append(f"hash name read as key size in ssh_algos.py: {sizes}")
    hist = check_history(tmp)
    print(f"  [{hist.split()[0]}] git history: deleted RSA key + base64-wrapped key + '++' line detected")
    if hist.startswith("FAIL"):
        fails.append(hist)
    ts = check_testssl_import(tmp)
    print(f"  [{ts.split()[0]}] testssl.sh import (cert, static RSA, PQ KEM)")
    if ts.startswith("FAIL"):
        fails.append(ts)
    gate_fails = check_ci_gate(tmp)
    print(f"  [{'PASS' if not gate_fails else 'FAIL'}] CI gate: baseline, suppressions, diff mode, exit codes")
    fails += gate_fails
    imp_fails = check_imports(tmp)
    print(f"  [{'PASS' if not imp_fails else 'FAIL'}] imports: CBOM (CBOMkit-shaped) and SARIF merged into findings")
    fails += imp_fails
    print(f"\ncorpus: {corpus}" if keep else "")
    if not keep:
        shutil.rmtree(tmp, ignore_errors=True)
    for p in problems:
        print("WARNING:", p)
    if fails:
        print(f"\nSELFTEST FAILED: {len(fails)} problem(s)")
        for f in fails:
            print("  -", f)
        return 1
    print(f"\nSELFTEST PASSED: {len(EXPECT)} detections, {len(NEGATIVE_FILES)} negative controls, "
          f"{len(LOW_ONLY_FILES)} comment control, history check (incl. base64-wrapped, '++' line), testssl import, "
          f"CI gate, CBOM/SARIF import.")
    return 0


# ---------------------------------------------------------------- v1.12: CI gate and imports

def _cli(argv) -> tuple:
    """Run the CLI quietly; returns (exit code, findings.json document or None)."""
    from . import cli
    out = argv[argv.index("--out") + 1]
    buf, err = io.StringIO(), io.StringIO()
    old = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf, err
    try:
        rc = cli.main(argv)
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else 1
    finally:
        sys.stdout, sys.stderr = old
    fj = os.path.join(out, "findings.json")
    doc = json.load(open(fj)) if os.path.exists(fj) else None
    if os.path.exists(fj):
        os.remove(fj)
    return rc, doc


def _w(root: str, rel: str, text: str) -> None:
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)


def check_ci_gate(tmp: str) -> list:
    """Baseline (line-independent), inline and file suppressions (reason required, expiry), diff mode, exit codes."""
    repo, out = os.path.join(tmp, "gate-repo"), os.path.join(tmp, "gate-out")
    fails = []
    rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size={})\n"
    _w(repo, "src/a.py", rsa.format(2048))
    _w(repo, "deploy/kms.tf", 'resource "aws_kms_key" "s" {\n  customer_master_key_spec = "ECC_NIST_P256"\n}\n')
    _w(repo, "README.txt", "hello\n")
    base, sup = os.path.join(tmp, "baseline.json"), os.path.join(tmp, "sup.json")

    def scan(*extra):
        return _cli(["scan", repo, "--profile", "ci", "--out", out, *extra])

    def expect(label, got, want):
        if got != want:
            fails.append(f"ci gate: {label}: expected {want}, got {got}")

    rc, _ = scan()
    expect("no baseline exits 1", rc, 1)
    _cli(["scan", repo, "--out", out, "--write-baseline", base])
    rc, _ = scan("--baseline", base)
    expect("everything baselined exits 0", rc, 0)
    _w(repo, "src/a.py", "\n\n\n" + rsa.format(2048))                    # code above moves
    rc, _ = scan("--baseline", base)
    expect("baseline survives line shifts", rc, 0)
    _w(repo, "src/b.py", rsa.format(1024))
    rc, doc = scan("--baseline", base)
    expect("new finding fails the gate", rc, 1)
    if doc:
        new = [f for t in doc["targets"] for f in t["findings"] if f["location"] == "src/b.py" and f["confidence"] != "LOW"]
        expect("new finding is not baselined", bool(new) and not any(f["baselined"] for f in new), True)
    _w(repo, "src/b.py", rsa.format(1024).replace("1024)", "1024)  # rsa-2048-audit: ignore"))
    rc, _ = scan("--baseline", base)
    expect("inline ignore without a reason is not applied", rc, 1)
    _w(repo, "src/b.py", rsa.format(1024).replace("1024)", "1024)  # rsa-2048-audit: ignore legacy HSM, TICKET-1"))
    rc, doc = scan("--baseline", base)
    expect("inline ignore with a reason", rc, 0)
    rc, _ = scan("--baseline", base, "--ignore-repo-suppressions")
    expect("--ignore-repo-suppressions", rc, 1)
    _w(repo, "src/b.py", rsa.format(1024))
    with open(sup, "w") as fh:
        json.dump({"suppressions": [{"path": "src/b.py"},                                        # no reason: ignored
                                    {"path": "src/b.py", "reason": "x", "expires": "2000-01-01"}]}, fh)
    rc, _ = scan("--baseline", base, "--suppressions", sup)
    expect("suppression without reason or expired is not applied", rc, 1)
    with open(sup, "w") as fh:
        json.dump({"suppressions": [{"path": "src/*.py", "algorithm": "RSA", "reason": "reviewed"},
                                    {"path": "deploy/*", "reason": "platform team"}]}, fh)
    rc, doc = scan("--suppressions", sup)
    expect("suppression file applied", rc, 0)
    if doc:
        expect("fully suppressed target leaves MIGRATE", doc["targets"][0]["verdict"] in ("REVIEW", "NO EXPOSURE DETECTED"), True)
    if os.path.exists(os.path.join(repo, ".git")) or shutil.which("git"):
        g = lambda *a: subprocess.run(["git", "-C", repo, "-c", "user.email=s@t", "-c", "user.name=s", *a],
                                      capture_output=True)
        os.remove(os.path.join(repo, "src/b.py"))
        g("init", "-q", "-b", "main"); g("add", "-A"); g("commit", "-qm", "base")
        g("checkout", "-qb", "feature")
        _w(repo, "README.txt", "changed\n")
        rc, doc = scan("--changed-since", "main")
        expect("diff with no crypto change exits 0", rc, 0)
        if doc:
            expect("findings outside the diff are marked", all(f["in_diff"] is False for t in doc["targets"]
                                                               for f in t["findings"]), True)
        _w(repo, "src/b.py", rsa.format(1024))                                  # untracked new file
        rc, _ = scan("--changed-since", "main")
        expect("diff with a new crypto file exits 1", rc, 1)
        rc, _ = scan("--changed-since", "no-such-ref")
        expect("unknown ref fails safe (exit 1)", rc, 1)
    rc, _ = scan("--baseline", os.path.join(tmp, "missing.json"))
    expect("bad --baseline is a usage error (exit 2)", rc, 2)
    return fails


def check_imports(tmp: str) -> list:
    """CBOM (CBOMkit-shaped) and SARIF imports: new sites, corroboration, PUBLIC-KEY refinement, skips."""
    repo, out = os.path.join(tmp, "imp-repo"), os.path.join(tmp, "imp-out")
    fails = []
    _w(repo, "src/main/java/Svc.java", "class Svc {\n  void f(Conf c) {\n    Keys k = factory.create(c);\n  }\n}\n")
    _w(repo, "src/main/java/Loader.java", "class Loader {\n  KeyFactory kf = KeyFactory.getInstance(alg);\n}\n")
    _w(repo, "app/sign.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                            "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    _w(repo, "app/token.py", "def mint(claims, key):\n    return encoder(claims, key)\n")
    occ = lambda loc, line: {"evidence": {"occurrences": [{"location": loc, "line": line}]}}
    cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"tools": {"services": [{"name": "CBOMkit"}]}},
            "components": [
                {"type": "cryptographic-asset", "bom-ref": "a1", "name": "RSA-2048", **occ("repo-root/src/main/java/Svc.java", 3),
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke",
                                                                                       "parameterSetIdentifier": "2048"}}},
                {"type": "cryptographic-asset", "bom-ref": "a2", "name": "EC", **occ("src/main/java/Loader.java", 2),
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}},
                {"type": "cryptographic-asset", "bom-ref": "a3", "name": "RSA", **occ("app/sign.py", 2),
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}},
                {"type": "cryptographic-asset", "bom-ref": "h1", "name": "SHA-256", **occ("app/sign.py", 1),
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}}]}
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep", "rules": [
        {"id": "jwt-rs256", "shortDescription": {"text": "JWT signed with RS256 (RSA)"}},
        {"id": "md5", "shortDescription": {"text": "Use of MD5"}}]}},
        "results": [
            {"ruleId": "jwt-rs256", "message": {"text": "token signed with RSA"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/token.py"}, "region": {"startLine": 2}}}]},
            {"ruleId": "md5", "message": {"text": "md5"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/token.py"}, "region": {"startLine": 1}}}]},
            {"ruleId": "jwt-rs256", "message": {"text": "x"}, "suppressions": [{"kind": "inSource"}],
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/token.py"}, "region": {"startLine": 1}}}]}]}]}
    cf, sf = os.path.join(tmp, "in.cbom.json"), os.path.join(tmp, "in.sarif")
    json.dump(cbom, open(cf, "w"))
    json.dump(sarif, open(sf, "w"))
    rc, plain = _cli(["scan", repo, "--out", out])
    rc, doc = _cli(["scan", repo, "--out", out, "--import-cbom", cf, "--import-sarif", sf])
    if not doc or not plain:
        return [f"imports: scan failed (exit {rc})"]
    fs = doc["targets"][0]["findings"]
    at = lambda loc, line: [f for f in fs if f["location"] == loc and f["line"] == line]

    def expect(label, ok):
        if not ok:
            fails.append(f"imports: {label}")

    svc = at("src/main/java/Svc.java", 3)
    expect("CBOM adds a site the scanner missed (repo-root path prefix resolved)",
           any(f["origin"] == "cbom:CBOMkit" and f["algorithm"] == "RSA" and f["key_size"] == 2048
               and f["severity"] == "CRITICAL" for f in svc))
    sign = [f for f in fs if f["location"] == "app/sign.py" and f["algorithm"] == "RSA"]
    expect("CBOM corroborates instead of duplicating",
           all(f["origin"] == "rsa-2048-audit" for f in sign) and any("cbom:CBOMkit" in f["corroborated_by"] for f in sign))
    loader = at("src/main/java/Loader.java", 2)
    plain_loader = [f for f in plain["targets"][0]["findings"] if f["location"] == "src/main/java/Loader.java"]
    if any(f["algorithm"] == "PUBLIC-KEY" for f in plain_loader):
        expect("unresolved PUBLIC-KEY refined to the CBOM's family", any(f["algorithm"] == "ECC" for f in loader))
    expect("hash components skipped", not any(f["location"] == "app/sign.py" and f["line"] == 1 and f["origin"] != "rsa-2048-audit"
                                              for f in fs))
    tok = [f for f in fs if f["location"] == "app/token.py"]
    expect("SARIF result naming RSA imported as a signature",
           any(f["origin"] == "sarif:Semgrep" and f["algorithm"] == "RSA" and f["usage"].startswith("signature") for f in tok))
    expect("SARIF results without a family, or suppressed, skipped", all(f["line"] == 2 for f in tok))
    imp = {i["kind"]: i for i in doc["meta"]["ci_gate"]["imports"]}
    expect("import accounting", imp.get("cbom", {}).get("skipped_not_public_key") == 1
           and imp.get("sarif", {}).get("skipped_not_public_key") == 2)
    own = os.path.join(out, "results.sarif")
    _cli(["scan", repo, "--out", out, "--formats", "sarif"])
    rc, _ = _cli(["scan", repo, "--out", out, "--import-sarif", own])
    expect("re-importing our own SARIF is refused (exit 2)", rc == 2)
    return fails


if __name__ == "__main__":
    sys.exit(run("--keep" in sys.argv))
