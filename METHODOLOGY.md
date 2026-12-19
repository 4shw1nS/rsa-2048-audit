# Auditing for PQC migration when RSA-2048 is assumed broken

## 1. What we are actually trying to answer

"Does this codebase need to migrate to PQC?" is four separate questions. A credible audit answers all four, for every system:

| # | Question | Why it matters |
|---|---|---|
| 1 | **Where** does public-key cryptography happen? | You cannot migrate what you have not inventoried. Most of it is *not* in your own source code. |
| 2 | **Which** of it is quantum-vulnerable, and how badly? | RSA ≤ 2048 is broken *now* under the assumption. RSA-3072/4096, ECC (ECDSA, ECDH, Ed25519, X25519), DH and DSA all fall to the same attack (Shor) and are next. |
| 3 | **Who** has to make the change? | Code, config, dependency upgrade, infrastructure/IaC, key/cert re-issuance, or a vendor. "Needs a change" means different things for each. |
| 4 | **How urgent** is each finding? | Key exchange and encryption are *retroactively* broken: traffic and data recorded in the past can now be decrypted ("harvest now, decrypt later", HNDL). Signatures are broken *going forward*: forgery of tokens, certificates, firmware and code. |

## 2. Why no single technique is foolproof, and what is

Every individual technique has blind spots:

- **grep or SAST** misses crypto that's chosen by config, done by a library, compiled into a binary, or terminated by a load balancer.
- **SBOM or dependency scanning** says a library is *present*, not which algorithm it's used with.
- **Certificate scanning** misses code that generates keys at runtime.
- **Network scanning** misses everything that isn't listening.

The closest thing to foolproof is **defence in depth with explicit accounting**. Use several independent detection layers, each covering the others' blind spots. Be conservative when unsure. Report everything you did *not* look at. And prove the detectors work before trusting a clean result.

| Layer | Catches | Misses (covered by) |
|---|---|---|
| **1. Source, config, IaC rules** (any text file, any language) | API calls (`KeyPairGenerator.getInstance("RSA")`, `rsa.GenerateKey`, `RSA_generate_key_ex`, `RSA.Create`, WebCrypto, iOS/Android keychain), JOSE `RS256`/`ES256`, CLI (`openssl genrsa`, `ssh-keygen -t rsa`, `keytool -keyalg RSA`), cloud key specs (`RSA_2048`, `RSA_SIGN_PSS_2048_SHA256`, `key_type = "RSA"`), cert-manager, cipher suites, OIDs | Crypto inside libraries/binaries (3, 4); runtime-chosen algorithms (6) |
| **2. Dependencies** (manifests *and lockfiles*, so transitive deps too) | Every crypto, TLS, JWT and SSH library in any ecosystem, plus PQC libraries present | Which algorithm is used (1); vendored copies (4) |
| **3. Key and certificate material** (PEM anywhere, including inside YAML/JSON/strings; DER; PKCS#12; JKS; SSH keys; OpenSSH private keys) | The *actual* algorithm and key size, CA vs leaf, expiry, committed private keys | Password-protected stores (reported for manual review) |
| **4. Binaries and archives** (byte signatures; jars/wars/zips/tars opened recursively; text members re-scanned with layer 1) | Embedded DER keys/certs (OID byte patterns), linked crypto symbols, bundled OpenSSL versions, Java class constants | Stripped, packed or obfuscated binaries (vendor attestation) |
| **5. Git history** | Private keys committed and later "deleted" (still in every clone and fork) | Shallow clones (reported) |
| **6. Live endpoints** (TLS, STARTTLS, SSH, JWKS; optional testssl.sh) | Ground truth: negotiated key exchange (is `X25519MLKEM768` actually used?), full served cert chain including RSA cross-signs, **what the server still accepts** (a second RSA leaf certificate, static-RSA suites, classical-only groups, TLS < 1.2, classical SSH kex), SSH host keys, IdP token-signing keys. `--testssl` / `--import-testssl` merge testssl.sh's full enumeration | Internal-only endpoints you didn't list |
| **7. Outside-the-repo inventory** (cloud KMS, cert managers, HSMs, CAs, IdPs, vendors; see §6) | Keys that never touch a repository | What vendors won't disclose (contractual attestation) |

### Conservative defaults (deliberate over-reporting)

- **Unknown RSA key size is treated as 2048** and rated CRITICAL. 2048 is the default in OpenSSL, JCA, .NET, Go examples, cert-manager, most cloud consoles and older `ssh-keygen`.
- **Key material whose algorithm can't be determined** is treated the same way: assumed RSA-2048 and rated CRITICAL. Examples are a password-protected keystore and an unparsable blob.
- **Asymmetric crypto whose algorithm the code doesn't name** is reported as *unresolved* and, like undetermined key material, assumed to be RSA-2048 (CRITICAL, MIGRATE NOW). It is never left silent. Examples: `KeyPairGenerator.getInstance(variable)`, reflection, dynamic import, and generic key loaders/serialisers such as `load_pem_private_key`, `x509.ParsePKCS8PrivateKey`, `PKCS8EncodedKeySpec` and `openssl_pkey_get_private`, where the stored data decides the algorithm. (Before v1.3 these were rated MIGRATE. A site that really holds an EC key is therefore over-rated, never missed.)
- **A target that could not be scanned** (clone failed, unreachable endpoint) is reported as **NOT SCANNED**, never as clean.
- **Every skipped file** (too large, unreadable, password-protected) is listed in the coverage section.
- **Test and docs findings are always listed**, but they never drive a MIGRATE verdict on their own.
- **Mentions in comments, docstrings and import lines are listed at LOW confidence.** They're not usage claims, so they never drive a verdict. Key material inside a comment still counts.
- **"Relies on platform TLS"** counts only URL string literals in real code. Documentation links, schema URLs, manifests and config files don't count, so a repository without crypto can come out NO EXPOSURE DETECTED.

### Proving the auditor works

A clean result only counts if the detectors are proven on the same machine and tool versions:

```bash
python3 -m rsa2048_audit selftest
```

The self-test generates real RSA-2048, EC P-256, Ed25519 and SSH keys, certificates (PEM, DER, indented PEM in YAML, escaped PEM in JSON), a vendored `.jar` with an RSA class constant, code samples in 11 languages and IaC, and a git repo with a deleted private key. It then requires all 148 of its detections, a negative control with zero findings, and a comments-only file that produces no usage claims. It also requires a deleted key and a base64-wrapped key to be found in git history, and a testssl.sh import to parse. If it fails, don't trust the audit.

## 3. The decision procedure (the verdict)

Applied per target (repo, path or endpoint set):

```
if target could not be acquired / read              -> NOT SCANNED   (treat as at-risk)
elif any production finding, confidence >= MEDIUM,
     with RSA <= 2048 or RSA of unknown size         -> MIGRATE NOW
elif any production finding, confidence >= MEDIUM,
     with ECC / DH / DSA / RSA > 2048                -> MIGRATE
elif any weak signal (bare mention, library present,
     binary string, test/docs-only, platform TLS)    -> REVIEW        (a human confirms)
else                                                 -> NO EXPOSURE DETECTED (read the blind-spots list)
```

"Production" includes vendored third-party code and private keys in git history.
Each MIGRATE verdict comes with **who must change** (CODE / CONFIG / DEPENDENCY / INFRA-IaC / KEY-CERT MATERIAL / VENDOR-BINARY / RUNTIME-ENDPOINT) and an **HNDL count**: the findings where past data is already exposed.

## 4. Adapting to who is running the audit

| Who | What they need | Command |
|---|---|---|
| **Developer**, one repo | "Do I need to change my code, and where?" | `python3 -m rsa2048_audit scan .` |
| **Team lead**, a handful of services | Per-service verdicts, change owners, history, SARIF | `python3 -m rsa2048_audit scan svc-a svc-b --profile team --endpoints hosts.txt` |
| **Security / platform team**, whole org | Portfolio view, CBOM, every repo including clone failures | `python3 -m rsa2048_audit scan --profile org --github-org ACME --endpoints hosts.txt` |
| Same, non-GitHub forge | Export the repo list from GitLab/Bitbucket/Azure DevOps | `python3 -m rsa2048_audit scan --profile org --repos-file repos.txt` |
| **CI pipeline** | Block new RSA-2048 from merging; track the CBOM over time | `python3 -m rsa2048_audit scan . --profile ci` (exit 1 on CRITICAL, 2 if not scanned) |
| **Release, ops or SRE** | What's actually negotiated in production | `python3 -m rsa2048_audit scan --endpoints prod-endpoints.txt` |
| **Container or firmware owner** | Crypto inside built artifacts | `docker export $(docker create IMAGE) \| tar -x -C img/` then `python3 -m rsa2048_audit scan img/` |

## 5. Prioritising what comes back

Use Mosca's inequality per data flow: if *(how long the data must stay secret)* + *(how long migration takes)* > *(time until it can be broken)*, you're already late. With RSA-2048 assumed broken, the right side is zero for RSA-2048, so order the work by blast radius:

1. **Private keys in repos or history.** Rotate immediately. This is independent of PQC.
2. **HNDL-exposed key exchange and encryption** (RSA key transport, static-RSA TLS suites, RSA-OAEP-wrapped data keys, ECDH without ML-KEM). Enable hybrid ML-KEM, then **re-encrypt or rotate whatever those keys protected**. Recorded ciphertext is already readable.
3. **Roots of trust and long-lived signatures**: CA certificates, code and firmware signing, IdP token-signing keys (JWKS), SSH CAs and host keys, document signing. Forgeries here compromise everything downstream.
4. **Short-lived authentication** (session JWTs, mTLS leaf certs). Shorten lifetimes now and migrate with the PKI.
5. **Everything else** with RSA > 2048 or ECC. It's on the same clock, just next in line.

## 6. Outside-the-repo inventory (layer 7)

Run these read-only commands to find keys that never touch a repository, then add their endpoints to `--endpoints`.

```bash
# AWS: KMS asymmetric keys, ACM certificates, IAM server certs, load balancer TLS policies
aws kms list-keys --query 'Keys[].KeyId' --output text | xargs -n1 -I{} aws kms describe-key --key-id {} \
  --query 'KeyMetadata.[KeyId,KeySpec,KeyUsage,KeyState]' --output text | grep -E 'RSA|ECC'
aws acm list-certificates --includes keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1 \
  --query 'CertificateSummaryList[].[DomainName,KeyAlgorithm]' --output text
aws iam list-server-certificates
aws elbv2 describe-listeners --load-balancer-arn <arn> --query 'Listeners[].SslPolicy'   # want a PQ-hybrid TLS 1.3 policy

# GCP: Cloud KMS key versions and Certificate Manager
gcloud kms keys list --keyring <ring> --location <loc> --format='table(name,versionTemplate.algorithm)'
gcloud certificate-manager certificates list

# Azure: Key Vault keys and certificates
az keyvault key list --vault-name <v> --query '[].{kid:kid,kty:kty}'
az keyvault certificate list --vault-name <v>

# Kubernetes: every TLS secret in the cluster
mkdir -p k8s-certs && kubectl get secrets -A --field-selector type=kubernetes.io/tls -o json \
 | jq -r '.items[] | .metadata.namespace + "_" + .metadata.name + " " + .data["tls.crt"]' \
 | while read n c; do echo "$c" | base64 -d > "k8s-certs/$n.crt"; done
python3 -m rsa2048_audit scan k8s-certs

# Identity providers: token-signing keys (add as jwks+https://.../jwks.json in --endpoints)
# HSMs, Vault PKI, internal CAs, payment HSMs, smart cards/TPM, SaaS vendors: ask for a written PQC roadmap.
```

## 7. Remediation mapping

| Finding | Replace with | Notes |
|---|---|---|
| RSA/ECDH/DH key exchange in TLS | **Hybrid `X25519MLKEM768`** (TLS 1.3) | OpenSSL ≥ 3.5, BoringSSL, Go ≥ 1.24, rustls, and major CDNs and LBs support it; check your exact runtime version. Needs TLS 1.3. |
| RSA-OAEP / RSA key transport / envelope encryption | **ML-KEM-768** (FIPS 203), hybrid during transition | Re-encrypt data whose keys were wrapped with RSA. |
| RSA/ECDSA/EdDSA signatures, JWT RS*/PS*/ES* | **ML-DSA-65** (FIPS 204) | Composite or hybrid certificates during transition. Shorten token lifetimes now. |
| Root CAs, firmware and code signing (long-lived) | **SLH-DSA** (FIPS 205) or **LMS/XMSS** (SP 800-208) | Longest lead time, so start first. |
| SSH key exchange | `mlkem768x25519-sha256` (OpenSSH ≥ 9.9, default in 10.x) or `sntrup761x25519-sha512` | Host and user key signatures stay classical until PQ SSH signatures are standardised. |
| Committed private keys | Rotate, move to a secret store or HSM, then purge history | Do this regardless of PQC. |
| Interim, while PQC isn't yet possible | RSA ≥ 3072 and shorter lifetimes | **A stopgap only**: larger RSA falls to the same attack. |

Build **crypto-agility** while you're in there: centralise algorithm selection in one module or config, and stop hardcoding algorithm names at call sites. The next migration then becomes a config change.

## 8. Keeping it true over time

- Run `--profile ci` on every PR, so new RSA-2048 can't merge.
- Store `cbom.cdx.json` (CycloneDX 1.6 CBOM) per release, and diff it to track migration progress.
- Re-run `--endpoints` after every infrastructure change: the negotiated group is the ground truth.
- Re-run `selftest` whenever the tool, OpenSSL or the OS is upgraded.
