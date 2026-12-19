# rsa-2048-audit

[![ci](https://github.com/4shw1nS/rsa-2048-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/4shw1nS/rsa-2048-audit/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/4shw1nS/rsa-2048-audit)](https://github.com/4shw1nS/rsa-2048-audit/releases) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**One scan, one answer: does this system need to migrate to post-quantum cryptography, and who has to change what?**

rsa-2048-audit assumes RSA-2048 is already broken. It turns a system's source code, config, dependencies, keys and certificates, binaries, git history and live endpoints into **one migration verdict per target**. Every finding names its owner (code, config, dependency, infrastructure, key material, vendor or endpoint) and says whether recorded traffic or data is already exposed ("harvest now, decrypt later"). It covers RSA of every size and the other public-key algorithms a quantum computer breaks the same way: elliptic-curve crypto, Diffie-Hellman and DSA.

## Why use it rather than an existing tool

Most open-source tools answer one part of the question. CBOMkit inventories Java and Python source, testssl.sh and ssh-audit probe endpoints, gitleaks finds deleted keys, and SBOM tools list libraries. To get a migration decision out of them, you have to run several and merge the results by hand. This tool does that merge for you, and on code it had never seen it found more than the other quantum-readiness scanners did:

| On held-out code it had never seen (final round) | rsa-2048-audit | QuantumTrace | qscout | CBOMkit |
|---|---|---|---|---|
| Independently planted crypto found | **240/252 (95%)** | 68/252 (27%) | 28/252 (11%) | not run on canaries |
| Look-alike decoys wrongly flagged | 0/28 | 0/28 | 0/28 | not run on canaries |
| Real targets wrongly called clean | **none** | not measured | not measured | not measured |
| Scans without building the code | **yes, any language** | yes | yes | needs a Java/Python build; failed on several targets |
| Binaries, git history and live endpoints in the same verdict | **yes** | endpoints only | no | no |

- **Breadth in one verdict.** Six detection layers (source and config, dependencies, keys and certificates, binaries and archives, git history, live endpoints) feed a single MIGRATE NOW / MIGRATE / REVIEW / clean answer per system. If a target can't be scanned, it reads NOT SCANNED, never clean.
- **Built for the decision, not just the inventory.** Every finding has an owner and an urgency. Anything it can't settle is reported, not dropped: RSA of unknown size counts as 2048, and unresolved key material counts as RSA-2048. Every report lists its coverage and its blind spots.
- **Proves itself.** `selftest` checks 148 detections on your machine before you trust a clean result.
- **No dependencies, any language.** It needs only Python 3.9 or later, matches the identifiers every stack has to use, and never builds or runs the code it scans.
- **Ready for CI from day one.** Baselines, pull-request diff mode and reasoned suppressions let a team turn on the gate before migrating, then block only *new* quantum-vulnerable crypto. It ships as a GitHub Action, a Docker image and a pip package.
- **Works with the tools you already run.** Import CBOMkit's CBOM or Semgrep and CodeQL SARIF. Their findings join the same verdict, and sites both tools found are corroborated rather than duplicated.
- **Honest numbers.** It was evaluated on code it had never seen, against pass/fail criteria fixed in advance, and its failures are published ([EVALUATION.md](EVALUATION.md)).

**When to use something else alongside it:**

- **Exact line-by-line findings:** CBOMkit was more precise (12/12 against 163/196 for this tool). About 1 source finding in 6 from this tool is wrong on unfamiliar code. Run CBOMkit too and import its CBOM.
- **Algorithms chosen by configuration or by the key object:** use CodeQL- or Semgrep-style data-flow analysis, and import its SARIF. This pattern scanner often misses those sites on its own.
- **Full TLS cipher enumeration:** testssl.sh goes further, and this tool can import its results into the same verdict.
- **Not a complete inventory:** treat the findings as a starting point. It found roughly half of the real crypto sites in exhaustive audits.

> **Status:** v1.12.0. Detection is frozen at the evaluated version: v1.12 adds the CI gate and imports, and finds exactly what v1.11 finds. CI runs the selftest on Linux (Python 3.10–3.13) and macOS (Python 3.9–3.13), builds and tests the Docker image, and checks that the GitHub Action fails a build containing RSA-2048. It has also been run on macOS with Python 3.14–3.15. Windows is not tested.

---

## Contents

1. [Why use it rather than an existing tool](#why-use-it-rather-than-an-existing-tool)
2. [Install](#install)
3. [Quick start](#quick-start)
4. [Scanning scenarios](#scanning-scenarios)
5. [Profiles](#profiles)
6. [Command reference](#command-reference)
7. [Reading the results](#reading-the-results)
8. [Using it in CI](#using-it-in-ci)
9. [Combining with other tools](#combining-with-other-tools)
10. [A suggested workflow](#a-suggested-workflow)
11. [Accuracy and known limits](#accuracy-and-known-limits)
12. [Safety notes](#safety-notes)
13. [Further reading](#further-reading)

---

## Install

It needs only Python 3.9 or later, with no third-party packages. Pick one way to get it:

```bash
# 1. As a command (recommended)
pipx install git+https://github.com/4shw1nS/rsa-2048-audit@v1.12.0        # or: pip install git+https://github.com/4shw1nS/rsa-2048-audit@v1.12.0
rsa-2048-audit selftest

# 2. In place, without installing
git clone https://github.com/4shw1nS/rsa-2048-audit rsa-2048-audit && cd rsa-2048-audit
./rsa-2048-audit selftest

# 3. In a container (openssl, git and ssh included)
docker build -t rsa-2048-audit .
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" rsa-2048-audit scan /src

# 4. In GitHub Actions: see "Using it in CI" below
```

`./rsa-2048-audit` is a small launcher for `python3 -m rsa2048_audit`, because Python package names can't contain hyphens. All forms behave the same; the examples below use `./rsa-2048-audit`.

**Optional tools.** The scanner runs without these tools, and it tells you which layers it skipped when one is missing. The Docker image includes all of them except `gh` and `testssl.sh`.

| Tool | Used for | If missing |
|---|---|---|
| `openssl` (1.1.1 or later; 3.5 or later to see ML-KEM) | key sizes from PEM/DER, TLS probing, certificate parsing | key sizes become "unknown" (treated as 2048), and no TLS probing |
| `git` | cloning remote repos, `--history`, `--changed-since` | local paths only, no history, no diff mode |
| `ssh-keyscan`, `ssh` | SSH host keys and key exchange on `ssh://` endpoints | SSH endpoints are not probed |
| `gh` (authenticated) | `--github-org` | use `--repos-file` instead |
| `testssl.sh` | `--testssl`: full cipher and group enumeration | basic probing only |

---

## Quick start

```bash
./rsa-2048-audit selftest              # 1. prove the detectors work on this machine (~1-2 s)
./rsa-2048-audit scan /path/to/repo    # 2. scan one repository
open rsa-2048-audit-report/report.md   # 3. read the verdict and findings
```

The console prints one line per target:

```
TARGET                                   VERDICT                CRIT  HIGH  MED   LOW
repo                                     MIGRATE NOW            3     1     0     0

reports: rsa-2048-audit-report/findings.json, rsa-2048-audit-report/report.md
layers NOT run: git history (use --history / --profile team|org); live endpoints (use --endpoints)
```

Always read the `layers NOT run` line. A clean verdict only covers the layers that actually ran.

---

## Scanning scenarios

### One repository (developer)

```bash
./rsa-2048-audit scan .
./rsa-2048-audit scan ~/src/payments-service --history     # also search git history for deleted keys
```

### Several repositories and production endpoints (team)

```bash
./rsa-2048-audit scan ../svc-a ../svc-b --profile team --endpoints endpoints.txt
```

### A whole organisation

```bash
# Every repo in a GitHub org (run `gh auth login` first). Archived repos and forks are skipped unless asked for.
./rsa-2048-audit scan --profile org --github-org ACME --endpoints endpoints.txt
./rsa-2048-audit scan --profile org --github-org ACME --include-archived --include-forks

# Any forge (GitLab, Bitbucket, Azure DevOps, Gerrit, self-hosted): list git URLs or local paths, one per line
./rsa-2048-audit scan --profile org --repos-file repos.txt
```

Remote repos are cloned into `--workdir` (default `rsa-2048-audit-work/`), and an existing clone is reused. If a clone fails, that repo is reported as **NOT SCANNED**, never as clean.

### Live endpoints

Create a file with one endpoint per line. Probe only systems you are authorised to test.

```
api.example.com                                          # TLS on :443
internal-lb.example.com:8443                             # TLS on a custom port
smtp://mail.example.com:587                              # STARTTLS: smtp imap pop3 ftp ldap postgres mysql xmpp
ssh://bastion.example.com                                # SSH host keys and key exchange
jwks+https://login.example.com/.well-known/jwks.json     # identity-provider / API token-signing keys
```

```bash
./rsa-2048-audit scan --endpoints endpoints.txt
```

For each TLS endpoint the probe does more than one default handshake. It also asks what the server still **accepts**:

- a second, RSA-only (or ECDSA-only) certificate
- static-RSA key exchange
- classical-only key-exchange groups while ML-KEM is offered
- TLS 1.0 and 1.1

For SSH it checks the host keys and whether classical key exchange is still accepted.

For a full cipher enumeration, let it run testssl.sh, or import results you already have:

```bash
./rsa-2048-audit scan --endpoints endpoints.txt --testssl                         # runs testssl.sh if it is installed
./rsa-2048-audit scan --import-testssl results/ --import-testssl host.json         # testssl.sh --jsonfile / --jsonfile-pretty output
```

### Container images, firmware and other artefacts

The scanner opens jars, wars, zips and tars recursively. It parses key and certificate files and looks for embedded keys, OIDs and crypto library symbols in binaries. To scan a container image, export its filesystem first:

```bash
mkdir img && docker export "$(docker create my/image:tag)" | tar -x -C img
./rsa-2048-audit scan img
```

### Excluding paths

```bash
./rsa-2048-audit scan . --exclude '^vendor/' --exclude '\.min\.js$'
```

`--exclude` takes a regular expression matched against paths relative to the target, and you can repeat it. Excluded paths are recorded in the report as a coverage gap, so nobody mistakes them for clean.

### Weak symmetric crypto (optional)

```bash
./rsa-2048-audit scan . --symmetric      # also flag DES, RC4, MD5, SHA-1, AES-128
```

These findings are classical hygiene, not quantum-breakable public-key crypto, so they are reported at LOW.

---

## Profiles

`--profile` sets sensible defaults for whoever is running the scan. Any flag you pass explicitly overrides the profile.

| Profile | Report formats | Git history | Exit code on findings | Parallel workers |
|---|---|---|---|---|
| `dev` (default) | md, json | off | always 0 | 4 |
| `team` | md, json, sarif, cbom | on | always 0 | 8 |
| `org` | md, json, sarif, cbom | on | always 0 | 16 |
| `ci` | sarif, json, md | off | 1 on CRITICAL production findings | 4 |

---

## Command reference

```
./rsa-2048-audit selftest [--keep]
./rsa-2048-audit scan [paths ...] [options]
```

**`selftest`** generates a corpus of known-vulnerable samples in a temporary directory and checks every layer against it: source rules, key and certificate parsing, binaries, git history and testssl.sh import. It also runs negative and comment controls that must *not* fire. `--keep` keeps the generated corpus so you can inspect it. Run it on every new machine or Python version before you trust a NO EXPOSURE verdict.

**`scan`** options:

| Option | Default | What it does |
|---|---|---|
| `paths ...` | `.` | Local directories to scan. Each one becomes a target. |
| `--profile {dev,team,org,ci}` | `dev` | Sets defaults (see [Profiles](#profiles)). |
| `--repos-file FILE` | | Git URLs or local paths, one per line, from any forge. |
| `--github-org ORG` | | Every repo in a GitHub organisation. Needs `gh`, authenticated. |
| `--include-archived`, `--include-forks` | off | With `--github-org`: also scan archived repos and forks. |
| `--endpoints FILE` | | Endpoints to probe (format above). |
| `--testssl` | off | With `--endpoints`: also run testssl.sh on each TLS endpoint and merge the results. |
| `--import-testssl PATH` | | Merge existing testssl.sh JSON (a file or a directory). Repeatable. |
| `--history` / `--no-history` | per profile | Search the full git history for keys and certificates that were committed and later deleted. Needs a full clone, not a shallow one. |
| `--symmetric` | off | Also flag weak symmetric ciphers and hashes. |
| `--exclude REGEX` | | Skip matching relative paths. Repeatable, and recorded as a coverage gap. |
| `--max-text-mb N` | 10 | Skip text files larger than this. Skipped files are counted in the coverage section. |
| `--max-binary-mb N` | 256 | Skip binaries and archives larger than this. |
| `--formats LIST` | per profile | Comma-separated: `md`, `json`, `sarif`, `cbom`. |
| `--out DIR` | `rsa-2048-audit-report` | Where reports are written. |
| `--workdir DIR` | `rsa-2048-audit-work` | Where remote repos are cloned. |
| `--workers N` | per profile | Parallel clones and probes. |
| `--fail-on {critical,high,medium,never}` | per profile | Exit code policy (see [Using it in CI](#using-it-in-ci)). |
| `--baseline FILE` | | Findings in this baseline (or a previous `findings.json`) are reported but don't fail the gate. |
| `--write-baseline FILE` | | Write the current findings as a baseline. |
| `--changed-since REF` | | Only findings in files changed since the merge base with `REF` can fail the gate. |
| `--suppressions FILE` | | Suppressions file (JSON, reason required). Repeatable. `.rsa-2048-audit-suppressions.json` at a target's root is always read. |
| `--ignore-repo-suppressions` | off | Ignore suppression files and inline comments inside scanned repositories. |
| `--import-cbom [TARGET=]FILE` | | Merge a CycloneDX CBOM, e.g. from CBOMkit. Repeatable. |
| `--import-sarif [TARGET=]FILE` | | Merge SARIF results that name a public-key algorithm, e.g. from Semgrep or CodeQL. Repeatable. |

---

## Reading the results

### Output files (in `--out`)

| File | For |
|---|---|
| `report.md` | People: the verdict for each target, who must change what, harvest-now-decrypt-later exposure, every finding, coverage and blind spots |
| `findings.json` | Automation: every finding with full detail, plus coverage accounting and run metadata |
| `results.sarif` | GitHub/GitLab code scanning and IDEs |
| `cbom.cdx.json` | A CycloneDX 1.6 Cryptography Bill of Materials, for tracking migration progress across releases |

### Verdicts (one per target)

| Verdict | Meaning | What to do |
|---|---|---|
| **MIGRATE NOW** | RSA ≤ 2048, or RSA of undetermined size (assumed 2048), in production use | Plan the change now. Start with the HNDL-exposed findings. |
| **MIGRATE** | Other quantum-vulnerable crypto in production use: ECC, DH, DSA, or RSA larger than 2048 | Put it on the migration roadmap. |
| **REVIEW** | Only weak or indirect signals: a crypto library is present, a bare mention, a string in a binary, test or docs only, or platform TLS | Have a person decide. |
| **NO EXPOSURE DETECTED** | Nothing was found by the layers that ran | Read the coverage and blind-spot sections before you believe it. |
| **NOT SCANNED** | The clone or read failed | Treat the target as at risk. |

The verdict counts only **production** findings, including vendored third-party code and git history, with at least MEDIUM confidence. Test fixtures and documentation never raise a target above REVIEW.

### Each finding

| Field | Values | Meaning |
|---|---|---|
| **Severity** | CRITICAL | RSA ≤ 2048, RSA of unknown size, or public-key material or an operation whose algorithm couldn't be determined (treated as RSA-2048) |
| | HIGH | Other quantum-vulnerable public-key crypto: RSA > 2048, ECC, DH, DSA |
| | MEDIUM | A TLS or crypto control point that must be reconfigured, such as a cipher suite or group list |
| | LOW | Classical hygiene, or a test- or docs-only hit |
| | INFO | Post-quantum crypto already present (good) |
| **Confidence** | HIGH | An API call, a parsed key or certificate, or a live handshake |
| | MEDIUM | A strong indicator whose use isn't proven, such as a config value |
| | LOW | A bare mention, a dependency being present, or a string in a binary |
| **Algorithm** | `RSA-2048`, `RSA`, `ECC`, `DH`, `DSA`, `PUBLIC-KEY`, `TLS`, `PQC`, … | `PUBLIC-KEY` means public-key crypto whose family the code doesn't name, such as a generic key loader or `KeyPairGenerator.getInstance(variable)`. It is treated as RSA-2048, so it is never left silent. |
| **Usage** | key-exchange/encryption, signature/authentication, key-generation, certificate/PKI, protocol-config, dependency | **Key exchange and encryption are the most urgent**: traffic and data recorded today can be decrypted later ("harvest now, decrypt later", HNDL). Signatures only become forgeable from the point the attack exists. |
| **Owner** | CODE, CONFIG, DEPENDENCY, INFRA/IaC, KEY/CERT MATERIAL, VENDOR/BINARY, RUNTIME/ENDPOINT | Who has to make the change. |
| **Context** | production, third-party, history, test, docs | Where the finding lives. Only the first three count towards the verdict. |
| **Origin** | `rsa-2048-audit`, `cbom:<tool>`, `sarif:<tool>` | Which tool reported it. `corroborated_by` lists other tools that reported the same site. |
| **CI fields** | `fingerprint`, `baselined`, `suppressed`, `in_diff` | Used by the gate (see [Using it in CI](#using-it-in-ci)). In `findings.json` and SARIF. |

### Deliberate over-reporting

Where the scanner can't tell, it assumes the worst and says so:

- An RSA key of unknown size is assumed to be 2048 bits and rated CRITICAL. 2048 is the default in OpenSSL, the JCA, .NET, Go examples, cert-manager and most cloud consoles.
- Key material whose algorithm it can't read, such as a password-protected keystore, is treated the same way and flagged for manual review.
- Public-key operations whose algorithm the code doesn't name are reported as `PUBLIC-KEY` rather than skipped.

As a result, some CRITICAL findings will turn out to be stronger keys. That is intended: over-reporting costs less than missing a key.

### Coverage and blind spots

Every report ends with a **coverage** section: files seen, skipped, too large or unreadable, and password-protected keystores. After that comes a list of **blind spots**: what a clean result does *not* prove. Examples are keys held in cloud KMS or HSMs, TLS terminated by a CDN or load balancer, and vendor appliances. [METHODOLOGY.md §6](METHODOLOGY.md) gives commands to inventory cloud KMS, certificate managers, Kubernetes secrets and identity providers. Those keys never appear in a repository.

---

## Using it in CI

A scanner that fails every build of a codebase that hasn't migrated yet won't stay enabled for long. Three controls let a team adopt the gate today and tighten it as they migrate. None of them changes what is detected, and everything they hold back is still reported.

| Control | What it does | Effect on the verdict |
|---|---|---|
| **Baseline** (`--baseline FILE`) | Findings that already existed when the baseline was written don't fail the gate. New ones do. | none |
| **Diff mode** (`--changed-since REF`) | Only findings in files changed since the merge base with `REF` can fail the gate. | none |
| **Suppressions** (file or inline comment, always with a reason) | A reviewed false positive or accepted risk. Shown in a separate "Suppressed" list with its reason. | removed from the verdict |

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Nothing fails the gate (or `--fail-on never`) |
| 1 | At least one production finding at or above `--fail-on` (default `critical` in the `ci` profile) with MEDIUM or HIGH confidence, that is not baselined, not suppressed and, in diff mode, inside the diff |
| 2 | A target couldn't be scanned, or the options or input files are invalid |

### Baseline: adopt the gate without fixing everything first

```bash
./rsa-2048-audit scan . --write-baseline .rsa-2048-audit-baseline.json     # once; commit the file
./rsa-2048-audit scan . --profile ci --baseline .rsa-2048-audit-baseline.json
```

Baseline entries are fingerprints that don't depend on line numbers, so moving code around doesn't make old findings look new. A previous `findings.json` also works as a baseline. Regenerate the baseline as you migrate, so that fixed findings can't quietly come back.

### Suppressions: record a decision, with its reason

Inline, on the finding's line or the line above (any comment syntax):

```python
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # rsa-2048-audit: ignore legacy HSM, replaced in TICKET-123
```

Or in `.rsa-2048-audit-suppressions.json` at the repository root, or any file passed with `--suppressions`:

```json
{"suppressions": [
  {"path": "src/legacy/*.py", "algorithm": "RSA", "reason": "vendor SDK, migration tracked in TICKET-123", "expires": "2027-06-30"},
  {"fingerprint": "3f1c0a9e2b7d4c5e6f70", "reason": "false positive: the variable holds an AES key"}
]}
```

- **Matching:** each entry needs `reason`, plus `path` (a glob) or `fingerprint` (from `findings.json`). `rule`, `algorithm` and `line` narrow the match.
- **Expiry and rejection:** expired entries, and entries or inline comments without a reason, are not applied, and the scan warns about them.
- **Auditing code you don't own:** add `--ignore-repo-suppressions`, so the scanned repository can't hide its own findings.

### Diff mode for pull requests

```bash
./rsa-2048-audit scan . --profile ci --changed-since origin/main
```

This needs the history of `origin/main`; in GitHub Actions, check out with `fetch-depth: 0`. If the diff can't be computed, the scan warns and every finding can fail the gate. It fails safe and never passes silently.

### GitHub Actions

```yaml
name: pqc-gate
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0                       # for changed-since
      - id: audit
        uses: 4shw1nS/rsa-2048-audit@v1.12.0   # this repository, pinned to a release
        with:
          baseline: .rsa-2048-audit-baseline.json
          changed-since: origin/${{ github.base_ref }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.audit.outputs.sarif }}
```

The action runs the self-test, then the scan with the `ci` profile, and writes the Markdown report to the job summary. The SARIF output marks suppressed findings as suppressed and baselined findings as `unchanged`, so code scanning shows only what's new.

**Other CI systems:** run `rsa-2048-audit scan . --profile ci --baseline …` (after `pipx install`) or the Docker image. The exit codes above are the contract.

---

## Combining with other tools

The verdict is only as good as what feeds it. Where another tool is better at something, run it and import its results. They are merged into the same findings, verdict, gate and reports.

```bash
# CBOMkit (or any CycloneDX 1.4-1.6 CBOM): semantic analysis of Java and Python, very precise
./rsa-2048-audit scan . --import-cbom cbom.json

# Semgrep, CodeQL or any SAST tool's SARIF: for example data-flow rules that find keys chosen by configuration
./rsa-2048-audit scan . --import-sarif semgrep.sarif --import-sarif codeql.sarif

# Several targets: say which one each file belongs to
./rsa-2048-audit scan svc-a svc-b --import-cbom svc-a=svc-a.cbom.json
```

| Case | What happens |
|---|---|
| Another tool finds a site this scanner missed | It is added as a new finding (`origin` shows the tool) with the normal severity, context and owner, and it counts towards the verdict and the gate. |
| Both tools find the same site (same file, same family, within 3 lines) | Not duplicated. The existing finding lists the other tool in `corroborated_by`. A LOW-confidence mention is promoted to a claim, and an unresolved `PUBLIC-KEY` finding takes the other tool's more specific algorithm and key size. |
| The other tool reports something that isn't public-key crypto (hashes, symmetric ciphers) | Skipped and counted. In SARIF, a result counts as public-key crypto only if its rule or message names a family (RSA, ECDSA, Ed25519, DH, DSA, ML-KEM …), because SARIF has no algorithm field. |
| Paths are reported from the repository root but a subdirectory was scanned (or the reverse) | Resolved automatically. Paths that still don't exist under the target are listed in the coverage notes. |

Results that the other tool already marks as suppressed are not imported, and nor is the scanner's own SARIF or CBOM. If you upload both this tool's SARIF and the other tool's SARIF to code scanning, imported sites appear twice there; upload only this tool's SARIF to avoid that.

---

## A suggested workflow

1. **Run `selftest`** on the machine that will do the scanning.
2. **Scan everything you own** (repos, images, endpoints) with `--profile team` or `--profile org`, so that git history and all report formats are included.
3. **Read the verdicts first.** In the held-out evaluation, the per-target verdict never called a real target with crypto clean. Individual findings are less reliable than the verdict (see below).
4. **Triage MIGRATE NOW targets by usage:** key exchange and encryption first (HNDL), then signatures, then certificates.
5. **Confirm each finding before you change code.** About one source finding in six was wrong on unfamiliar code.
6. **Close the blind spots** the report lists: cloud KMS, HSMs, CDN and load-balancer TLS, vendors.
7. **Track progress** by committing `cbom.cdx.json` per release, or by re-running the scan in CI.

[METHODOLOGY.md](METHODOLOGY.md) explains the reasoning: the decision procedure, how to prioritise, how to map findings to fixes, and how to keep the inventory up to date.

---

## Accuracy and known limits

The scanner was evaluated in two pre-registered rounds on 14 open-source projects it had never seen. The pass/fail criteria were fixed before either round. The final version met two of the five criteria:

| Criterion | Target | Final round (v1.11) |
|---|---|---|
| Precision of source findings | ≥ 85% | 83.2% ❌ |
| Independently planted canaries found (decoys flagged) | ≥ 95% (≤ 1) | 95.2% (0 of 28) ✅ |
| No false "clean" verdict on a real target | none | met ✅ |
| Sites where the algorithm comes from the key or from config | ≥ 75% | 66.7% (4 of 6) ❌ |
| Precision of non-source findings | ≥ 85% | 77.5% ❌ |

What this means in practice:

1. **About 1 source finding in 6 can be wrong on unfamiliar code.** Precision was 83–92% across the two rounds. It is lower in code that forwards keys through generic wrappers, has generated enum string tables, or only encrypts key bytes symmetrically.
2. **Sites where the algorithm comes from configuration or from the key object are often missed**, or reported only as `PUBLIC-KEY`. Examples are `KeyPairGenerator.getInstance(configuredAlg)` and `key.sign(…)`. Finding these needs type or data-flow analysis, which a pattern scanner doesn't do.
3. **Non-source findings are about 78% precise.** Key and certificate files are reliable. Config findings can pick up documentation formats such as man pages, example strings in `.proto` files and XML descriptions. Dependencies are reported at LOW only, because a library being present doesn't show which algorithm the code uses.
4. **Uncommon crypto libraries are invisible.** The final round missed BLS12-381 via `blst`, Curve25519 and VRF via the whisper-systems provider in Scala, Go `crypto/dsa`, and Python finite-field Diffie-Hellman. On code that uses such libraries, NO EXPOSURE is not evidence of absence.
5. **Recall is partial.** Against exhaustive manual audits, the share of real crypto sites found ranged from 26% to 81% per round (48% in the final round). Treat the findings as a starting point for a migration inventory, not a complete list.
6. **The evaluation has its own limits.** All audits and labels were made by an AI model and have not yet been checked by a person. Binaries, git history and live endpoints were tested only on purpose-built samples, not on unseen real-world systems.

Full method and numbers, including a comparison with CBOMkit, QuantumTrace and qscout: [EVALUATION.md](EVALUATION.md).

---

## Safety notes

- **Scanning untrusted repositories:** the scanner only reads files. It never builds, imports or runs the code it scans. Remote repos are cloned with symlinks disabled, and git history is read with external diff and textconv drivers turned off.
- **The scanned directory can't replace the scanner.** `python3 -m` normally puts the current directory first on Python's module path, so a repository with its own `rsa2048_audit/` folder could run instead of the scanner. On Python 3.11 and later the launcher runs Python with `-P`, which prevents this. If you call `python3 -m rsa2048_audit` yourself, add `-P` too (`PYTHONPATH=/opt/rsa-2048-audit python3 -P -m rsa2048_audit scan .`). On Python 3.9 or 3.10, start the scanner from outside the directory you scan and pass the path.
- **Endpoint probing** opens real TLS and SSH connections, including deliberately weak handshakes. Probe only systems you own or are authorised to test.
- **Reports contain locations of private keys.** Snippets are redacted to a single line, but the report still says where keys live. Treat the report directory as sensitive.

---

## Further reading

- [METHODOLOGY.md](METHODOLOGY.md): why the scanner is built this way, the detection layers, the decision procedure, the cloud inventory commands and the remediation mapping.
- [EVALUATION.md](EVALUATION.md): how it was evaluated, the full results and its limits.
- [CHANGELOG.md](CHANGELOG.md): release history of the final versions.
- [SECURITY.md](SECURITY.md): how to report a vulnerability in the scanner privately.

## License

Apache License 2.0. See [LICENSE](LICENSE).
