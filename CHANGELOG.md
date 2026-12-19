# Changelog

## v1.12.0 (2026-12-19)

Detection is unchanged: v1.12 reports exactly the same findings and verdicts as v1.11.2. This was checked on all 14 held-out evaluation targets. Everything new is about using the scanner in CI and combining it with other tools.

- **CI gate:**
  - `--baseline` / `--write-baseline`: findings that already exist don't fail the gate. Fingerprints don't depend on line numbers.
  - `--changed-since REF`: pull-request diff mode. If the diff can't be computed, every finding can still fail the gate.
  - Suppressions, always with a reason and optionally with an expiry date. They come from a JSON file (`--suppressions`, or `.rsa-2048-audit-suppressions.json` at the repository root) or an inline `rsa-2048-audit: ignore <reason>` comment. Suppressed findings are listed separately and left out of the verdict. `--ignore-repo-suppressions` turns off in-repository suppressions, for audits.
  - Invalid options or input files now exit with 2, never 1.
- **Imports:**
  - `--import-cbom` (CycloneDX 1.4–1.6, e.g. CBOMkit) and `--import-sarif` (e.g. Semgrep, CodeQL) merge other tools' public-key findings into the same verdict and gate.
  - When both tools report the same site, it is corroborated, not duplicated. A LOW mention is then promoted to a claim, and an unresolved `PUBLIC-KEY` finding takes the more specific algorithm.
- **Reports:**
  - `findings.json` and SARIF carry `fingerprint`, `origin`, `corroborated_by`, `baselined`, `suppressed` and `in_diff`.
  - SARIF uses `partialFingerprints`, `suppressions` and `baselineState`, so code scanning shows only new findings.
  - The Markdown report has a CI-gate summary and a "Suppressed" list per target.
- **Packaging:** `pyproject.toml` (`pipx install`, which provides the `rsa-2048-audit` command), a Dockerfile, a GitHub Action (`action.yml`) and a CI workflow for Linux and macOS with Python 3.9–3.13.
- **Launcher:** it runs Python with `-P` on Python 3.11 and later, so a scanned directory can't replace the scanner's own modules.
- The self-test also checks the CI gate and both import formats.

## v1.11.2 (2026-12-15)

- The self-test now always includes a deleted private key whose PEM has a base64 line starting with `++`. That case exercises the v1.11.1 fix, so a regression fails every time instead of at random.
- Detection is unchanged.

## v1.11.1 (2026-12-15)

- **Fix (git history):** the history layer dropped any diff line starting with `+++`, which git uses for file headers. But base64 PEM lines can start with `++`, so a deleted private key containing such a line was missed: about 1 key in 230. Lines inside a hunk are now always treated as content.
- This affects only `--history` scans. Nothing else changed.

## v1.11.0 (2026-12-15)

- The final version, evaluated in held-out round 11 (see [EVALUATION.md](EVALUATION.md)).
- Fixes for the gaps found in round 10:
  - documentation prose files are no longer read as configuration
  - Netty and `SSLContext` TLS setup
  - Rust `x509-parser` and `rcgen`
  - Go CRL parsing, `AppendCertsFromPEM` and `crypto/ecdh`
  - NaCl box and X25519
  - Ansible `community.crypto`, Clojure `:alg` values, and base64 DER key and certificate constants
  - fewer false positives from type annotations, type aliases and key-file names

## Earlier versions

v1.0–v1.10 were development versions. Each was frozen and tested on new held-out code, and the gaps found shaped the next version.
