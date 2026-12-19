# Security policy

## Supported versions

Only the latest release receives fixes. Detection rules are frozen at the evaluated version (see [EVALUATION.md](EVALUATION.md)); a fix that changes detection ships as a new version with its own changelog entry.

| Version | Supported |
|---|---|
| 1.12.x | yes |
| < 1.12 | no |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem in the scanner itself. Report it privately through GitHub:
**[Report a vulnerability](https://github.com/4shw1nS/rsa-2048-audit/security/advisories/new)** (Security tab → "Report a vulnerability").

Include the version, how you ran it (launcher, pip, Docker or the GitHub Action), and a minimal repository or input that shows the problem. You should get an acknowledgement within 7 days.

In scope, for example:

- Code execution or file writes outside the output directory when scanning an untrusted repository, archive, binary or git history.
- A scanned repository replacing or influencing the scanner (module shadowing, suppression files, config injection) beyond what the README documents.
- The GitHub Action or Docker image exposing secrets or tokens.
- Secrets or private-key material from a scanned target appearing in reports in full.

Out of scope: missed detections and false positives. These are accuracy limits documented in [EVALUATION.md](EVALUATION.md); please open an ordinary issue for them.

## Scanning untrusted code

The scanner reads files and never builds or runs the code it scans. When scanning code you don't trust, also pass `--ignore-repo-suppressions` so the repository cannot hide its own findings, and see "Safety notes" in the [README](README.md).
