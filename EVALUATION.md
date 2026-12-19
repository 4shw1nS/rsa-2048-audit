# Evaluation

**The headline:** on open-source code it had never seen, rsa-2048-audit found 95% of independently planted crypto and flagged none of the decoys. QuantumTrace found 27% and qscout 11%. It never called a real target with public-key crypto "clean". Its weaknesses are just as clear. About 1 source finding in 6 was wrong, roughly half of the real crypto sites were found, and CBOMkit was more precise on the sites it covered. It passed 2 of the 5 criteria fixed in advance.

So the case for using it is the verdict, not a perfect inventory. It gives a reliable per-system migration decision across code, config, dependencies, keys, binaries, history and endpoints, in one tool. Confirm individual findings before you act on them.

This page describes the method, the full results and what they do and don't show. Usage is covered in the [README](README.md).

## Method

The detection rules were developed over nine rounds on real open-source repositories. Every repository used in those rounds, 142 in total, was then excluded from the final test. The scanner was judged in two **pre-registered, held-out rounds** on code it had never seen:

- **Round 10** tested v1.10 on 7 projects: SPIRE, Keylime, Pomerium, LocalSend, Apache ZooKeeper, Standard Notes, and the DigitalOcean Python client `pydo` as a precision probe.
- **Round 11** tested v1.11 on 7 projects: Apache Ozone, Apache Solr, ZITADEL, FreeIPA, Joplin, Waves (Scala, a language not used before), and the DocuSign eSign Python client as a precision probe. That client is mostly generated code, full of crypto-sounding names that aren't crypto.
- **Rules fixed in advance:** five pass/fail criteria and their thresholds were fixed before round 10. Only one fix round was allowed between the two rounds, and it could only address gaps found in round 10. If round 11 failed, the scanner would be released as it stood, with the failures documented. Round 11 did fail, and v1.11 is the final version.

Each round followed the same safeguards:

1. **Frozen scanner.** The version under test was frozen and its hash checked before every run. Nothing changed between the freeze and the scores.
2. **Audits locked before any tool ran.** In four projects per round, crypto directories (each about 3,000 lines of code or less) were read line by line. Every real public-key crypto site was recorded and locked. These audits give the recall figures.
3. **Independent canaries.** A separate, isolated agent wrote known crypto and look-alike decoys into four crypto-free host repositories, without seeing the scanner's rules.
4. **Blind labels.** Every finding from every tool was labelled true or false without the labeller knowing which tool reported it. The labelling rules were written and hashed before the first label.
5. **Comparison tools.** CBOMkit, QuantumTrace and qscout ran on the same code.

## Results

| Criterion | Target | Round 10 (v1.10) | Round 11 (v1.11, final) |
|---|---|---|---|
| C1 Precision of source findings | ≥ 85% | 91.8% ✅ | 83.2% (163/196) ❌ |
| C2 Canaries found (decoys flagged) | ≥ 95% (≤ 1) | 89.0% (0 of 28) ❌ | 95.2% (240/252; 0 of 28) ✅ |
| C3 No false "clean" verdict on a real target | none | met ✅ | met ✅ |
| C4 Sites where the key or config decides the algorithm | ≥ 75% | 41.7% (10/24) ❌ | 66.7% (4/6) ❌ |
| C5 Precision of non-source findings | ≥ 85% | 77.5% (31/40) ❌ | 77.5% (31/40) ❌ |

**Verdicts.** Every real target got MIGRATE NOW or MIGRATE in both rounds. No target that uses public-key crypto was called clean.

**Precision by target, round 11:** FreeIPA 94%, Waves 95%, Ozone 100%, Solr 82%, Joplin 73%, ZITADEL 69%. Most false positives fell into a few groups:

- type declarations and imports
- generic methods that only forward keys
- generated enum string tables
- code that encrypts key bytes with symmetric crypto

**Recall** (share of audited crypto sites found; not a pass/fail criterion): 48% on average in round 11. By project: ZITADEL 70%, Joplin 74%, Ozone 50%, Waves 0%. Waves uses Curve25519, VRF and BLS12-381 through libraries that no rule covers. Across rounds 4–11 the figure ranged from 26% to 81%, with no upward trend: each version closed the previous round's gaps, and each new round found new ones.

**Compared with other tools, round 11:**

| Tool | Canaries found | Precision of its findings |
|---|---|---|
| rsa-2048-audit v1.11 | 240/252 | 163/196 |
| QuantumTrace | 68/252 | 14/23 |
| qscout | 28/252 | 1/4 |
| CBOMkit | not run on canaries | 12/12 |

CBOMkit was very precise, but it ran on only three of the projects and reported far fewer sites.

## What the results do and don't show

- **The per-target verdict is the strongest result.** The individual findings are useful but imperfect: about 1 in 6 source findings was wrong on unfamiliar code, and roughly half of the real crypto sites were found.
- **The structural gap is code where the algorithm isn't named at the call site.** Examples are `KeyPairGenerator.getInstance(configuredAlg)`, `key.sign(…)` on a key loaded elsewhere, wrappers and dispatch tables. Closing it needs type- or data-flow-aware analysis, which is outside what a pattern scanner can do.
- **The held-out rounds tested repository layers only:** source, config and key or certificate files. Binaries, git history and live endpoints were tested on purpose-built samples, where every planted case was found. Those samples were written by the scanner's authors, so those scores are an upper bound.
- **All audits and labels were made by an AI model.** A human review of a sample has not been done yet.
- **The C4 denominator in round 11 was small** (6 sites), so a single site moves that criterion by about 17 points.
- **Platform:** verified on macOS with Python 3.15 only.

## Versions

The scores above were measured with v1.11.0. Later releases don't change them:

- **v1.11.1 and v1.11.2** add only a git-history bug fix and a self-test for it. The fix affects only scans with `--history`, which the evaluation rounds didn't use.
- **v1.12.0** adds the CI gate and imports. It produces the same findings and verdicts as v1.11.2 on all 14 held-out targets, checked finding by finding.

Imports from other tools were not part of the evaluation. Results with `--import-cbom` or `--import-sarif` depend on the imported tool. See [CHANGELOG.md](CHANGELOG.md).
