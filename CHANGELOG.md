# Changelog

## Unreleased

- Fix: `detlab rule` wrote a list inside an OR selection (for example `Image|endswith` in `log-clearing`) as one quoted string, so the written rule missed cases the scenario's detection caught. Every shipped process scenario now round-trips through `rule` and `test` with all cases as expected.

## 0.2.0

- 15 new process labs: `crypto-miner`, `curl-exfiltration`, `docker-socket-abuse`, `exec-from-tmp`, `kernel-module-load`, `log-clearing`, `passwd-file-write`, `private-key-search`, `proc-mount-hiding`, `security-tool-disable`, `setcap-capabilities`, `shell-profile-persistence`, `ssh-tunnel`, `sudoers-modification`, `sysctl-tampering`. 34 labs in total, 31 lab-verified Sigma rules, all passing the SigmaHQ validators.
- Captures now ship inside the package (`detlab/fixtures`), so `pip install detlab` is enough for coverage reports, rule tests and exports. Your own captures in `--out` take precedence.
- Fix: arguments containing `]` (for example `sed -i 's/[^:]*//'`) were cut short when parsing strace output.
- Coverage text output aligns rule levels.
- New unit tests replay every shipped capture against every scenario's detection.
- README: demo, badges, PyPI install; `docs/coverage-sigmahq.md` regenerated (67/132 cases on SigmaHQ `9860d0e`).
- PyPI metadata: classifiers, keywords, project URLs, SPDX license.

## 0.1.0

- Process labs traced with strace, including parent process reconstruction.
- Log labs with ordered stdout/stderr capture and IP redaction to documentation ranges.
- Sigma evaluator for Linux process_creation rules with the full condition grammar.
- `coverage`, `rule`, `test`, `check`, `export`, `new`, `doctor` commands.
- 16 process scenarios and 3 log scenarios with captured fixtures.
