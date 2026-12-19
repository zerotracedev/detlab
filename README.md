# detlab

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/zerotracedev/detlab/blob/main/LICENSE) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg) ![Labs](https://img.shields.io/badge/labs-34-brightgreen.svg) ![Sigma rules](https://img.shields.io/badge/Sigma%20rules-31%20lab--verified-brightgreen.svg)

**Lab-verified detection engineering.** detlab runs attack techniques inside throwaway Docker containers, records what they really leave behind, and tells you which detection rules catch them, which miss them, and which fire on harmless look-alikes.

```
scenario ──► docker lab ──► strace / service logs ──► fixtures ──┬─► coverage report for any Sigma rule set
                                                                 ├─► drafted Sigma rule, scored per case
                                                                 └─► CrowdSec hubtest / NDJSON export
```

![detlab demo: listing scenarios, measuring SigmaHQ coverage, replaying a rule](https://raw.githubusercontent.com/zerotracedev/detlab/main/docs/demo.gif)

Detection rules are usually written against imagined telemetry and tested against a handful of hand-typed log lines. detlab replaces both with real executions: every scenario lists attack commands that **must** be detected and benign look-alikes that **must not** be, and every result is counted per case.

## What you get

- **34 ready-made labs**: 31 Linux techniques captured as process events and 3 real services captured as logs, covering persistence, privilege escalation, credential access, defense impairment, stealth, command and control, exfiltration, impact and container escape. The captures ship with detlab itself, so coverage reports and rule tests work right after `pip install`, without Docker.
- **Coverage reports**: point it at a folder of Sigma rules (SigmaHQ, your SIEM content, a PR branch) and see, per technique, which rules fire, which commands slip through and which rules raise false positives. Text, Markdown or JSON, with a CI gate (`--fail-under`).
- **A real Sigma engine for Linux process rules**: case-insensitive matching, wildcards, `contains`/`startswith`/`endswith`/`all`/`re`/`windash`/`exists`/`cased`, and the full condition grammar. All 123 SigmaHQ Linux `process_creation` rules evaluate without being skipped.
- **Process trees**: `ParentImage` and `ParentCommandLine` are rebuilt from `clone`/`fork`/`vfork`, so parent-based rules work too.
- **31 lab-verified Sigma rules**: every process scenario ships a rule that detects all of its attack cases and none of its benign ones, and passes the SigmaHQ validators.
- **Rule drafting**: generate a Sigma rule from the captured events, see exactly which cases it misses or over-matches, then check it with the official SigmaHQ validators.
- **Publishable log fixtures**: container IPs are rewritten to RFC 5737 documentation ranges and container names to `service.example`, so captured logs can go straight into a pull request.

## What it found in SigmaHQ

Measured against SigmaHQ `rules/linux` (`9860d0e`) on 2026-12-19 ([full report](https://github.com/zerotracedev/detlab/blob/main/docs/coverage-sigmahq.md)):

| Rule levels counted | Attack cases detected | Techniques with no detection |
|---|---|---|
| all | 67 / 132 | 7 of 31: `kernel-module-load`, `proc-mount-hiding`, `ssh-tunnel`, `sshd-config-weakening`, `sysctl-tampering`, `touch-timestomp`, `useradd-root-uid` |
| medium and above | 40 / 132 | 14 of 31 |

Gaps like these are what detlab is for: each missed command is a rule waiting to be written, with fixtures ready to prove it works.

## Install

Python 3.10+. Docker is only needed to run labs yourself; coverage reports and rule tests use the captures that ship with detlab.

```sh
pip install detlab                                      # from PyPI
pip install git+https://github.com/zerotracedev/detlab  # or the latest main branch
detlab doctor
```

Lab containers run with `--cap-add SYS_PTRACE`; a few labs add `NET_ADMIN`, or `--privileged` for the container escape lab.

## Quick start

```sh
# 1. What do my rules catch? (uses the captures shipped with detlab, no Docker needed)
git clone --depth 1 https://github.com/SigmaHQ/sigma /tmp/sigma
detlab coverage /tmp/sigma/rules/linux
detlab coverage /tmp/sigma/rules/linux --min-level medium --format markdown -o coverage.md

# 2. Re-capture a technique yourself
detlab run reverse-shell

# 3. Write or draft a rule and prove it
detlab rule touch-timestomp --draft          # draft from the captured events
detlab test touch-timestomp my-rule.yml      # replay any rule against every case
detlab check my-rule.yml                     # sigma-cli + SigmaHQ validators

# 4. Log fixtures for CrowdSec
detlab run ssh-bruteforce
detlab export ssh-bruteforce --format crowdsec -d ./hub    # .tests/ssh-bruteforce/{config.yaml,ssh-bruteforce.log}
```

Example coverage output:

```
ssh-authorized-keys  partial  1/4 cases  1 rules  0 FP rules  T1098.004
                       + [medi] Execution Of Script Located In Potentially Suspicious Directory (1/4)
                       - missed: cp /tmp/k.pub /root/.ssh/authorized_keys
                       - missed: sed -i '$a ssh-rsa AAAAB3NzaDetlab x' /root/.ssh/authorized_keys
                       - missed: sh -c 'echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDetlab attacker" >> /root/.ssh/authorized_keys'
iptables-flush       covered  4/4 cases  1 rules  1 FP rules  T1686
                       + [info] System Network Discovery - Linux (4/4)
                       ! FP [info] System Network Discovery - Linux on iptables -L -n
```

## Scenario library

| Scenario | ATT&CK | Captures |
|---|---|---|
| `base64-decode-exec` | T1140, T1059.004 | base64 payloads piped into a shell or command substitution |
| `cron-persistence` | T1053.003 | `crontab -` from stdin, writes to `/etc/crontab` and `/etc/cron.d` |
| `crypto-miner` | T1496 | pool URLs and miner options, including a renamed binary in a hidden directory |
| `curl-exfiltration` | T1048.003 | `curl -F @`, `-T`, `--data-binary @` and `wget --post-file` to a local web server |
| `docker-socket-abuse` | T1610, T1611 | `curl --unix-socket` and `socat` on the Docker and Podman API sockets |
| `download-pipe-shell` | T1059.004, T1105 | `curl`/`wget` output piped into `sh` from a local web server |
| `exec-from-tmp` | T1059.004 | binaries run from `/tmp`, `/var/tmp`, `/dev/shm` and hidden directories |
| `history-tampering` | T1070.003 | deleting, truncating or symlinking shell history to `/dev/null` |
| `imds-credential-request` | T1552.005 | AWS, GCP and Azure credential paths on a fake 169.254.169.254 |
| `iptables-flush` | T1686 | flushing chains and ACCEPT default policies |
| `kernel-module-load` | T1547.006 | `insmod` and `modprobe` with module files from temporary paths |
| `ld-preload-persistence` | T1574.006 | writes to `/etc/ld.so.preload` |
| `log-clearing` | T1070 | truncating, overwriting, shredding and deleting auth, login and audit logs |
| `nsenter-host-escape` | T1611 | a privileged `--pid=host` container entering PID 1 namespaces |
| `passwd-file-write` | T1136.001 | appending root accounts to `/etc/passwd`, blanking passwords in `/etc/shadow` |
| `private-key-search` | T1552.004 | `find` and `grep` hunting for `id_rsa`, `*.pem` and `PRIVATE KEY` headers |
| `proc-mount-hiding` | T1564 | bind and tmpfs mounts over `/proc/<pid>` to hide a process |
| `reverse-shell` | T1059.004 | `/dev/tcp`, `nc -e` and named-pipe relays to a local listener |
| `security-tool-disable` | T1685 | stopping or masking audit, EDR and logging services, `auditctl -D`, `setenforce 0`, `ufw disable` |
| `setcap-capabilities` | T1548 | `setcap` granting `cap_setuid`, `cap_sys_admin`, `cap_dac_read_search` and others |
| `setuid-binary` | T1548.001 | `chmod u+s`, `+s`, `g+s` and `4755` |
| `shadow-file-read` | T1003.008 | reading and copying `/etc/shadow` |
| `shell-profile-persistence` | T1546.004 | writes to `.bashrc`, `.bash_profile`, `.profile`, `/etc/profile` and `profile.d` |
| `ssh-authorized-keys` | T1098.004 | appending and replacing `authorized_keys` |
| `ssh-tunnel` | T1572 | remote, local and dynamic (SOCKS) port forwards with `ssh -R/-L/-D` |
| `sshd-config-weakening` | T1556 | enabling root login, password auth or empty passwords |
| `sudoers-modification` | T1548.003 | NOPASSWD entries written to `/etc/sudoers` and `sudoers.d` |
| `sysctl-tampering` | T1685 | ASLR, ptrace scope, kptr and dmesg restrictions set to 0 via `sysctl` or `/proc/sys` |
| `systemd-service-persistence` | T1543.002 | writing `.service` units into systemd directories |
| `touch-timestomp` | T1070.006 | `touch -r/-t/-d/--reference` |
| `useradd-root-uid` | T1136.001 | `useradd`/`usermod` creating UID or GID 0 accounts |
| `nginx-web-scan` (logs) | T1595.003 | scanner requests for `.env`, `.git`, admin panels, traversal |
| `rabbitmq-amqp-probe` (logs) | T1046 | HTTP, SSH and random bytes on RabbitMQ's AMQP port (JSON logs) |
| `ssh-bruteforce` (logs) | T1110.001 | failed passwords and invalid users on a real OpenSSH, via rsyslog |

Every process scenario includes a detection that matches all of its attack cases and none of its benign cases.

`detlab list --tag persistence`, `detlab list --tag t1611`, `detlab list --json` filter the library.

## Writing your own scenario

```sh
detlab new my-technique --dir ./my-scenarios
$EDITOR my-scenarios/my-technique.yml
detlab --scenarios ./my-scenarios run my-technique
detlab --scenarios ./my-scenarios rule my-technique --draft
```

See [docs/writing-scenarios.md](https://github.com/zerotracedev/detlab/blob/main/docs/writing-scenarios.md) for every field, log scenarios and tips. `DETLAB_SCENARIOS=dir1:dir2` adds directories permanently.

## Commands

| Command | Purpose |
|---|---|
| `list [--tag T] [--mode M] [--json]` | list scenarios |
| `show NAME` | print a scenario file |
| `run NAME... \| --all \| --tag T [--rebuild]` | run labs and capture fixtures (setup steps are cached as Docker images) |
| `coverage RULES... [--min-level L] [--status S] [--format text\|markdown\|json] [--fail-under PCT]` | measure rule sets against fixtures |
| `rule NAME [--draft] [-o FILE]` | write the scenario's detection, or draft one, as a Sigma rule and score it |
| `test NAME RULE` | replay one rule file against every case of a scenario |
| `check RULE...` | validate with sigma-cli and the SigmaHQ validators in Docker |
| `export NAME --format crowdsec\|ndjson [-d DIR]` | CrowdSec hubtest skeleton or NDJSON with Sigma field names |
| `new NAME [--mode process\|logs]` | scenario template |
| `doctor` | check Docker and scenario files |

Global options: `--out DIR` (where captures are written and read first, default `./fixtures`; built-in scenarios fall back to the captures shipped with detlab), `--scenarios DIR` (repeatable).

## Using it in CI

```yaml
- run: pip install detlab
- run: detlab coverage rules/linux --min-level medium --fail-under 60
```

`coverage`, `rule` and `test` exit non-zero on regressions, so a pull request that breaks a detection fails the build.

## Limits

- Process labs see `execve`. Shell builtins and redirects only show up through the command line of the shell that runs them (`sh -c '... > file'`). A write made by a script file, not a command line, is invisible.
- Only Linux `process_creation` rules are evaluated. Aggregations (`| count()`), `base64offset`, `cidr` and other modifiers are reported as unsupported, never silently ignored.
- `ParentImage` is reconstructed from the trace; `User`, `CurrentDirectory` and hashes are not populated.
- A rule that matches a lab command may still be noisy in production. The false-positive column only covers the benign cases a scenario lists.
- Drafted rules are starting points. Review them before submitting them anywhere.

## Safety

Every lab runs in a disposable container. Network activity stays on loopback or on a private Docker network created and removed for the run. `nsenter-host-escape` runs privileged with the host PID namespace by design; it only runs `cat /proc/1/comm`, `id` and `true` on the host, and the host name is replaced with `host.example` in every capture. Read a scenario with `detlab show` before running it, and only run scenarios on machines you own.

## Contributing

New scenarios are the most valuable contribution. See [CONTRIBUTING.md](https://github.com/zerotracedev/detlab/blob/main/CONTRIBUTING.md).

## License

MIT
