# detlab

Run an attack technique in a throwaway Docker lab, capture what it really leaves behind, and turn that into a detection rule you can prove works.

Writing a Sigma or CrowdSec rule usually means guessing what the telemetry looks like. detlab removes the guess:

```
scenario.yml ──► docker lab ──► strace / service logs ──► fixtures ──► draft Sigma rule ──► replay + sigma check
```

- **Process labs** trace every command with `strace -f -e trace=execve` and store each process as a labelled event (`Image`, `CommandLine`, `argv`).
- **Log labs** start a real service, drive a client at it, and keep the service log lines it produced. Container IPs are rewritten to RFC 5737 documentation ranges, so fixtures are safe to publish.
- **Rule drafting** builds a Sigma `process_creation` rule from the captured events, or renders the detection you wrote in the scenario, then scores it per test case: every positive must match, no negative may.

## Install

```sh
pip install -e .          # Python 3.10+, PyYAML, Docker
```

## Usage

```sh
detlab list
detlab run touch-timestomp            # capture fixtures/touch-timestomp/events.jsonl
detlab rule touch-timestomp           # draft fixtures/touch-timestomp/proc_creation_lnx_touch_timestomp.yml
detlab test touch-timestomp my.yml    # replay any Sigma rule against the captured cases
detlab check my.yml                   # sigma-cli + SigmaHQ validators, in Docker
detlab run rabbitmq-amqp-probe        # JSON log fixture for a CrowdSec parser test
```

Example:

```
$ detlab rule touch-timestomp
[detlab] focus binary : touch
[detlab] strategy     : any option seen in a positive and never in a negative
[detlab] positives    : 4/4 matched
[detlab] negatives    : 0/3 matched (want 0)
```

## Scenarios

| Scenario | Mode | What it captures |
|---|---|---|
| `nsenter-host-escape` | process | A privileged `--pid=host` container entering PID 1 namespaces (T1611) |
| `touch-timestomp` | process | `touch -r/-t/-d/--reference` against plain `touch` (T1070.006) |
| `useradd-root-uid` | process | `useradd`/`usermod` with UID or GID 0 (T1136.001) |
| `rabbitmq-amqp-probe` | logs | HTTP, SSH banners and random bytes on RabbitMQ's AMQP port, JSON logs |

A process scenario:

```yaml
name: touch-timestomp
title: File Timestamp Modification Via Touch
image: alpine:3.20
setup: [apk add -q strace coreutils, echo x > /tmp/payload]
positive:                 # commands that must be detected
  - touch -r /etc/passwd /tmp/payload
negative:                 # look-alikes that must not be
  - touch -c /tmp/payload
focus: touch              # optional: the binary to build the rule around
tags: [attack.stealth, attack.t1070.006]
level: low
# detection: {...}        # optional: your own detection, scored instead of the draft
```

The image needs `strace`; install it in `setup`. Labs run with `--cap-add SYS_PTRACE` plus whatever you put in `docker_args`.

## Limits

- Drafted rules are a starting point. The generator only sees your test cases; review every rule, add filters, and set the level yourself.
- Process labs see `execve` only. Shell builtins and redirects (`echo x >> file` inside a script) are invisible unless they run through `sh -c`.
- Log labs keep only lines produced after the client starts; anything the service logs at startup is dropped.

Run scenarios only in disposable containers you control.

## License

MIT
