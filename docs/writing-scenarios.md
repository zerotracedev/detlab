# Writing scenarios

A scenario is one YAML file. Its file name must equal its `name`.

## Process scenarios

```yaml
name: setuid-binary                 # lowercase, digits, dashes; equals the file name
title: SetUID Or SetGID Bit Set Via Chmod
rule_title: Potential SetUID Or SetGID Bit Set Via Chmod   # optional, used for the Sigma title
description: Detects chmod setting the setuid or setgid bit ...
mode: process
image: alpine:3.20                  # any image with a shell
docker_args: [--cap-add, NET_ADMIN] # optional extra `docker run` flags
setup:                              # build steps, cached as an image; strace is required
  - apk add -q strace
  - cp /bin/busybox /tmp/sh
prepare:                            # optional, run at container start before tracing
  - busybox httpd -p 127.0.0.1:8000 -h /srv
timeout: 30                         # optional, seconds per command (default 30)
positive:                           # attack commands: each must be detected
  - chmod u+s /tmp/sh
  - chmod 4755 /tmp/sh
negative:                           # benign look-alikes: none may be detected
  - chmod 755 /tmp/sh
focus: chmod                        # optional: binary the drafted rule is built around
detection:                          # optional: your Sigma detection (rule metadata below is reused)
  selection_img:
    Image|endswith: /chmod
  selection_mode:
    CommandLine|re: '\s([ugoa]*\+[rwxXt]*s[rwxXt]*|[2467][0-7]{3})\s'
  condition: all of selection_*
references: [https://attack.mitre.org/techniques/T1548/001/]
tags: [attack.privilege-escalation, attack.t1548.001]
level: medium
falsepositives: [Software installers]
```

### How commands run

Each command is written to its own file and run as `sh <file>` under `strace -f`. Negative commands run before positive ones, in list order, in the same container, so later commands see the files earlier ones created.

- Commands run as root. Add `su someone -c '...'` if a technique needs another user.
- To see a redirect or a pipe, wrap the command in `sh -c '...'`; the shell's command line then carries it, exactly as it would in an attacker's one-liner.
- Interactive shells ignore SIGTERM. Use `timeout -s KILL N` around anything that may wait for input.
- Commands are killed after `timeout` seconds; the whole lab is killed after `timeout × cases + 60` seconds.

### Captured fields

| Field | Source |
|---|---|
| `Image` | path passed to `execve` |
| `CommandLine` | `argv` joined with spaces |
| `ParentImage`, `ParentCommandLine` | the process that cloned this one, as it was running at that moment |
| `argv` | exact arguments |

The wrapper shell that runs your command appears as the parent with command line `sh -c <your command>`.

## Log scenarios

```yaml
name: ssh-bruteforce
title: SSH Password Brute Force
mode: logs
service:
  image: alpine:3.20
  entrypoint: sh                    # optional
  command: [-c, "apk add -q openssh rsyslog && ... && exec /usr/sbin/sshd -D"]
  env: {KEY: value}                 # optional
  docker_args: [--hostname, sshd-host]
  ready: Server listening on        # regex in the service log meaning "ready"
  timeout: 180                      # seconds to wait for ready
  hostname: service.example         # optional replacement for the container name in logs
client:
  image: alpine:3.20
  setup: [apk add -q sshpass openssh-client]   # cached like process setup
  commands:                         # {service} becomes the service hostname
    - for p in a b c; do sshpass -p $p ssh root@{service} true; done
keep: 'sshd\['                      # regex; only matching lines are kept
crowdsec:                           # used by `detlab export --format crowdsec`
  log_type: syslog
  parsers: [crowdsecurity/syslog-logs, crowdsecurity/sshd-logs]
  scenarios: [crowdsecurity/ssh-bf]
tags: [attack.credential-access, attack.t1110.001]
```

Only lines logged after the client starts are kept, from stdout and stderr merged in time order. IPv4 addresses on the lab network become `203.0.113.x` (service) and `198.51.100.x` (clients).

## Checklist

- At least three positive commands that differ in syntax (short and long options, pipes, different tools).
- At least two negative commands that touch the same file or binary harmlessly.
- An ATT&CK technique tag.
- `detlab run`, then `detlab rule NAME` reports every positive detected and no negative matched.
- `detlab check` passes on the rule `detlab rule` writes.
