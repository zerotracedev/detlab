"""Run scenarios in throwaway Docker containers and collect telemetry."""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

from . import strace

TRACE_CALLS = "execve,execveat,clone,clone3,fork,vfork"


class LabError(RuntimeError):
    pass


def _docker(*args, check=True, capture=True, input=None):
    res = subprocess.run(["docker", *args], text=True, capture_output=capture, input=input)
    if check and res.returncode != 0:
        err = (res.stderr or "").strip().splitlines()[-5:] if capture else []
        raise LabError(f"docker {args[0]} failed:\n" + "\n".join(err))
    return res.stdout if capture else ""


def docker_available():
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


# ------------------------------------------------------------------ images

def lab_image(sc, rebuild=False, log=None):
    """Bake `setup` into a cached image so repeated runs start instantly."""
    setup = sc.get("setup", [])
    if not setup:
        return sc["image"]
    digest = hashlib.sha256(json.dumps([sc["image"], setup]).encode()).hexdigest()[:12]
    tag = f"detlab/{sc['name']}:{digest}"
    exists = subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode == 0
    if exists and not rebuild:
        return tag
    if log:
        log(f"building lab image {tag}")
    dockerfile = f"FROM {sc['image']}\n" + "".join(f"RUN {json.dumps(['sh', '-c', c])}\n" for c in setup)
    _docker("build", "-q", "-t", tag, "-", input=dockerfile)
    return tag


# ------------------------------------------------------------ process mode

def run_process(sc, out_dir, verbose=False, rebuild=False, log=None):
    """Trace every positive/negative command with strace and store execve events."""
    work = Path(out_dir).resolve() / sc["name"]
    shutil.rmtree(work, ignore_errors=True)
    (work / "cmd").mkdir(parents=True)
    (work / "trace").mkdir()

    labels = {}
    for kind in ("positive", "negative"):
        for i, cmd in enumerate(sc.get(kind, [])):
            key = f"{kind[:3]}_{i:02d}"
            (work / "cmd" / f"{key}.sh").write_text(cmd + "\n")
            labels[key] = (kind, cmd)

    timeout = int(sc.get("timeout", 30))
    prepare = "\n".join(sc.get("prepare", [])) or ":"
    (work / "run.sh").write_text(f"""#!/bin/sh
set +e
command -v strace >/dev/null || {{ echo "strace is not installed in the lab image; add it to setup" >&2; exit 97; }}
(
{prepare}
) >/lab/prepare.log 2>&1
sleep 0.3
for f in /lab/cmd/*.sh; do
  b=$(basename "$f" .sh)
  timeout -s KILL {timeout} strace -f -qq -e trace={TRACE_CALLS} -s 4096 -o "/lab/trace/$b.trace" sh "$f" >"/lab/trace/$b.out" 2>&1 </dev/null
done
chown -R "$HOST_UID:$HOST_GID" /lab
""")
    image = lab_image(sc, rebuild, log)
    name = f"detlab-{sc['name']}-{uuid.uuid4().hex[:6]}"
    limit = timeout * len(labels) + 60
    try:
        res = subprocess.run(["docker", "run", "--rm", "--name", name, "--cap-add", "SYS_PTRACE",
                          "-e", f"HOST_UID={os.getuid()}", "-e", f"HOST_GID={os.getgid()}",
                              "-v", f"{work}:/lab", *sc.get("docker_args", []), image, "sh", "/lab/run.sh"],
                             text=True, capture_output=not verbose, timeout=limit)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        raise LabError(f"{sc['name']}: lab exceeded {limit}s and was killed; a command probably waits for input")
    if res.returncode == 97:
        raise LabError(f"{sc['name']}: strace missing in image; add it to `setup`")
    if res.returncode != 0:
        raise LabError(f"{sc['name']}: lab exited with {res.returncode}\n{(res.stderr or '')[-800:]}")

    host = socket.gethostname()
    scrub = (lambda t: t.replace(host, "host.example")) if len(host) > 2 else (lambda t: t)
    events = []
    for key, (kind, cmd) in sorted(labels.items()):
        tr = work / "trace" / f"{key}.trace"
        if not tr.exists():
            raise LabError(f"{sc['name']}: no trace for {key}; see {work / 'prepare.log'}")
        wrapper = f"sh /lab/cmd/{key}.sh"
        for e in strace.parse(scrub(tr.read_text())):
            if e["CommandLine"] == wrapper:
                continue
            if e["ParentCommandLine"] == wrapper:
                e["ParentCommandLine"] = "sh -c " + cmd
            e.update(label=kind, case=key, source_command=cmd)
            e.pop("pid", None); e.pop("ppid", None)
            events.append(e)
        if not any(e["case"] == key for e in events):
            events.append({"label": kind, "case": key, "source_command": cmd, "Image": None,
                           "argv": [], "CommandLine": None, "ParentImage": None, "ParentCommandLine": None,
                           "note": "no process was executed (shell builtin or redirect only)"})

    with open(work / "events.jsonl", "w") as fh:
        for e in events:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    outputs = {k: scrub((work / "trace" / f"{k}.out").read_text(errors="replace"))[-400:]
               for k in labels if (work / "trace" / f"{k}.out").exists()}
    (work / "outputs.json").write_text(json.dumps(outputs, indent=2, ensure_ascii=False))
    shutil.rmtree(work / "cmd")
    (work / "run.sh").unlink()
    return work / "events.jsonl", events


BUILTIN_FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture_file(name, out_dir, filename):
    """Path of a captured file: your own capture in out_dir first, then the one shipped with detlab."""
    path = Path(out_dir) / name / filename
    if path.exists():
        return path
    builtin = BUILTIN_FIXTURES / name / filename
    if builtin.exists():
        return builtin
    raise FileNotFoundError(f"{path} not found; run `detlab run {name}` first")


def load_events(name, out_dir):
    path = fixture_file(name, out_dir, "events.jsonl")
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# --------------------------------------------------------------- logs mode

_DOC_CLIENT = ipaddress.ip_address("198.51.100.10")
_DOC_SERVER = ipaddress.ip_address("203.0.113.2")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d])")


def _logs(name, since=None):
    """Service log lines from stdout and stderr, merged in time order."""
    args = ["docker", "logs", "--timestamps"] + (["--since", f"{since:.6f}"] if since else []) + [name]
    res = subprocess.run(args, text=True, capture_output=True)
    rows = []
    for line in (res.stdout + res.stderr).splitlines():
        ts, _, msg = line.partition(" ")
        rows.append((ts, msg))
    rows.sort(key=lambda r: r[0])
    return [m for _, m in rows]


def redact(text, mapping):
    return _IPV4.sub(lambda m: mapping.get(m.group(1), m.group(1)), text)


def run_logs(sc, out_dir, verbose=False, rebuild=False, log=None):
    """Start a service, drive client commands at it, capture redacted service logs."""
    work = Path(out_dir).resolve() / sc["name"]
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    tag = uuid.uuid4().hex[:8]
    net, svc_name = f"detlab-{tag}", f"detlab-svc-{tag}"
    svc, cl = sc["service"], sc["client"]
    _docker("network", "create", net)
    try:
        env = [x for k, v in svc.get("env", {}).items() for x in ("-e", f"{k}={v}")]
        entry = ["--entrypoint", svc["entrypoint"]] if svc.get("entrypoint") else []
        _docker("run", "-d", "--name", svc_name, "--network", net, *env, *entry,
                *svc.get("docker_args", []), svc["image"], *svc.get("command", []))
        ready = re.compile(svc.get("ready", "."))
        deadline = time.time() + svc.get("timeout", 120)
        while not ready.search("\n".join(_logs(svc_name))):
            state = _docker("inspect", "-f", "{{.State.Running}}", svc_name, check=False).strip()
            if state == "false":
                raise LabError(f"{sc['name']}: service exited\n" + "\n".join(_logs(svc_name)[-15:]))
            if time.time() > deadline:
                raise LabError(f"{sc['name']}: service not ready after {svc.get('timeout', 120)}s")
            time.sleep(1)
        time.sleep(svc.get("settle", 1))
        since = time.time()

        client_image = lab_image({"name": sc["name"] + "-client", "image": cl["image"],
                                  "setup": cl.get("setup", [])}, rebuild, log)
        script = "set +e\n" + "\n".join(c.replace("{service}", svc_name) for c in cl["commands"])
        subprocess.run(["docker", "run", "--rm", "--network", net, "--entrypoint", "sh", client_image, "-c", script],
                       text=True, capture_output=not verbose)
        time.sleep(svc.get("flush", 2))

        raw = _logs(svc_name, since)
        keep = re.compile(sc.get("keep", "."))
        lines = [l for l in raw if keep.search(l)]

        mapping = {}
        for i, ip in enumerate(_docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                                       svc_name).split()):
            mapping[ip] = str(_DOC_SERVER + i)
        subnet = ipaddress.ip_network(_docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}}{{end}}",
                                              net).strip(), strict=False)
        n = 0
        for line in lines:
            for ip in _IPV4.findall(line):
                try:
                    inside = ipaddress.ip_address(ip) in subnet
                except ValueError:
                    continue
                if inside and ip not in mapping:
                    mapping[ip] = str(_DOC_CLIENT + n); n += 1
        alias = svc.get("hostname", "service.example")
        host = socket.gethostname()
        lines = [redact(l, mapping).replace(svc_name, alias) for l in lines]
        if len(host) > 2:
            lines = [l.replace(host, "host.example") for l in lines]
    finally:
        subprocess.run(["docker", "rm", "-f", svc_name], capture_output=True)
        subprocess.run(["docker", "network", "rm", net], capture_output=True)

    out = work / f"{sc['name']}.log"
    out.write_text("\n".join(lines) + ("\n" if lines else ""))
    (work / "meta.json").write_text(json.dumps({"redacted_addresses": sorted(mapping.values()),
                                                "lines": len(lines)}, indent=2))
    return out, lines
