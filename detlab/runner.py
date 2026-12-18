"""Run scenarios in throwaway Docker containers and collect telemetry."""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from . import strace

OUT_DIR = Path.cwd() / "fixtures"


def _docker(*args, check=True, capture=True):
    res = subprocess.run(["docker", *args], text=True, capture_output=capture)
    if check and res.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])}… failed:\n{res.stderr.strip()}")
    return res.stdout if capture else ""


# ---------------------------------------------------------------- process mode

def run_process(sc, out_dir=OUT_DIR, verbose=False):
    """Trace every positive/negative command with strace and store execve events."""
    work = Path(out_dir).resolve() / sc["name"]
    shutil.rmtree(work, ignore_errors=True)
    (work / "cmd").mkdir(parents=True)
    (work / "trace").mkdir()

    labels = {}
    for kind in ("positive", "negative"):
        for i, cmd in enumerate(sc[kind]):
            key = f"{kind[:3]}_{i:02d}"
            (work / "cmd" / f"{key}.sh").write_text(cmd + "\n")
            labels[key] = (kind, cmd)

    setup = "\n".join(sc.get("setup", []))
    (work / "run.sh").write_text(f"""#!/bin/sh
set +e
{{
{setup}
}} >/lab/setup.log 2>&1
for f in /lab/cmd/*.sh; do
  b=$(basename "$f" .sh)
  timeout 60 strace -f -qq -e trace=execve -s 1024 -o "/lab/trace/$b.trace" sh "$f" >"/lab/trace/$b.out" 2>&1
done
chown -R "$HOST_UID:$HOST_GID" /lab
""")
    args = ["run", "--rm", "--cap-add", "SYS_PTRACE",
            "-e", f"HOST_UID={os.getuid()}", "-e", f"HOST_GID={os.getgid()}",
            "-v", f"{work}:/lab", *sc.get("docker_args", []),
            sc["image"], "sh", "/lab/run.sh"]
    _docker(*args, capture=not verbose)

    events = []
    for key, (kind, cmd) in sorted(labels.items()):
        tr = work / "trace" / f"{key}.trace"
        if not tr.exists():
            raise RuntimeError(f"no trace for {key}; see {work}/setup.log")
        evs = [e for e in strace.parse(tr.read_text())
               if not (e["argv"][:1] == ["sh"] and e["argv"][1:2] == [f"/lab/cmd/{key}.sh"])]
        for e in evs:
            e.update(label=kind, case=key, source_command=cmd)
            e.pop("pid", None)
            events.append(e)

    with open(work / "events.jsonl", "w") as fh:
        for e in events:
            fh.write(json.dumps(e) + "\n")
    shutil.rmtree(work / "cmd")
    (work / "run.sh").unlink()
    return work / "events.jsonl", events


def load_events(name, out_dir=OUT_DIR):
    path = Path(out_dir) / name / "events.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} not found; run `detlab run {name}` first")
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


# ------------------------------------------------------------------- logs mode

def _logs(name):
    res = subprocess.run(["docker", "logs", name], text=True, capture_output=True)
    return (res.stdout + res.stderr).splitlines()


_DOC_CLIENT = ipaddress.ip_address("198.51.100.10")
_DOC_SERVER = ipaddress.ip_address("203.0.113.2")


def _container_ip(cid):
    return _docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid).split()


def redact(text, mapping):
    for real, doc in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
        text = re.sub(rf"(?<![\d.]){re.escape(real)}(?![\d])", doc, text)
    return text


def run_logs(sc, out_dir=OUT_DIR, verbose=False):
    """Start a service, drive client commands at it, capture redacted service logs."""
    work = Path(out_dir).resolve() / sc["name"]
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    tag = uuid.uuid4().hex[:8]
    net, svc_name = f"detlab-{tag}", f"detlab-svc-{tag}"
    svc = sc["service"]
    _docker("network", "create", net)
    try:
        env = [x for k, v in svc.get("env", {}).items() for x in ("-e", f"{k}={v}")]
        entry = ["--entrypoint", svc["entrypoint"]] if svc.get("entrypoint") else []
        _docker("run", "-d", "--name", svc_name, "--network", net, *env, *entry,
                *svc.get("docker_args", []), svc["image"], *svc.get("command", []))
        ready = re.compile(svc.get("ready", "."))
        deadline = time.time() + svc.get("timeout", 120)
        while not ready.search("\n".join(_logs(svc_name))):
            if time.time() > deadline:
                raise RuntimeError(f"{svc_name} not ready after {svc.get('timeout', 120)}s")
            time.sleep(2)
        time.sleep(svc.get("settle", 1))
        before = len(_logs(svc_name))

        cl = sc["client"]
        script = "\n".join(c.replace("{service}", svc_name) for c in cl["commands"])
        _docker("run", "--rm", "--network", net, "--entrypoint", "sh", cl["image"], "-c", "set +e\n" + script,
                capture=not verbose, check=False)
        time.sleep(svc.get("flush", 2))

        raw = _logs(svc_name)[before:]
        keep = re.compile(sc.get("keep", "."))
        lines = [l for l in raw if keep.search(l)]

        mapping = {}
        for i, ip in enumerate(_container_ip(svc_name)):
            mapping[ip] = str(_DOC_SERVER + i)
        subnet = _docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}}{{end}}", net).strip()
        n = 0
        for line in lines:
            for ip in re.findall(r"\d+\.\d+\.\d+\.\d+", line):
                if ip not in mapping and subnet and ipaddress.ip_address(ip) in ipaddress.ip_network(subnet, strict=False):
                    mapping[ip] = str(_DOC_CLIENT + n); n += 1
        lines = [redact(l, mapping) for l in lines]
    finally:
        subprocess.run(["docker", "rm", "-f", svc_name], capture_output=True)
        subprocess.run(["docker", "network", "rm", net], capture_output=True)

    out = work / f"{sc['name']}.log"
    out.write_text("\n".join(lines) + ("\n" if lines else ""))
    (work / "meta.json").write_text(json.dumps({"redacted_addresses": sorted(mapping.values()), "lines": len(lines)}, indent=2))
    return out, lines
