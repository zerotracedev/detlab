"""detlab: run attack techniques in throwaway Docker labs, capture real telemetry,
draft detection rules from it and measure which rules actually fire."""

import argparse
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import yaml

from . import __version__, coverage, export, rulegen, runner
from .evaluate import UnsupportedRule, match, score
from .scenario import BUILTIN_DIR, ScenarioError, add_dirs, dirs, load, select, techniques

SIGMA_IMAGE = "ghcr.io/astral-sh/uv:python3.12-bookworm"
SIGMA_CHECK = (
    "uv venv -q /tmp/v && . /tmp/v/bin/activate && "
    "uv pip install -q sigma-cli pySigma-validators-sigmahq >/dev/null 2>&1 && "
    "sigma plugin install -q validators-sigmahq >/dev/null 2>&1; "
    "sigma check --fail-on-error --fail-on-issues {files}"
)


def say(msg):
    print(f"[detlab] {msg}", file=sys.stderr)


def _need_docker():
    if not runner.docker_available():
        raise runner.LabError("Docker is not available; install it and make sure `docker info` works")


# ----------------------------------------------------------------- commands

def cmd_list(a):
    scs = select(tag=a.tag, mode=a.mode)
    if a.json:
        print(json.dumps([{"name": s["name"], "mode": s["mode"], "title": s["title"],
                           "techniques": techniques(s), "level": s.get("level")} for s in scs], indent=2))
        return
    for s in scs:
        print(f"{s['name']:<30} {s['mode']:<8} {','.join(techniques(s)):<18} {s['title']}")
    say(f"{len(scs)} scenarios from: " + ", ".join(str(d) for d in dirs()))


def cmd_show(a):
    sc = load(a.scenario)
    print(Path(sc["_path"]).read_text())


def cmd_run(a):
    _need_docker()
    scs = select(None if a.all else a.scenarios, a.tag, a.mode)
    if not scs:
        raise ScenarioError("nothing to run: give scenario names, --all or --tag")
    failed = 0
    for sc in scs:
        say(f"{sc['name']}: {sc['mode']} lab")
        try:
            if sc["mode"] == "process":
                path, events = runner.run_process(sc, a.out, a.verbose, a.rebuild, say)
                cases = {e["case"] for e in events}
                empty = sorted({e["source_command"] for e in events if e.get("CommandLine") is None})
                say(f"{sc['name']}: {sum(e.get('CommandLine') is not None for e in events)} processes "
                    f"from {len(cases)} cases -> {path}")
                for c in empty:
                    say(f"  warning: no process executed for: {c}")
            else:
                path, lines = runner.run_logs(sc, a.out, a.verbose, a.rebuild, say)
                say(f"{sc['name']}: {len(lines)} log lines (IPs redacted to documentation ranges) -> {path}")
                if not lines:
                    say("  warning: no log lines kept; check `keep:` and the client commands")
        except runner.LabError as e:
            failed += 1
            say(f"FAILED {e}")
    return 1 if failed else 0


def _report(res):
    say(f"positives : {res['true_positive']}/{res['positives']} cases detected")
    say(f"negatives : {res['false_positive']}/{res['negatives']} cases matched (want 0)")
    for m in res["missed"]:
        say(f"  missed  : {m}")
    for f in res["false_hits"]:
        say(f"  FP      : {f}")


def cmd_rule(a):
    sc = load(a.scenario)
    if sc["mode"] != "process":
        raise ScenarioError("rule drafting needs a process scenario; use `detlab export` for log scenarios")
    events = [e for e in runner.load_events(sc["name"], a.out) if e.get("CommandLine") is not None]
    if sc.get("detection") and not a.draft:
        det, strategy, focus = sc["detection"], "detection from the scenario file", sc.get("focus", "-")
        res = score(det, events)
    else:
        focus = rulegen.pick_focus(events, sc.get("focus"))
        det, strategy, res = rulegen.draft_detection(events, focus)
    text = rulegen.to_yaml(sc, det)
    out = Path(a.output) if a.output else Path(a.out) / sc["name"] / rulegen.filename(sc)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(text, end="")
    say(f"focus     : {focus}")
    say(f"strategy  : {strategy}")
    _report(res)
    say(f"written   : {out} (draft: review it before you submit it anywhere)")
    return 1 if res["missed"] or res["false_hits"] else 0


def cmd_test(a):
    sc = load(a.scenario)
    doc = yaml.safe_load(Path(a.rule).read_text())
    events = runner.load_events(sc["name"], a.out)
    cases = {}
    for e in events:
        cases.setdefault((e["label"], e["case"], e["source_command"]), []).append(e)
    bad = 0
    for (label, _, cmd), evs in sorted(cases.items()):
        hit = any(e.get("CommandLine") is not None and match(e, doc["detection"]) for e in evs)
        ok = hit == (label == "positive")
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'}  {label:<8} {'hit ' if hit else 'miss'}  {cmd}")
    say(f"{len(cases) - bad}/{len(cases)} cases as expected for {doc.get('title', a.rule)}")
    return 1 if bad else 0


def cmd_coverage(a):
    rules, broken = coverage.load_rules(a.rules, a.min_level, a.status)
    if not rules:
        raise ScenarioError("no Linux process_creation rules found in the given paths")
    scs = select(a.scenario or None, a.tag, "process")
    pairs, missing = [], []
    for sc in scs:
        try:
            pairs.append((sc, runner.load_events(sc["name"], a.out)))
        except FileNotFoundError:
            missing.append(sc["name"])
    if missing:
        say(f"no fixtures for {', '.join(missing)}; run `detlab run --all` first (skipped)")
    if not pairs:
        raise ScenarioError("no captured scenarios to measure")
    rep = coverage.measure(pairs, rules)
    text = coverage.render(rep, a.format)
    if a.output:
        Path(a.output).write_text(text)
        say(f"written {a.output}")
    else:
        print(text)
    if broken:
        say(f"{broken} rule files could not be parsed as YAML")
    if a.fail_under is not None:
        s = rep["summary"]
        pct = 100 * s["detected_cases"] / max(1, s["positive_cases"])
        if pct < a.fail_under:
            say(f"coverage {pct:.0f}% is below --fail-under {a.fail_under}")
            return 1
    return 0


def cmd_export(a):
    sc = load(a.scenario)
    if a.format == "crowdsec":
        path = export.crowdsec(sc, a.out, a.dest)
    else:
        path = export.ndjson(sc, runner.load_events(sc["name"], a.out), a.dest)
    say(f"exported {path}")


def cmd_check(a):
    _need_docker()
    files = [Path(f).resolve() for f in a.rules]
    for f in files:
        if not f.exists():
            raise FileNotFoundError(f"{f} not found")
    mounts = []
    for i, f in enumerate(files):
        mounts += ["-v", f"{f}:/rules/{i}/{f.name}:ro"]
    names = " ".join(f"/rules/{i}/{f.name}" for i, f in enumerate(files))
    say(f"validating {len(files)} rule(s) with sigma-cli and the SigmaHQ validators")
    return subprocess.run(["docker", "run", "--rm", *mounts, SIGMA_IMAGE, "sh", "-c",
                           SIGMA_CHECK.format(files=names)]).returncode


TEMPLATES = {
    "process": """\
        name: {name}
        title: {title}
        description: Detects ...
        mode: process
        image: alpine:3.20
        setup:                        # baked into a cached image; strace is required
          - apk add -q strace
        prepare: []                   # run at lab start, before tracing (servers, files, ip addr ...)
        positive:                     # each command is one attack case that must be detected
          - echo replace me
        negative:                     # look-alike benign commands that must not be detected
          - echo benign
        # focus: binary-name          # optional: binary the drafted rule is built around
        # detection: {{...}}          # optional: your own Sigma detection, scored instead of the draft
        references:
          - https://attack.mitre.org/techniques/TXXXX/
        tags: [attack.execution, attack.tXXXX]
        level: medium
        falsepositives:
          - Unknown
        """,
    "logs": """\
        name: {name}
        title: {title}
        description: ...
        mode: logs
        service:
          image: nginx:1.27-alpine
          ready: start worker processes   # regex in the service log that means "ready"
          timeout: 60
        client:
          image: alpine:3.20
          setup: []
          commands:                       # {{service}} is replaced with the service hostname
            - wget -q -O- http://{{service}}/ || true
        keep: .                           # regex; only matching log lines are kept
        crowdsec:
          log_type: nginx
          parsers: []
          scenarios: []
        """,
}


def cmd_new(a):
    dest = Path(a.dir) / f"{a.name}.yml"
    if dest.exists():
        raise ScenarioError(f"{dest} already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    title = a.name.replace("-", " ").title()
    dest.write_text(textwrap.dedent(TEMPLATES[a.mode]).format(name=a.name, title=title))
    say(f"created {dest}; run it with: detlab --scenarios {dest.parent} run {a.name}")


def cmd_doctor(a):
    ok = True
    print(f"detlab {__version__}, python {sys.version.split()[0]}")
    if runner.docker_available():
        v = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True)
        print(f"docker  ok ({v.stdout.strip()})")
    else:
        ok = False
        print("docker  MISSING: install Docker and make sure `docker info` works for this user")
    for d in dirs():
        print(f"scenarios {d} ({len(list(d.glob('*.y*ml')))} files)")
    try:
        n = len(select())
        print(f"scenario files valid ({n})")
    except ScenarioError as e:
        ok = False
        print(f"scenario error: {e}")
    return 0 if ok else 1


# --------------------------------------------------------------------- main

def build_parser():
    p = argparse.ArgumentParser(prog="detlab", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"detlab {__version__}")
    p.add_argument("--out", default="fixtures", help="where captures are written and read first (default: ./fixtures); "
                   "built-in scenarios fall back to the fixtures shipped with detlab")
    p.add_argument("--scenarios", dest="scenario_dirs", action="append", default=[], metavar="DIR",
                   help="extra scenario directory (repeatable; also DETLAB_SCENARIOS)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    s = sub.add_parser("list", help="list scenarios")
    s.add_argument("--tag", help="filter by tag or technique, e.g. t1611 or persistence")
    s.add_argument("--mode", choices=["process", "logs"])
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_list)

    s = sub.add_parser("show", help="print a scenario file")
    s.add_argument("scenario"); s.set_defaults(fn=cmd_show)

    s = sub.add_parser("run", help="run scenarios in Docker and capture telemetry")
    s.add_argument("scenarios", nargs="*")
    s.add_argument("--all", action="store_true", help="run every scenario")
    s.add_argument("--tag"); s.add_argument("--mode", choices=["process", "logs"])
    s.add_argument("--rebuild", action="store_true", help="rebuild cached lab images")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("rule", help="write a Sigma rule from captured events and score it")
    s.add_argument("scenario"); s.add_argument("-o", "--output")
    s.add_argument("--draft", action="store_true", help="ignore the scenario's detection and draft one")
    s.set_defaults(fn=cmd_rule)

    s = sub.add_parser("test", help="replay a Sigma rule against a scenario's captured cases")
    s.add_argument("scenario"); s.add_argument("rule"); s.set_defaults(fn=cmd_test)

    s = sub.add_parser("coverage", help="measure which Sigma rules detect which scenarios")
    s.add_argument("rules", nargs="+", help="rule files or directories (e.g. sigma/rules/linux)")
    s.add_argument("--scenario", action="append", help="limit to these scenarios")
    s.add_argument("--min-level", choices=coverage.LEVELS,
                   help="only count rules at this level or above (medium = rules that usually alert)")
    s.add_argument("--status", action="append", help="only rules with this status (repeatable), e.g. stable")
    s.add_argument("--tag")
    s.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-under", type=float, metavar="PCT", help="exit 1 if detected cases %% is lower")
    s.set_defaults(fn=cmd_coverage)

    s = sub.add_parser("export", help="export fixtures (CrowdSec hubtest or NDJSON)")
    s.add_argument("scenario")
    s.add_argument("--format", choices=["crowdsec", "ndjson"], required=True)
    s.add_argument("-d", "--dest", default="export")
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("check", help="validate rules with sigma-cli + SigmaHQ validators (Docker)")
    s.add_argument("rules", nargs="+"); s.set_defaults(fn=cmd_check)

    s = sub.add_parser("new", help="create a scenario from a template")
    s.add_argument("name"); s.add_argument("--mode", choices=["process", "logs"], default="process")
    s.add_argument("--dir", default="scenarios"); s.set_defaults(fn=cmd_new)

    s = sub.add_parser("doctor", help="check Docker and scenario files")
    s.set_defaults(fn=cmd_doctor)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        add_dirs(args.scenario_dirs)
        return args.fn(args) or 0
    except (ScenarioError, FileNotFoundError, ValueError, runner.LabError, UnsupportedRule) as e:
        print(f"detlab: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
