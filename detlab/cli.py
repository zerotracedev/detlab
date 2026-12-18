"""detlab command line."""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

from . import __version__, rulegen, runner
from .evaluate import score
from .scenario import ScenarioError, all_scenarios, load

SIGMA_CHECK = (
    "uv venv -q /tmp/v && . /tmp/v/bin/activate && "
    "uv pip install -q sigma-cli pySigma-validators-sigmahq >/dev/null 2>&1 && "
    "sigma plugin install -q validators-sigmahq >/dev/null 2>&1; "
    "sigma check --fail-on-error --fail-on-issues /rules/*.yml"
)


def cmd_list(args):
    for sc in all_scenarios():
        print(f"{sc['name']:<24} {sc['mode']:<8} {sc['title']}")


def cmd_run(args):
    sc = load(args.scenario)
    print(f"[detlab] {sc['name']}: starting {sc['mode']} lab", file=sys.stderr)
    if sc["mode"] == "process":
        path, events = runner.run_process(sc, args.out, args.verbose)
        cases = {e["case"] for e in events}
        print(f"[detlab] {len(events)} execve events from {len(cases)} cases -> {path}")
    else:
        path, lines = runner.run_logs(sc, args.out, args.verbose)
        print(f"[detlab] {len(lines)} log lines (IPs redacted to RFC 5737) -> {path}")


def cmd_rule(args):
    sc = load(args.scenario)
    if sc["mode"] != "process":
        sys.exit("rule drafting supports process scenarios; log scenarios produce fixtures only")
    events = runner.load_events(sc["name"], args.out)
    focus = rulegen.pick_focus(events, sc.get("focus"))
    if sc.get("detection"):
        det, strategy = sc["detection"], "hand-written detection from the scenario file"
        res = score(det, events)
    else:
        det, strategy, res = rulegen.draft_detection(events, focus)
    text = rulegen.to_yaml(sc, det)
    out = Path(args.output) if args.output else Path(args.out) / sc["name"] / rulegen.filename(sc)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(text)
    print(f"[detlab] focus binary : {focus}", file=sys.stderr)
    print(f"[detlab] strategy     : {strategy}", file=sys.stderr)
    print(f"[detlab] positives    : {res['true_positive']}/{res['positives']} matched", file=sys.stderr)
    print(f"[detlab] negatives    : {res['false_positive']}/{res['negatives']} matched (want 0)", file=sys.stderr)
    for m in res["missed"]:
        print(f"           missed  : {m}", file=sys.stderr)
    for f in res["false_hits"]:
        print(f"           FP      : {f}", file=sys.stderr)
    print(f"[detlab] written to {out} (draft: review before submitting)", file=sys.stderr)
    return 1 if res["missed"] or res["false_hits"] else 0


def cmd_test(args):
    """Replay a rule file against a scenario's captured events."""
    sc = load(args.scenario)
    det = yaml.safe_load(Path(args.rule).read_text())["detection"]
    events = runner.load_events(sc["name"], args.out)
    by_case = {}
    for e in events:
        by_case.setdefault((e["label"], e["case"], e["source_command"]), []).append(e)
    from .evaluate import match
    bad = 0
    for (label, case, cmd), evs in sorted(by_case.items()):
        hit = any(match(e, det) for e in evs)
        ok = hit == (label == "positive")
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {label:<8} {'hit ' if hit else 'miss'} {cmd}")
    print(f"[detlab] {len(by_case) - bad}/{len(by_case)} cases as expected")
    return 1 if bad else 0


def cmd_check(args):
    if not shutil.which("docker"):
        sys.exit("docker is required")
    rule = Path(args.rule).resolve()
    res = subprocess.run(["docker", "run", "--rm", "-v", f"{rule.parent}:/rules:ro",
                          "ghcr.io/astral-sh/uv:python3.12-bookworm", "sh", "-c",
                          SIGMA_CHECK.replace("/rules/*.yml", f"/rules/{rule.name}")])
    return res.returncode


def main(argv=None):
    p = argparse.ArgumentParser(prog="detlab", description=__doc__)
    p.add_argument("--version", action="version", version=f"detlab {__version__}")
    p.add_argument("--out", default="fixtures", help="fixture directory (default: ./fixtures)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list scenarios").set_defaults(fn=cmd_list)
    r = sub.add_parser("run", help="run a scenario and capture telemetry")
    r.add_argument("scenario"); r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(fn=cmd_run)
    g = sub.add_parser("rule", help="draft a Sigma rule from captured events")
    g.add_argument("scenario"); g.add_argument("-o", "--output")
    g.set_defaults(fn=cmd_rule)
    t = sub.add_parser("test", help="replay a Sigma rule against captured events")
    t.add_argument("scenario"); t.add_argument("rule")
    t.set_defaults(fn=cmd_test)
    c = sub.add_parser("check", help="validate a rule with sigma-cli + SigmaHQ validators (Docker)")
    c.add_argument("rule"); c.set_defaults(fn=cmd_check)
    args = p.parse_args(argv)
    try:
        return args.fn(args) or 0
    except (ScenarioError, FileNotFoundError, ValueError, RuntimeError) as e:
        print(f"detlab: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
