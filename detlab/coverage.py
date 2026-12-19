"""Measure which Sigma rules detect which lab scenarios."""

import json
from pathlib import Path

import yaml

from .evaluate import UnsupportedRule, score
from .scenario import techniques


LEVELS = ["informational", "low", "medium", "high", "critical"]


def load_rules(paths, min_level=None, statuses=None):
    """Linux process_creation rules from files or directories (recursively)."""
    rules, skipped = [], 0
    files = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(p.rglob("*.yml")) + sorted(p.rglob("*.yaml"))
        elif p.exists():
            files.append(p)
        else:
            raise FileNotFoundError(f"rule path not found: {p}")
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text()))
        except yaml.YAMLError:
            skipped += 1
            continue
        for d in docs:
            if not isinstance(d, dict) or "detection" not in d:
                continue
            ls = d.get("logsource") or {}
            if ls.get("category") != "process_creation" or ls.get("product") != "linux":
                continue
            lvl = d.get("level") if d.get("level") in LEVELS else "informational"
            if min_level and LEVELS.index(lvl) < LEVELS.index(min_level):
                continue
            if statuses and d.get("status") not in statuses:
                continue
            if True:
                rules.append({"title": d.get("title", f.stem), "id": d.get("id"), "level": d.get("level"),
                              "status": d.get("status"), "path": str(f), "detection": d["detection"]})
    return rules, skipped


def measure(scenarios_events, rules):
    """scenarios_events: list of (scenario, events). Returns a report dict."""
    unsupported = {}
    rows = []
    for sc, events in scenarios_events:
        hits, fps = [], []
        cases_hit = set()
        neg_hit = set()
        for r in rules:
            try:
                res = score(r["detection"], events)
            except UnsupportedRule as e:
                unsupported[r["path"]] = str(e)
                continue
            except Exception as e:  # malformed rule
                unsupported[r["path"]] = f"error: {e}"
                continue
            if res["true_positive"]:
                hits.append({"title": r["title"], "id": r["id"], "level": r["level"],
                             "detected": res["true_positive"], "of": res["positives"]})
                cases_hit.update(c for c in _hit_cases(r["detection"], events, "positive"))
            if res["false_positive"]:
                fps.append({"title": r["title"], "id": r["id"], "level": r["level"],
                            "commands": res["false_hits"]})
                neg_hit.update(res["false_hits"])
        pos_cases = sorted({e["case"] for e in events if e["label"] == "positive"})
        rows.append({
            "scenario": sc["name"], "title": sc["title"], "techniques": techniques(sc),
            "positives": len(pos_cases), "detected": len(cases_hit),
            "missed_commands": sorted({e["source_command"] for e in events
                                       if e["label"] == "positive" and e["case"] not in cases_hit}),
            "rules": sorted(hits, key=lambda h: (-h["detected"], h["title"])),
            "false_positive_rules": sorted(fps, key=lambda h: h["title"]),
        })
    total_pos = sum(r["positives"] for r in rows)
    total_hit = sum(r["detected"] for r in rows)
    return {
        "rules_evaluated": len(rules) - len(unsupported), "rules_unsupported": len(unsupported),
        "unsupported": unsupported, "scenarios": rows,
        "summary": {"scenarios": len(rows), "fully_covered": sum(r["detected"] == r["positives"] for r in rows),
                    "uncovered": sum(r["detected"] == 0 for r in rows),
                    "positive_cases": total_pos, "detected_cases": total_hit},
    }


def _hit_cases(detection, events, label):
    from .evaluate import match
    out = set()
    for e in events:
        if e["label"] == label and e.get("CommandLine") is not None and match(e, detection):
            out.add(e["case"])
    return out


def _status(r):
    if r["positives"] == 0:
        return "n/a"
    if r["detected"] == r["positives"]:
        return "covered"
    return "partial" if r["detected"] else "MISSED"


def render_text(rep):
    lines = []
    w = max([len(r["scenario"]) for r in rep["scenarios"]] + [8])
    for r in rep["scenarios"]:
        lines.append(f"{r['scenario']:<{w}}  {_status(r):<8} {r['detected']}/{r['positives']} cases  "
                     f"{len(r['rules'])} rules  {len(r['false_positive_rules'])} FP rules  {','.join(r['techniques'])}")
        for h in r["rules"][:5]:
            lines.append(f"{'':<{w}}    + [{(h['level'] or '?')[:4]:<4}] {h['title']} ({h['detected']}/{h['of']})")
        for c in r["missed_commands"]:
            lines.append(f"{'':<{w}}    - missed: {c}")
        for f in r["false_positive_rules"]:
            lines.append(f"{'':<{w}}    ! FP [{(f['level'] or '?')[:4]:<4}] {f['title']} on {f['commands'][0]}")
    s = rep["summary"]
    lines.append("")
    lines.append(f"{s['detected_cases']}/{s['positive_cases']} attack cases detected; "
                 f"{s['fully_covered']}/{s['scenarios']} scenarios fully covered, {s['uncovered']} with no detection. "
                 f"{rep['rules_evaluated']} rules evaluated, {rep['rules_unsupported']} skipped (unsupported syntax).")
    return "\n".join(lines)


def render_markdown(rep):
    s = rep["summary"]
    out = [
        "# Detection coverage", "",
        f"**{s['detected_cases']}/{s['positive_cases']}** attack cases detected, "
        f"**{s['fully_covered']}/{s['scenarios']}** scenarios fully covered, "
        f"**{s['uncovered']}** with no detection. "
        f"{rep['rules_evaluated']} rules evaluated, {rep['rules_unsupported']} skipped.", "",
        "| Scenario | ATT&CK | Status | Cases | Detecting rules | False-positive rules |",
        "|---|---|---|---|---|---|",
    ]
    for r in rep["scenarios"]:
        rules = "<br>".join(f"{h['title']} ({h['level']}, {h['detected']}/{h['of']})" for h in r["rules"][:5]) or "—"
        fps = "<br>".join(f"{f['title']} ({f['level']})" for f in r["false_positive_rules"]) or "—"
        out.append(f"| `{r['scenario']}` | {', '.join(r['techniques']) or '—'} | {_status(r)} | "
                   f"{r['detected']}/{r['positives']} | {rules} | {fps} |")
    missed = [(r["scenario"], c) for r in rep["scenarios"] for c in r["missed_commands"]]
    if missed:
        out += ["", "## Missed attack commands", ""]
        out += [f"- `{s}`: `{c}`" for s, c in missed]
    return "\n".join(out) + "\n"


def render(rep, fmt):
    if fmt == "json":
        return json.dumps(rep, indent=2, ensure_ascii=False)
    if fmt == "markdown":
        return render_markdown(rep)
    return render_text(rep)
