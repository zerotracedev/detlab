"""Draft a Sigma process_creation rule from labelled execve events."""

import datetime
import uuid
from collections import Counter

from .evaluate import score


def _base(path):
    return path.rsplit("/", 1)[-1]


def pick_focus(events, focus=None):
    """Binary to build the rule around: explicit, or the one seen in every positive case."""
    if focus:
        return focus
    cases = {}
    for e in events:
        if e["label"] == "positive":
            cases.setdefault(e["case"], set()).add(_base(e["Image"]))
    if not cases:
        raise ValueError("no positive events captured")
    common = set.intersection(*cases.values())
    counts = Counter(_base(e["Image"]) for e in events if e["label"] == "positive")
    ranked = sorted(common or counts, key=lambda b: (-counts[b], b))
    shells = {"sh", "bash", "dash", "ash", "busybox", "timeout"}
    for b in ranked:
        if b not in shells:
            return b
    return ranked[0]


def draft_detection(events, focus):
    pos = [e for e in events if e["label"] == "positive" and _base(e["Image"]) == focus]
    neg = [e for e in events if e["label"] == "negative" and _base(e["Image"]) == focus]
    if not pos:
        raise ValueError(f"no positive events for {focus!r}")
    tok = lambda e: {a for a in e["argv"][1:] if len(a) > 1}
    neg_toks = set().union(*(tok(e) for e in neg)) if neg else set()
    common = set.intersection(*(tok(e) for e in pos)) - neg_toks

    det = {"selection_img": {"Image|endswith": f"/{focus}"}}
    if common:
        det["selection_cli"] = {"CommandLine|contains|all": sorted(f" {t}" for t in common)}
        strategy = "tokens shared by every positive and absent from negatives"
    else:
        distinct = sorted({f" {t}" for e in pos for t in tok(e)} - {f" {t}" for t in neg_toks})
        opts = sorted({t.split("=", 1)[0] for t in distinct if t.strip().startswith("-")})
        det["selection_cli"] = {"CommandLine|contains": opts or distinct}
        strategy = ("any option seen in a positive and never in a negative" if opts else
                    "any token seen in a positive and never in a negative (review: likely too broad)")
    det["condition"] = "all of selection_*"
    return det, strategy, score(det, pos + neg)


def filename(sc):
    """SigmaHQ convention: proc_creation_lnx_<snake_case>.yml"""
    return "proc_creation_lnx_" + sc["name"].replace("-", "_") + ".yml"


def _q(v):
    return "'" + str(v).replace("'", "''") + "'"


def to_yaml(sc, det):
    today = datetime.date.today().isoformat()
    lines = [
        f"title: {sc.get('rule_title', sc['title'])}",
        f"id: {uuid.uuid4()}",
        "status: experimental",
        f"description: {sc.get('description', 'Detects ' + sc['title'].lower() + '.')}",
        "references:",
        *[f"    - {r}" for r in sc.get("references", [])],
        f"author: {sc.get('author', 'detlab')}",
        f"date: {today}",
        "tags:",
        *[f"    - {t}" for t in sc.get("tags", [])],
        "logsource:",
        "    category: process_creation",
        "    product: linux",
        "detection:",
    ]
    for name, sel in det.items():
        if name == "condition":
            continue
        lines.append(f"    {name}:")
        if isinstance(sel, list):
            for item in sel:
                for j, (key, val) in enumerate(item.items()):
                    lead = "        - " if j == 0 else "          "
                    if isinstance(val, list):
                        lines.append(f"{lead}{key}:")
                        lines += [f"              - {_q(v)}" for v in val]
                    else:
                        lines.append(f"{lead}{key}: {_q(val)}")
            continue
        for key, val in sel.items():
            if isinstance(val, list):
                lines.append(f"        {key}:")
                lines += [f"            - {_q(v)}" for v in val]
            else:
                lines.append(f"        {key}: {_q(val)}")
    lines.append(f"    condition: {det['condition']}")
    lines += ["falsepositives:", *[f"    - {f}" for f in sc.get("falsepositives", ["Unknown"])],
              f"level: {sc.get('level', 'medium')}"]
    return "\n".join(lines) + "\n"
