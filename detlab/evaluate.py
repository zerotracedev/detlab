"""Minimal Sigma detection evaluator for process_creation fields.

Supports the modifiers detlab emits: contains, endswith, startswith, re, all.
"""

import re


def _match_value(field_val, mods, value):
    if field_val is None:
        return False
    if "re" in mods:
        return re.search(value, field_val) is not None
    if "contains" in mods:
        return value in field_val
    if "endswith" in mods:
        return field_val.endswith(value)
    if "startswith" in mods:
        return field_val.startswith(value)
    return field_val == value


def _match_item(event, key, values):
    field, *mods = key.split("|")
    vals = values if isinstance(values, list) else [values]
    hits = [_match_value(event.get(field), mods, str(v)) for v in vals]
    return all(hits) if "all" in mods else any(hits)


def match_selection(event, selection):
    if isinstance(selection, list):
        return any(match_selection(event, s) for s in selection)
    return all(_match_item(event, k, v) for k, v in selection.items())


def match(event, detection):
    """Evaluate the condition forms detlab generates and SigmaHQ commonly uses."""
    cond = detection["condition"].strip()
    sel = {k: v for k, v in detection.items() if k != "condition"}

    def group(expr):
        expr = expr.strip()
        m = re.fullmatch(r"(all|1) of (\w+)\*", expr)
        if m:
            names = [n for n in sel if n.startswith(m.group(2))]
            res = [match_selection(event, sel[n]) for n in names]
            return all(res) if m.group(1) == "all" else any(res)
        return match_selection(event, sel[expr])

    def boolean(expr):
        if " and not " in expr:
            left, right = expr.split(" and not ", 1)
            return boolean(left) and not group(right)
        if " and " in expr:
            return all(group(p) for p in expr.split(" and "))
        if " or " in expr:
            return any(group(p) for p in expr.split(" or "))
        return group(expr)

    return boolean(cond)


def score(detection, events):
    """Case-level result: a case is detected when any of its processes matches."""
    cases = {}
    for e in events:
        c = cases.setdefault(e["case"], {"label": e["label"], "cmd": e.get("source_command", e["CommandLine"]), "hit": False})
        c["hit"] = c["hit"] or match(e, detection)
    pos = [c for c in cases.values() if c["label"] == "positive"]
    neg = [c for c in cases.values() if c["label"] == "negative"]
    return {
        "true_positive": sum(c["hit"] for c in pos), "positives": len(pos),
        "false_positive": sum(c["hit"] for c in neg), "negatives": len(neg),
        "missed": [c["cmd"] for c in pos if not c["hit"]],
        "false_hits": [c["cmd"] for c in neg if c["hit"]],
    }
