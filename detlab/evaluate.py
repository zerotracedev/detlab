"""Sigma detection evaluator for process-creation events.

Implements the parts of the Sigma specification that Linux process rules use:
case-insensitive matching with `*`/`?` wildcards, the modifiers contains,
startswith, endswith, all, re (with i/m/s), cased, exists, windash, and the full
condition grammar (and/or/not, parentheses, `1 of`/`all of` with wildcards and
`them`). Unsupported constructs raise UnsupportedRule so callers can skip them.
"""

import re
from functools import lru_cache


class UnsupportedRule(Exception):
    pass


_KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "exists", "windash"}


@lru_cache(maxsize=4096)
def _glob(value, mode, cased):
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1])); i += 2; continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c)); i += 1
    body = "".join(out)
    if mode == "contains":
        body = ".*" + body + ".*"
    elif mode == "startswith":
        body = body + ".*"
    elif mode == "endswith":
        body = ".*" + body
    return re.compile(body, re.S if cased else re.S | re.I)


def _windash(v):
    if not v.startswith("-") and " -" not in v:
        return [v]
    alts = {v}
    for repl in ("/", "\u2013", "\u2014", "\u2015"):
        alts.add(re.sub(r"(^|\s)-", lambda m: m.group(1) + repl, v))
    return sorted(alts)


def _match_value(field_val, mods, value):
    if "exists" in mods:
        return (field_val is not None) == bool(value)
    if value is None:
        return field_val is None
    if field_val is None:
        return False
    fv = str(field_val)
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        return re.search(str(value), fv, flags) is not None
    mode = next((m for m in ("contains", "startswith", "endswith") if m in mods), "exact")
    cased = "cased" in mods
    vals = _windash(str(value)) if "windash" in mods else [str(value)]
    return any(_glob(v, mode, cased).fullmatch(fv) for v in vals)


def _match_item(event, key, values):
    field, *mods = key.split("|")
    unknown = set(mods) - _KNOWN
    if unknown:
        raise UnsupportedRule(f"modifier {'|'.join(sorted(unknown))}")
    vals = values if isinstance(values, list) else [values]
    if not vals:
        return False
    hits = (_match_value(event.get(field), mods, v) for v in vals)
    return all(hits) if "all" in mods else any(hits)


def match_selection(event, selection):
    if isinstance(selection, list):
        if all(isinstance(s, dict) for s in selection):
            return any(match_selection(event, s) for s in selection)
        # keyword list: search the command line
        return any(_match_value(event.get("CommandLine"), ["contains"], str(k)) for k in selection)
    if isinstance(selection, dict):
        return all(_match_item(event, k, v) for k, v in selection.items())
    if isinstance(selection, str):
        return _match_value(event.get("CommandLine"), ["contains"], selection)
    raise UnsupportedRule(f"selection type {type(selection).__name__}")


# ------------------------------------------------------------ condition parser

_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\ball of\b|\b1 of\b|[\w*]+)", re.I)


def _tokens(cond):
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m:
            raise UnsupportedRule(f"condition near {cond[pos:pos + 15]!r}")
        out.append(m.group(1).lower() if m.group(1).lower() in ("and", "or", "not", "all of", "1 of") else m.group(1))
        pos = m.end()
    return out


@lru_cache(maxsize=2048)
def _compile(cond):
    toks = _tokens(cond)
    i = 0

    def peek():
        return toks[i] if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def expr():
        node = term()
        while peek() == "or":
            take(); node = ("or", node, term())
        return node

    def term():
        node = factor()
        while peek() == "and":
            take(); node = ("and", node, factor())
        return node

    def factor():
        t = peek()
        if t == "not":
            take(); return ("not", factor())
        if t == "(":
            take(); node = expr()
            if take() != ")":
                raise UnsupportedRule("unbalanced parentheses")
            return node
        if t in ("all of", "1 of"):
            take(); return ("of", t, take())
        if t is None:
            raise UnsupportedRule("empty condition")
        return ("sel", take())

    tree = expr()
    if i != len(toks):
        raise UnsupportedRule(f"trailing tokens in condition {cond!r}")
    return tree


def _names(pattern, sels):
    if pattern == "them":
        return [n for n in sels if not n.startswith("_")]
    rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
    return [n for n in sels if rx.match(n)]


def _eval(node, event, sels):
    kind = node[0]
    if kind == "or":
        return _eval(node[1], event, sels) or _eval(node[2], event, sels)
    if kind == "and":
        return _eval(node[1], event, sels) and _eval(node[2], event, sels)
    if kind == "not":
        return not _eval(node[1], event, sels)
    if kind == "of":
        names = _names(node[2], sels)
        if not names:
            raise UnsupportedRule(f"no selection matches {node[2]!r}")
        res = (match_selection(event, sels[n]) for n in names)
        return all(res) if node[1] == "all of" else any(res)
    name = node[1]
    if name not in sels:
        raise UnsupportedRule(f"unknown selection {name!r}")
    return match_selection(event, sels[name])


def match(event, detection):
    cond = detection.get("condition")
    if isinstance(cond, list):
        return any(match(event, {**detection, "condition": c}) for c in cond)
    if not isinstance(cond, str):
        raise UnsupportedRule("missing condition")
    if "|" in cond:
        raise UnsupportedRule("aggregation/pipe conditions")
    sels = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
    return _eval(_compile(cond), event, sels)


def score(detection, events):
    """Case-level result: a case is detected when any of its processes matches."""
    cases = {}
    for e in events:
        c = cases.setdefault(e["case"], {"label": e["label"], "cmd": e.get("source_command", e["CommandLine"]), "hit": False})
        if e.get("CommandLine") is not None:
            c["hit"] = c["hit"] or match(e, detection)
    pos = [c for c in cases.values() if c["label"] == "positive"]
    neg = [c for c in cases.values() if c["label"] == "negative"]
    return {
        "true_positive": sum(c["hit"] for c in pos), "positives": len(pos),
        "false_positive": sum(c["hit"] for c in neg), "negatives": len(neg),
        "missed": [c["cmd"] for c in pos if not c["hit"]],
        "false_hits": [c["cmd"] for c in neg if c["hit"]],
    }
