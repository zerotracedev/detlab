"""Parse `strace -f -e trace=execve` output into process events."""

import re

_LINE = re.compile(r'^(?:\[pid\s+)?(\d+)\]?\s+execve\("((?:[^"\\]|\\.)*)",\s*\[(.*?)\](?:\.\.\.)?,.*\)\s*=\s*(-?\d+)')
_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


def _unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n in _ESC:
                out.append(_ESC[n]); i += 2; continue
            if n == "x" and i + 3 < len(s):
                out.append(chr(int(s[i + 2:i + 4], 16))); i += 4; continue
            if n.isdigit():
                j = i + 1
                while j < len(s) and j < i + 4 and s[j] in "01234567":
                    j += 1
                out.append(chr(int(s[i + 1:j], 8))); i = j; continue
        out.append(c); i += 1
    return "".join(out)


def parse(text):
    """Return successful execve calls as dicts: pid, Image, argv, CommandLine."""
    events = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m or m.group(4) != "0":
            continue
        argv = [_unescape(a) for a in _ARG.findall(m.group(3))]
        events.append({
            "pid": int(m.group(1)),
            "Image": _unescape(m.group(2)),
            "argv": argv,
            "CommandLine": " ".join(argv),
        })
    return events
