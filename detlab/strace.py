"""Parse `strace -f` output into process-creation events with parent information.

Handles interleaved multi-process output: `<unfinished ...>` / `<... resumed>`
pairs, `[pid N]` prefixes, and clone/clone3/fork/vfork for parent tracking.
"""

import re

_PREFIX = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(.*)$")
_CALL = re.compile(r"^(execve|execveat|clone3?|v?fork)\((.*)$")
_RESUMED = re.compile(r"^<\.\.\.\s+(execve|execveat|clone3?|v?fork) resumed>(.*)$")
_RESULT = re.compile(r"\)\s*=\s*(-?\d+)")
_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')
_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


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
            if n in "01234567":
                j = i + 1
                while j < len(s) and j < i + 4 and s[j] in "01234567":
                    j += 1
                out.append(chr(int(s[i + 1:j], 8))); i = j; continue
        out.append(c); i += 1
    return "".join(out)


def _exec_args(body):
    """Return (path, argv) from the text after `execve(`."""
    strings = _ARG.findall(body)
    if not strings:
        return None, []
    path = _unescape(strings[0][0])
    # argv is the bracketed list after the path; walk it string by string so a
    # "]" inside an argument (e.g. sed 's/[^:]*//') does not end the list early.
    first = _ARG.search(body)
    lb = body.find("[", first.end())
    argv = []
    if lb >= 0:
        pos = lb + 1
        while True:
            m = _ARG.match(body, pos)
            if not m:
                break
            argv.append(_unescape(m.group(1)))
            pos = m.end()
            if body.startswith(", ", pos):
                pos += 2
            else:
                break
    return path, argv


def parse(text):
    """Return successful process executions in order.

    Each event: pid, ppid, Image, argv, CommandLine, ParentImage, ParentCommandLine.
    """
    pending = {}           # pid -> (syscall, body)
    parent = {}            # pid -> ppid
    current = {}           # pid -> (image, cmdline) the pid is running now
    events = []

    def finish(pid, call, body, rest):
        m = _RESULT.search(rest)
        if not m:
            return
        ret = int(m.group(1))
        if call in ("execve", "execveat"):
            if ret != 0:
                return
            path, argv = _exec_args(body)
            if path is None:
                return
            if call == "execveat" and not path.startswith("/") and argv:
                path = argv[0]
            ppid = parent.get(pid)
            pimg, pcmd = current.get(ppid, (None, None)) if ppid else (None, None)
            cmd = " ".join(argv)
            events.append({"pid": pid, "ppid": ppid, "Image": path, "argv": argv, "CommandLine": cmd,
                           "ParentImage": pimg, "ParentCommandLine": pcmd})
            current[pid] = (path, cmd)
        elif ret > 0:
            parent[ret] = pid
            current.setdefault(ret, current.get(pid, (None, None)))

    for raw in text.splitlines():
        m = _PREFIX.match(raw.strip())
        if not m:
            continue
        pid = int(m.group(1) or m.group(2))
        rest = m.group(3)
        r = _RESUMED.match(rest)
        if r:
            call, tail = r.groups()
            body0 = pending.pop(pid, (call, ""))[1]
            finish(pid, call, body0 + tail, tail)
            continue
        c = _CALL.match(rest)
        if not c:
            continue
        call, body = c.groups()
        if body.rstrip().endswith("<unfinished ...>"):
            pending[pid] = (call, body.rsplit("<unfinished ...>", 1)[0])
            continue
        finish(pid, call, body, body)
    return events
