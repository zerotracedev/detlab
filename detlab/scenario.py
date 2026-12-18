"""Load and validate scenario files.

Built-in scenarios ship inside the package. Extra directories can be added with
`--scenarios DIR` (repeatable) or the DETLAB_SCENARIOS environment variable
(os.pathsep separated). A scenario in a later directory overrides a built-in
one with the same name.
"""

import os
import re
from pathlib import Path

import yaml

BUILTIN_DIR = Path(__file__).resolve().parent / "scenarios"
_extra_dirs = []

_REQUIRED = {
    "process": ["name", "title", "image", "positive"],
    "logs": ["name", "title", "service", "client"],
}
_KEYS = {
    "name", "title", "rule_title", "description", "mode", "image", "setup", "prepare", "docker_args",
    "positive", "negative", "focus", "detection", "references", "tags", "level", "falsepositives",
    "author", "service", "client", "keep", "crowdsec", "timeout",
}


class ScenarioError(ValueError):
    pass


def add_dirs(dirs):
    for d in dirs:
        p = Path(d).expanduser().resolve()
        if not p.is_dir():
            raise ScenarioError(f"scenario directory not found: {d}")
        if p not in _extra_dirs:
            _extra_dirs.append(p)


def dirs():
    env = [Path(p).expanduser().resolve() for p in os.environ.get("DETLAB_SCENARIOS", "").split(os.pathsep) if p]
    return [BUILTIN_DIR, *env, *_extra_dirs]


def _index():
    found = {}
    for d in dirs():
        for p in sorted(d.glob("*.yml")) + sorted(d.glob("*.yaml")):
            found[p.stem] = p
    return found


def validate(data, path):
    mode = data.setdefault("mode", "process")
    if mode not in _REQUIRED:
        raise ScenarioError(f"{path.name}: unknown mode {mode!r}")
    missing = [k for k in _REQUIRED[mode] if k not in data]
    if missing:
        raise ScenarioError(f"{path.name}: missing {', '.join(missing)}")
    unknown = set(data) - _KEYS - {"_path"}
    if unknown:
        raise ScenarioError(f"{path.name}: unknown keys {', '.join(sorted(unknown))}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", data["name"]):
        raise ScenarioError(f"{path.name}: name must be lowercase letters, digits and dashes")
    if data["name"] != path.stem:
        raise ScenarioError(f"{path.name}: name {data['name']!r} must match the file name")
    if mode == "process":
        for key in ("positive", "negative", "setup", "prepare"):
            if not isinstance(data.get(key, []), list):
                raise ScenarioError(f"{path.name}: {key} must be a list of commands")
        if not data["positive"]:
            raise ScenarioError(f"{path.name}: needs at least one positive command")
    return data


def load(name_or_path):
    path = Path(name_or_path)
    if path.suffix not in (".yml", ".yaml"):
        path = _index().get(str(name_or_path))
        if path is None:
            raise ScenarioError(f"scenario not found: {name_or_path} (try `detlab list`)")
    elif not path.exists():
        raise ScenarioError(f"scenario file not found: {name_or_path}")
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict):
        raise ScenarioError(f"{path.name}: not a mapping")
    data["_path"] = path
    return validate(data, path)


def all_scenarios():
    return [load(p) for p in _index().values()]


def techniques(sc):
    return sorted(t.split(".", 1)[1].upper() for t in sc.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t))


def select(names=None, tag=None, mode=None):
    scs = [load(n) for n in names] if names else all_scenarios()
    if tag:
        tag = tag.lower()
        scs = [s for s in scs if any(tag == t.lower() or t.lower().endswith("." + tag) for t in s.get("tags", []))]
    if mode:
        scs = [s for s in scs if s["mode"] == mode]
    return scs
