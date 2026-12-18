"""Load and validate scenario files."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCENARIO_DIR = ROOT / "scenarios"

_REQUIRED = {
    "process": ["name", "title", "image", "positive", "negative"],
    "logs": ["name", "title", "service", "client"],
}


class ScenarioError(ValueError):
    pass


def load(name_or_path):
    path = Path(name_or_path)
    if not path.suffix:
        path = SCENARIO_DIR / f"{name_or_path}.yml"
    if not path.exists():
        raise ScenarioError(f"scenario not found: {name_or_path}")
    data = yaml.safe_load(path.read_text())
    mode = data.setdefault("mode", "process")
    if mode not in _REQUIRED:
        raise ScenarioError(f"{path.name}: unknown mode {mode!r}")
    missing = [k for k in _REQUIRED[mode] if k not in data]
    if missing:
        raise ScenarioError(f"{path.name}: missing {', '.join(missing)}")
    data["_path"] = path
    return data


def all_scenarios():
    return [load(p) for p in sorted(SCENARIO_DIR.glob("*.yml"))]
