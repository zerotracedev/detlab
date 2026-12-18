"""Export captured fixtures for other tools."""

import json
import shutil
from pathlib import Path

import yaml

SIGMA_FIELDS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine")


def crowdsec(sc, fixture_dir, dest):
    """Write a CrowdSec hubtest skeleton: .tests/<name>/{config.yaml,<name>.log}."""
    if sc["mode"] != "logs":
        raise ValueError("crowdsec export needs a logs scenario")
    log = Path(fixture_dir) / sc["name"] / f"{sc['name']}.log"
    if not log.exists():
        raise FileNotFoundError(f"{log} not found; run `detlab run {sc['name']}` first")
    cs = sc.get("crowdsec", {})
    test_dir = Path(dest) / ".tests" / sc["name"]
    test_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(log, test_dir / log.name)
    config = {
        "parsers": cs.get("parsers", []),
        "scenarios": cs.get("scenarios", []),
        "postoverflows": [],
        "log_file": log.name,
        "log_type": cs.get("log_type", sc["name"]),
        "labels": cs.get("labels", {}),
        "ignore_parsers": False,
    }
    if not config["labels"]:
        config.pop("labels")
    (test_dir / "config.yaml").write_text(yaml.safe_dump(config, sort_keys=False))
    return test_dir


def ndjson(sc, events, dest):
    """One JSON object per process with Sigma field names, plus the detlab label."""
    out = Path(dest) / f"{sc['name']}.ndjson"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as fh:
        for e in events:
            if e.get("CommandLine") is None:
                continue
            row = {k: e.get(k) for k in SIGMA_FIELDS}
            row.update({"detlab.scenario": sc["name"], "detlab.label": e["label"], "detlab.case": e["case"]})
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return out
