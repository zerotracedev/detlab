import tempfile
import unittest
from pathlib import Path

from detlab import export, scenario
from detlab.cli import main


class BuiltinScenarios(unittest.TestCase):
    def test_all_builtin_scenarios_are_valid(self):
        scs = scenario.all_scenarios()
        self.assertGreaterEqual(len(scs), 18)
        for sc in scs:
            if sc["mode"] == "process":
                self.assertTrue(sc.get("negative"), f"{sc['name']} needs negative cases")
                self.assertTrue(scenario.techniques(sc), f"{sc['name']} needs an ATT&CK technique tag")
                self.assertIn("strace", " ".join(sc.get("setup", [])), sc["name"])

    def test_tag_filter(self):
        names = {s["name"] for s in scenario.select(tag="t1611")}
        self.assertEqual(names, {"nsenter-host-escape"})
        self.assertTrue(all(s["mode"] == "logs" for s in scenario.select(mode="logs")))


class UserScenarios(unittest.TestCase):
    def test_new_then_load_from_extra_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(main(["new", "my-technique", "--dir", d]), 0)
            self.assertEqual(main(["--scenarios", d, "show", "my-technique"]), 0)
            bad = Path(d) / "broken.yml"
            bad.write_text("name: other\ntitle: x\nimage: alpine\npositive: [x]\n")
            with self.assertRaises(scenario.ScenarioError):
                scenario.load(bad)


class Export(unittest.TestCase):
    def test_crowdsec_and_ndjson(self):
        sc = scenario.load("rabbitmq-amqp-probe")
        with tempfile.TemporaryDirectory() as fx, tempfile.TemporaryDirectory() as out:
            (Path(fx) / sc["name"]).mkdir()
            (Path(fx) / sc["name"] / f"{sc['name']}.log").write_text("line\n")
            test_dir = export.crowdsec(sc, fx, out)
            cfg = (test_dir / "config.yaml").read_text()
            self.assertIn("log_type: rabbitmq", cfg)
            self.assertIn("zerotracedev/rabbitmq-logs", cfg)
            ev = [{"label": "positive", "case": "pos_00", "Image": "/x", "CommandLine": "x",
                   "ParentImage": None, "ParentCommandLine": None},
                  {"label": "positive", "case": "pos_01", "Image": None, "CommandLine": None}]
            nd = export.ndjson(sc, ev, out).read_text().splitlines()
            self.assertEqual(len(nd), 1)
            self.assertIn('"detlab.label": "positive"', nd[0])


if __name__ == "__main__":
    unittest.main()
