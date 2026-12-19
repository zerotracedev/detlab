import tempfile
import unittest
from pathlib import Path

from detlab import export, scenario
from detlab.cli import main


class BuiltinScenarios(unittest.TestCase):
    def test_all_builtin_scenarios_are_valid(self):
        scs = scenario.all_scenarios()
        self.assertGreaterEqual(len(scs), 34)
        for sc in scs:
            if sc["mode"] == "process":
                self.assertTrue(sc.get("negative"), f"{sc['name']} needs negative cases")
                self.assertTrue(scenario.techniques(sc), f"{sc['name']} needs an ATT&CK technique tag")
                self.assertIn("strace", " ".join(sc.get("setup", [])), sc["name"])

    def test_tag_filter(self):
        names = {s["name"] for s in scenario.select(tag="t1611")}
        self.assertEqual(names, {"nsenter-host-escape", "docker-socket-abuse"})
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


class ShippedFixtures(unittest.TestCase):
    """The fixtures shipped with detlab must prove every built-in detection."""

    def test_every_process_scenario_scores_perfectly(self):
        from detlab import evaluate, runner
        with tempfile.TemporaryDirectory() as empty:          # forces the built-in fallback
            for sc in scenario.select(mode="process"):
                if "detection" not in sc:
                    continue
                with self.subTest(scenario=sc["name"]):
                    events = [e for e in runner.load_events(sc["name"], empty) if e.get("CommandLine") is not None]
                    res = evaluate.score(sc["detection"], events)
                    self.assertEqual(res["missed"], [], "attack case not detected")
                    self.assertEqual(res["false_hits"], [], "benign case matched")

    def test_every_log_scenario_has_a_log(self):
        from detlab import runner
        for sc in scenario.select(mode="logs"):
            with self.subTest(scenario=sc["name"]):
                text = runner.fixture_file(sc["name"], "/nonexistent", f"{sc['name']}.log").read_text()
                self.assertTrue(text.strip())
                self.assertNotRegex(text, r"\b172\.(1[6-9]|2\d|3[01])\.\d+\.\d+\b", "unredacted Docker address")
