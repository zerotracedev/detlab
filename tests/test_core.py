import unittest

from detlab import rulegen, strace
from detlab.evaluate import match, score

TRACE = r'''12  execve("/usr/bin/nsenter", ["nsenter", "-t", "1", "-m", "sh", "-c", "echo \"hi\"\n"], 0x7ffd /* 5 vars */) = 0
13  execve("/usr/bin/missing", ["missing"], 0x7ffd /* 5 vars */) = -1 ENOENT (No such file or directory)
[pid    14] execve("/bin/touch", ["touch", "-r", "/etc/passwd", "/tmp/x"], 0x55 /* 4 vars */) = 0
'''


def ev(label, case, image, *argv):
    return {"label": label, "case": case, "Image": image, "argv": list(argv),
            "CommandLine": " ".join(argv), "source_command": " ".join(argv)}


class StraceTest(unittest.TestCase):
    def test_parse_keeps_successful_execve_and_unescapes(self):
        evs = strace.parse(TRACE)
        self.assertEqual([e["Image"] for e in evs], ["/usr/bin/nsenter", "/bin/touch"])
        self.assertEqual(evs[0]["argv"][-1], 'echo "hi"\n')
        self.assertEqual(evs[1]["pid"], 14)


class EvaluateTest(unittest.TestCase):
    det = {
        "selection_img": {"Image|endswith": "/nsenter"},
        "selection_target": [{"CommandLine|re": r"\s(-t|--target)[\s=]1(\s|$)"},
                             {"CommandLine|contains": "/proc/1/ns/"}],
        "selection_ns": {"CommandLine|contains": [" -m", " --mount"]},
        "filter_main_help": {"CommandLine|contains": " --help"},
        "condition": "all of selection_* and not 1 of filter_main_*",
    }

    def test_or_list_regex_and_filter(self):
        self.assertTrue(match({"Image": "/usr/bin/nsenter", "CommandLine": "nsenter -t 1 -m sh"}, self.det))
        self.assertTrue(match({"Image": "/usr/bin/nsenter", "CommandLine": "nsenter --mount=/proc/1/ns/mnt true"}, self.det))
        self.assertFalse(match({"Image": "/usr/bin/nsenter", "CommandLine": "nsenter -t 10 -m sh"}, self.det))
        self.assertFalse(match({"Image": "/usr/bin/nsenter", "CommandLine": "nsenter -t 1 -m --help"}, self.det))

    def test_contains_all(self):
        d = {"s": {"CommandLine|contains|all": ["a", "b"]}, "condition": "s"}
        self.assertTrue(match({"CommandLine": "a b"}, d))
        self.assertFalse(match({"CommandLine": "a"}, d))

    def test_score_is_case_level(self):
        events = [ev("positive", "p0", "/usr/bin/nsenter", "nsenter", "-t", "1", "-m"),
                  ev("positive", "p0", "/bin/id", "id"),
                  ev("negative", "n0", "/usr/bin/nsenter", "nsenter", "-t", "9", "-n")]
        res = score(self.det, events)
        self.assertEqual((res["true_positive"], res["positives"], res["false_positive"]), (1, 1, 0))


class RulegenTest(unittest.TestCase):
    events = [
        ev("positive", "p0", "/bin/touch", "touch", "-r", "/etc/passwd", "/tmp/a"),
        ev("positive", "p1", "/bin/touch", "touch", "-t", "202001010000", "/tmp/a"),
        ev("positive", "p2", "/bin/touch", "touch", "--reference=/etc/hosts", "/tmp/a"),
        ev("negative", "n0", "/bin/touch", "touch", "/tmp/a"),
        ev("negative", "n1", "/bin/touch", "touch", "-c", "/tmp/a"),
    ]

    def test_focus_skips_shells(self):
        evs = self.events + [ev("positive", "p0", "/bin/sh", "sh", "-c", "x")]
        self.assertEqual(rulegen.pick_focus(evs), "touch")

    def test_draft_uses_options_and_strips_values(self):
        det, _, res = rulegen.draft_detection(self.events, "touch")
        self.assertEqual(det["selection_cli"]["CommandLine|contains"], [" --reference", " -r", " -t"])
        self.assertEqual((res["true_positive"], res["false_positive"]), (3, 0))

    def test_yaml_has_sigmahq_shape(self):
        det, _, _ = rulegen.draft_detection(self.events, "touch")
        sc = {"name": "touch-x", "title": "Touch X", "tags": ["attack.t1070.006"], "level": "low"}
        text = rulegen.to_yaml(sc, det)
        self.assertIn("    category: process_creation", text)
        self.assertIn("        Image|endswith: '/touch'", text)
        self.assertEqual(rulegen.filename(sc), "proc_creation_lnx_touch_x.yml")

    def test_yaml_keeps_lists_inside_or_selections(self):
        import yaml
        det = {"selection_action": [{"Image|endswith": ["/rm", "/shred"]}, {"CommandLine|re": "x"}],
               "condition": "selection_action"}
        sc = {"name": "or-list", "title": "Or List"}
        parsed = yaml.safe_load(rulegen.to_yaml(sc, det))
        self.assertEqual(parsed["detection"]["selection_action"],
                         [{"Image|endswith": ["/rm", "/shred"]}, {"CommandLine|re": "x"}])


if __name__ == "__main__":
    unittest.main()
