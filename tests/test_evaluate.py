import unittest

from detlab.evaluate import UnsupportedRule, match

E = {"Image": "/usr/bin/Curl", "CommandLine": "curl -s http://169.254.169.254/latest", "ParentImage": None}


def m(det, event=E):
    return match(event, det)


class SigmaSemantics(unittest.TestCase):
    def test_case_insensitive_by_default(self):
        self.assertTrue(m({"s": {"Image|endswith": "/curl"}, "condition": "s"}))
        self.assertFalse(m({"s": {"Image|endswith|cased": "/curl"}, "condition": "s"}))

    def test_wildcards_in_plain_values(self):
        self.assertTrue(m({"s": {"CommandLine": "curl * http://169.254.*"}, "condition": "s"}))
        self.assertFalse(m({"s": {"CommandLine": "curl ?"}, "condition": "s"}))
        self.assertTrue(m({"s": {"CommandLine|contains": "169.254.169.???"}, "condition": "s"}))

    def test_escaped_wildcard_is_literal(self):
        ev = {"CommandLine": "echo a*b"}
        self.assertTrue(m({"s": {"CommandLine|endswith": "a\\*b"}, "condition": "s"}, ev))
        self.assertFalse(m({"s": {"CommandLine|endswith": "a\\*b"}, "condition": "s"}, {"CommandLine": "echo axxb"}))

    def test_regex_is_case_sensitive_unless_i(self):
        self.assertFalse(m({"s": {"Image|re": "Curl$".lower()}, "condition": "s"}, {"Image": "/x/CURL"}))
        self.assertTrue(m({"s": {"Image|re|i": "curl$"}, "condition": "s"}, {"Image": "/x/CURL"}))

    def test_null_and_exists(self):
        self.assertTrue(m({"s": {"ParentImage": None}, "condition": "s"}))
        self.assertTrue(m({"s": {"ParentImage|exists": False}, "condition": "s"}))
        self.assertFalse(m({"s": {"Image|exists": False}, "condition": "s"}))

    def test_windash(self):
        det = {"s": {"CommandLine|windash|contains": " -s "}, "condition": "s"}
        self.assertTrue(m(det, {"CommandLine": "curl /s x"}))
        self.assertTrue(m(det, {"CommandLine": "curl -s x"}))

    def test_condition_grammar(self):
        det = {
            "sel_a": {"Image|endswith": "/curl"},
            "sel_b": {"CommandLine|contains": "169.254"},
            "filter_x": {"CommandLine|contains": "localhost"},
            "kw": ["latest"],
            "condition": "(all of sel_* and not 1 of filter_*) and kw",
        }
        self.assertTrue(m(det))
        self.assertTrue(m({**det, "condition": "1 of them"}))
        self.assertFalse(m({**det, "condition": "all of them"}))
        self.assertTrue(m({**det, "condition": ["filter_x", "sel_a"]}))
        self.assertTrue(m({**det, "condition": "NOT filter_x AND sel_a"}))

    def test_unsupported_is_reported(self):
        with self.assertRaises(UnsupportedRule):
            m({"s": {"Image|base64offset|contains": "x"}, "condition": "s"})
        with self.assertRaises(UnsupportedRule):
            m({"s": {"Image": "x"}, "condition": "s | count() > 5"})
        with self.assertRaises(UnsupportedRule):
            m({"s": {"Image": "x"}, "condition": "missing"})


if __name__ == "__main__":
    unittest.main()
