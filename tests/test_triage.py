import contextlib
import csv
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import triage  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def perfect_decisions(key):
    return {aid: {"alert_id": aid, "verdict": k["verdict"], "priority": k["priority"],
                  "escalate": "yes" if k["escalate"] else "no", "reason": "r"} for aid, k in key.items()}


class DataTests(unittest.TestCase):
    def test_alerts_and_key_match(self):
        alerts, key = triage.load_alerts(), triage.load_key()
        self.assertEqual(sorted(a["id"] for a in alerts), sorted(key))
        self.assertEqual(len(alerts), 12)

    def test_key_values_are_valid(self):
        for aid, k in triage.load_key().items():
            self.assertIn(k["verdict"], triage.VERDICTS, aid)
            self.assertIn(k["priority"], triage.PRIORITIES, aid)
            self.assertIsInstance(k["escalate"], bool, aid)

    def test_alert_has_evidence_and_context(self):
        for a in triage.load_alerts():
            self.assertTrue(a["evidence"] and a["context"], a["id"])

    def test_key_is_consistent(self):
        # every true positive at P1/P2 must be escalated; every non-escalated alert is P3/P4
        for aid, k in triage.load_key().items():
            if k["priority"] in ("P1", "P2"):
                self.assertTrue(k["escalate"], aid)
            if not k["escalate"]:
                self.assertIn(k["priority"], ("P3", "P4"), aid)


class GradingTests(unittest.TestCase):
    def setUp(self):
        self.key = triage.load_key()

    def test_perfect_score(self):
        res = triage.grade(perfect_decisions(self.key), self.key)
        self.assertEqual(res["score"], 100.0)
        self.assertEqual(res["dangerous"], [])

    def test_empty_submission_scores_zero_and_is_dangerous(self):
        res = triage.grade({}, self.key)
        self.assertEqual(res["score"], 0.0)
        self.assertTrue(res["dangerous"])

    def test_missed_true_positive_is_dangerous(self):
        d = perfect_decisions(self.key)
        d["A-001"].update(verdict="false_positive", escalate="no", priority="P4")
        res = triage.grade(d, self.key)
        self.assertIn("A-001", res["dangerous"])
        self.assertLess(res["score"], 100)

    def test_over_escalating_a_false_positive_is_not_dangerous(self):
        d = perfect_decisions(self.key)
        d["A-005"].update(verdict="true_positive", escalate="yes", priority="P2")
        res = triage.grade(d, self.key)
        self.assertNotIn("A-005", res["dangerous"])
        self.assertLess(res["score"], 100)

    def test_priority_off_by_one_gets_half(self):
        self.assertEqual(triage.priority_points("P2", "P1"), 0.5)
        self.assertEqual(triage.priority_points("P1", "P1"), 1.0)
        self.assertEqual(triage.priority_points("P4", "P1"), 0.0)
        self.assertEqual(triage.priority_points("", "P1"), 0.0)

    def test_bad_values_do_not_crash(self):
        d = perfect_decisions(self.key)
        d["A-002"].update(verdict="???", priority="high", escalate="maybe")
        res = triage.grade(d, self.key)
        self.assertLess(res["per_alert"]["A-002"]["points"], 100)

    def test_example_submission(self):
        res = triage.grade(triage.read_decisions(os.path.join(ROOT, "examples", "example_submission.csv")), self.key)
        self.assertTrue(70 <= res["score"] < 100)
        self.assertEqual(res["dangerous"], ["A-009"])      # phishing with a submitted credential was not escalated


class ReportTests(unittest.TestCase):
    def test_report_contains_only_escalated_alerts_in_detail(self):
        dec = triage.read_decisions(os.path.join(ROOT, "examples", "example_submission.csv"))
        text = triage.render_report(triage.load_alerts(), dec)
        self.assertIn("### A-001", text)
        self.assertNotIn("### A-003", text)          # not escalated, listed under "Closed"
        self.assertIn("## Closed without escalation", text)
        self.assertIn("A-003", text)

    def test_priority_order_in_report(self):
        dec = triage.read_decisions(os.path.join(ROOT, "examples", "example_submission.csv"))
        text = triage.render_report(triage.load_alerts(), dec)
        self.assertLess(text.index("### A-001"), text.index("### A-007"))   # P1 before P2


class CliTests(unittest.TestCase):
    def test_template_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.csv")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(triage.main(["template", "-o", path]), 0)
                with open(path) as fh:
                    rows = list(csv.DictReader(fh))
                self.assertEqual(len(rows), 12)
                self.assertEqual(triage.main(["template", "-o", path]), 1)

    def test_show_unknown_alert(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(triage.main(["show", "A-999"]), 1)
            self.assertEqual(triage.main(["show", "a-001"]), 0)


if __name__ == "__main__":
    unittest.main()
