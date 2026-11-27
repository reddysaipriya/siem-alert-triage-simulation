#!/usr/bin/env python3
"""SIEM Alert Triage Simulation

A practice tool. It gives you a queue of simulated SIEM alerts with log evidence
and context. You triage them (verdict, priority, escalate or not, and WHY),
record your decisions in a CSV, and the tool:

  * grades your decisions against an answer key,
  * flags dangerous mistakes (a real threat closed or not escalated),
  * turns your escalated alerts into written escalation notes.

All alerts are synthetic. Nothing here touches a real system.

Commands
  list                     show the alert queue
  show A-001               show one alert in full (evidence + context)
  template [-o FILE]       write a CSV you fill in
  grade FILE [--explain]   grade your CSV against the answer key
  report FILE [-o FILE]    write Markdown escalation notes from your CSV
"""
import argparse
import csv
import json
import os
import sys
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
ALERTS_FILE = os.path.join(HERE, "data", "alerts.json")
KEY_FILE = os.path.join(HERE, "data", "answer_key.json")

VERDICTS = ("true_positive", "false_positive", "benign_true_positive")
PRIORITIES = ("P1", "P2", "P3", "P4")
FIELDS = ["alert_id", "verdict", "priority", "escalate", "reason"]

# Score weights (sum to 100 per alert, averaged over all alerts)
W_VERDICT, W_PRIORITY, W_ESCALATE = 40, 30, 30

PRIORITY_HELP = {
    "P1": "Critical: active compromise, or a critical asset affected. Respond now.",
    "P2": "High: likely malicious activity or sensitive data at risk. Respond within hours.",
    "P3": "Medium: suspicious, needs investigation. Respond within a day.",
    "P4": "Low: harmless, authorised or informational. Close or tune.",
}


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def load_alerts(path: str = ALERTS_FILE) -> List[Dict]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_key(path: str = KEY_FILE) -> Dict[str, Dict]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def read_decisions(path: str) -> Dict[str, Dict[str, str]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    missing = [f for f in FIELDS if rows and f not in rows[0]]
    if missing:
        raise ValueError("CSV is missing columns: " + ", ".join(missing))
    return {r["alert_id"].strip(): {k: (v or "").strip() for k, v in r.items()} for r in rows if r.get("alert_id")}


def parse_bool(text: str) -> Optional[bool]:
    t = (text or "").strip().lower()
    if t in ("yes", "y", "true", "1", "escalate"):
        return True
    if t in ("no", "n", "false", "0", ""):
        return False
    return None


# --------------------------------------------------------------------------
# Grading
# --------------------------------------------------------------------------

def priority_points(given: str, expected: str) -> float:
    if given not in PRIORITIES:
        return 0.0
    gap = abs(PRIORITIES.index(given) - PRIORITIES.index(expected))
    return 1.0 if gap == 0 else 0.5 if gap == 1 else 0.0


def grade_alert(decision: Optional[Dict[str, str]], key: Dict) -> Dict:
    """Score one alert. Returns points (0-100) plus notes and danger flags."""
    if not decision:
        return {"points": 0.0, "notes": ["not triaged"], "danger": key["verdict"] == "true_positive" or key["escalate"],
                "verdict_ok": False, "priority_ok": False, "escalate_ok": False}
    notes, danger = [], False
    verdict = decision.get("verdict", "").lower()
    priority = decision.get("priority", "").upper()
    esc = parse_bool(decision.get("escalate", ""))

    verdict_ok = verdict == key["verdict"]
    pts_v = W_VERDICT if verdict_ok else 0
    if not verdict_ok:
        notes.append("verdict: you said '%s', expected '%s'" % (verdict or "-", key["verdict"]))
        if key["verdict"] == "true_positive" and verdict in ("false_positive", "benign_true_positive"):
            danger = True
            notes.append("DANGEROUS: a real threat was closed as harmless (a false negative in practice)")
        if key["verdict"] != "true_positive" and verdict == "true_positive":
            notes.append("over-reaction: harmless or authorised activity treated as an attack (wastes analyst time)")

    pp = priority_points(priority, key["priority"])
    pts_p = W_PRIORITY * pp
    if pp < 1:
        notes.append("priority: you said %s, expected %s" % (priority or "-", key["priority"]))

    escalate_ok = esc is not None and esc == key["escalate"]
    pts_e = W_ESCALATE if escalate_ok else 0
    if not escalate_ok:
        notes.append("escalation: you said %s, expected %s" % (
            "yes" if esc else "no", "yes" if key["escalate"] else "no"))
        if key["escalate"] and not esc:
            danger = True
            notes.append("DANGEROUS: an alert that needed escalation was not escalated")
    return {"points": pts_v + pts_p + pts_e, "notes": notes, "danger": danger,
            "verdict_ok": verdict_ok, "priority_ok": pp == 1.0, "escalate_ok": escalate_ok}


def grade(decisions: Dict[str, Dict[str, str]], key: Dict[str, Dict]) -> Dict:
    per = {aid: grade_alert(decisions.get(aid), k) for aid, k in key.items()}
    total = sum(r["points"] for r in per.values()) / len(per)
    return {"score": round(total, 1), "per_alert": per,
            "dangerous": [a for a, r in per.items() if r["danger"]],
            "untriaged": [a for a in key if a not in decisions]}


def render_grade(result: Dict, key: Dict, explain: bool) -> str:
    out = ["TRIAGE GRADE", "=" * 60]
    for aid, r in result["per_alert"].items():
        mark = "OK  " if r["points"] == 100 else "FIX " if r["points"] >= 50 else "MISS"
        out.append("%s %s  %5.1f/100%s" % (mark, aid, r["points"], "   <-- DANGEROUS" if r["danger"] else ""))
        for n in r["notes"]:
            out.append("       - " + n)
        if explain and r["points"] < 100:
            out.append("       why: " + key[aid]["reasoning"])
    out += ["-" * 60, "SCORE: %.1f / 100" % result["score"]]
    if result["dangerous"]:
        out.append("Dangerous mistakes on: " + ", ".join(result["dangerous"]) +
                   "  (a missed real threat matters more than any other error)")
    else:
        out.append("No dangerous mistakes: every real threat was escalated.")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def escalation_note(alert: Dict, d: Dict[str, str]) -> str:
    lines = ["### %s: %s" % (alert["id"], alert["rule"]), "",
             "| Field | Value |", "|---|---|",
             "| Time | %s |" % alert["time"], "| Host / user | %s / %s |" % (alert["host"], alert["user"]),
             "| Source IP | %s |" % alert["src_ip"],
             "| Asset | %s (%s criticality): %s |" % (alert["asset"]["name"], alert["asset"]["criticality"], alert["asset"]["note"]),
             "| My verdict | %s |" % d.get("verdict", "-"), "| My priority | %s |" % d.get("priority", "-"), "",
             "**Why I am escalating:** " + (d.get("reason") or "(no reason written, add one)"), "",
             "**Evidence:**"] + ["- " + e for e in alert["evidence"]]
    if alert.get("context"):
        lines += ["", "**Context:**"] + ["- " + c for c in alert["context"]]
    return "\n".join(lines) + "\n"


def render_report(alerts: List[Dict], decisions: Dict[str, Dict[str, str]]) -> str:
    by_id = {a["id"]: a for a in alerts}
    esc = [aid for aid, d in sorted(decisions.items()) if parse_bool(d.get("escalate", "")) and aid in by_id]
    esc.sort(key=lambda a: (decisions[a].get("priority") or "P9", a))
    out = ["# Escalation notes", "", "%d of %d triaged alerts escalated." % (len(esc), len(decisions)), ""]
    for aid in esc:
        out.append(escalation_note(by_id[aid], decisions[aid]))
    closed = [aid for aid in sorted(decisions) if aid not in esc]
    if closed:
        out += ["## Closed without escalation", ""]
        out += ["- **%s** (%s, %s): %s" % (a, decisions[a].get("verdict", "-"), decisions[a].get("priority", "-"),
                                          decisions[a].get("reason") or "no reason written") for a in closed]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def cmd_list(alerts):
    print("%-6s %-19s %-8s %-9s %-14s %s" % ("ID", "TIME", "TOOL", "ASSET", "HOST", "RULE"))
    for a in alerts:
        print("%-6s %-19s %-8s %-9s %-14s %s" % (a["id"], a["time"], a["tool_severity"], a["asset"]["criticality"], a["host"], a["rule"]))
    print("\nTool severity is what the SIEM guessed. Your job is to decide what is actually true and how urgent it is.")


def cmd_show(alerts, aid):
    a = next((x for x in alerts if x["id"].upper() == aid.upper()), None)
    if not a:
        print("No such alert: " + aid)
        return 1
    print("%s  %s\nRule: %s   (tool severity: %s)\nHost: %s   User: %s   Source IP: %s" % (
        a["id"], a["time"], a["rule"], a["tool_severity"], a["host"], a["user"], a["src_ip"]))
    print("Asset: %s, criticality %s. %s\n\nEvidence:" % (a["asset"]["name"], a["asset"]["criticality"], a["asset"]["note"]))
    for e in a["evidence"]:
        print("  " + e)
    print("\nContext:")
    for c in a["context"]:
        print("  - " + c)
    print("\nDecide: verdict (%s), priority (P1-P4), escalate (yes/no), and write your reason." % ", ".join(VERDICTS))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Practise SIEM alert triage on simulated alerts.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="show the alert queue")
    s = sub.add_parser("show", help="show one alert"); s.add_argument("alert_id")
    t = sub.add_parser("template", help="write a CSV to fill in"); t.add_argument("-o", "--output", default="my_triage.csv")
    g = sub.add_parser("grade", help="grade your CSV"); g.add_argument("file"); g.add_argument("--explain", action="store_true", help="show the answer-key reasoning for missed alerts")
    r = sub.add_parser("report", help="write escalation notes"); r.add_argument("file"); r.add_argument("-o", "--output", default="")
    a = p.parse_args(argv)

    alerts = load_alerts()
    if a.cmd == "list":
        cmd_list(alerts)
    elif a.cmd == "show":
        return cmd_show(alerts, a.alert_id)
    elif a.cmd == "template":
        if os.path.exists(a.output):
            print("Refusing to overwrite existing file: " + a.output)
            return 1
        with open(a.output, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(FIELDS)
            for al in alerts:
                w.writerow([al["id"], "", "", "", ""])
        print("Template written to %s\nFill in: verdict (%s), priority (%s), escalate (yes/no), reason." % (
            a.output, "/".join(VERDICTS), "/".join(PRIORITIES)))
        for k, v in PRIORITY_HELP.items():
            print("  %s  %s" % (k, v))
    elif a.cmd == "grade":
        res = grade(read_decisions(a.file), load_key())
        print(render_grade(res, load_key(), a.explain))
        return 1 if res["dangerous"] else 0
    elif a.cmd == "report":
        text = render_report(alerts, read_decisions(a.file))
        if a.output:
            with open(a.output, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("Report written to " + a.output)
        else:
            print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
