# SIEM Alert Triage Simulation

A practice tool for the core Tier 1 SOC skill: **looking at an alert, deciding what is really happening, setting a priority, and writing down why.**

It gives you a queue of **12 simulated SIEM alerts** with log evidence and context. You triage them, record your decisions in a CSV, and the tool **grades** you against an answer key, **flags dangerous mistakes**, and turns your escalated alerts into **written escalation notes**.

> **Learning project.** All alerts are **synthetic**. There is no real SIEM, company or incident behind them. IPs come from documentation ranges (RFC 5737) and domains use the reserved `.example` TLD. Python 3.9+, no dependencies.

## Why this exists

A SIEM raises alerts, but its severity label is only a guess. A good analyst checks the evidence, the asset and the context (is there a change ticket? a known scanner? a VPN?) and then decides:

- Is it a **true positive** (a real attack), a **false positive** (nothing bad happened), or a **benign true positive** (real activity that is authorised)?
- How urgent is it (**P1 to P4**)?
- Should it be **escalated**, and what is the reasoning?

The queue deliberately mixes real attacks with harmless look-alikes, so a good score means you can tell them apart.

## Quick start

```bash
git clone https://github.com/reddysaipriya/siem-alert-triage-simulation.git
cd siem-alert-triage-simulation

python3 triage.py list                 # see the queue
python3 triage.py show A-001           # read one alert (evidence + context)
python3 triage.py template -o my_triage.csv    # create your answer sheet
# ...fill in my_triage.csv (verdict, priority, escalate, reason)...
python3 triage.py grade my_triage.csv --explain    # get graded, with the reasoning for misses
python3 triage.py report my_triage.csv -o notes.md # escalation notes from your decisions
```

**Do the exercise before looking at `data/answer_key.json`.** It contains the answers.

## Your answer sheet

| Column | Allowed values |
|---|---|
| `alert_id` | `A-001` to `A-012` |
| `verdict` | `true_positive`, `false_positive`, `benign_true_positive` |
| `priority` | `P1` to `P4` |
| `escalate` | `yes` or `no` |
| `reason` | Your reasoning in a sentence or two (used in the escalation notes) |

Priority guide:

| Priority | Meaning |
|---|---|
| **P1** | Active compromise, or a critical asset affected. Respond now. |
| **P2** | Likely malicious activity or sensitive data at risk. Respond within hours. |
| **P3** | Suspicious, needs investigation. Respond within a day. |
| **P4** | Harmless, authorised or informational. Close or tune the rule. |

## How grading works

Each alert is worth 100 points, averaged over the queue.

| Part | Weight | Rule |
|---|---|---|
| Verdict | 40 | Exact match |
| Priority | 30 | Exact = full, **one step off = half**, otherwise zero |
| Escalation | 30 | Exact match |

**Dangerous mistakes** are reported separately, because they matter more than the score:

- a **real threat closed** as false positive or benign, or
- an alert that **needed escalation was not escalated**.

Over-reacting to a harmless alert costs points but is not "dangerous": it wastes analyst time rather than missing an attack. The exit code is `1` if there are dangerous mistakes.

## Example run

`examples/example_submission.csv` is a **sample submission written to demonstrate the grader**. It is not a model answer: it contains deliberate mistakes.

```text
$ python3 triage.py grade examples/example_submission.csv
OK   A-001  100.0/100
FIX  A-002   85.0/100
       - priority: you said P3, expected P4
...
MISS A-005   15.0/100
       - verdict: you said 'true_positive', expected 'false_positive'
       - over-reaction: harmless or authorised activity treated as an attack (wastes analyst time)
...
FIX  A-009   55.0/100   <-- DANGEROUS
       - escalation: you said no, expected yes
       - DANGEROUS: an alert that needed escalation was not escalated
------------------------------------------------------------
SCORE: 87.9 / 100
Dangerous mistakes on: A-009  (a missed real threat matters more than any other error)
```

## What is in the queue

| Skill practised | Alerts |
|---|---|
| Spot a real compromise | Login after 87 failures; Word spawning hidden PowerShell; audit log cleared on a domain controller |
| Spot data theft and malware behavior | Large first-time upload at night; DGA-like DNS lookups |
| Handle phishing | A user-reported email where one user submitted credentials |
| Recognise **harmless** look-alikes | Authorised vulnerability scanner; impossible travel caused by an approved VPN; lockout after a password change; approved admin account; EICAR test file in a training lab |
| Judge low-impact real activity | An internet port scan with nothing following |

Two alerts are linked on purpose (the same external IP appears in the Word/PowerShell alert and the DGA alert): a good analyst notices that.

## Project layout

```text
triage.py                  list / show / template / grade / report
data/alerts.json           the 12 simulated alerts (evidence + context)
data/answer_key.json       answers and reasoning (spoilers!)
examples/example_submission.csv   sample submission with deliberate mistakes
tests/test_triage.py       15 unit tests
```

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests check that the alerts and the key agree, that a perfect sheet scores 100, that an empty sheet scores 0 and is dangerous, that missed real threats are flagged but over-escalation is not, the half-credit rule, bad input values, and the report output.

## Limitations (honest list)

- Only 12 alerts, written by me. Real queues are noisier and messier.
- The answer key reflects **one reasonable judgement**. In real SOCs, priorities depend on company policy, so P1 versus P2 is sometimes debatable. That is why one step off earns half credit.
- It trains judgement, not tool skills: there is no real SIEM, search or log pivoting.
- Grading cannot read your reasoning. Compare your `reason` text with the key using `--explain`.

## Ideas for next steps

- More alerts (cloud, email, endpoint), with a random subset each round.
- Add a timer and track scores across attempts.
- Let alerts link to each other so you must correlate them.

## License

MIT, see [LICENSE](LICENSE).
