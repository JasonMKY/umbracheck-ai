# Evaluation protocol

[VERIFIED: local run, 18 December 2026] See `evals/expected.json`. Eight authored cases evaluate signal agreement. The intrusion has 14 designated hypotheses. The scanner resembles cadence and breadth, polling resembles cadence and a load test resembles concurrent requests. Four other controls produce no detector findings. These labels were written alongside the software. They are regression checks, never a production precision claim. `uv run python evals/replay.py` fails on disagreement. The tests also verify outcome semantics.

[ASSUMPTION] Freeze thresholds and raw cases before an analyst comparison. Split by provider, hold out unseen fictional examples, blind expected answers, rotate order, and separate implementation from scoring. Compare each provider’s existing method with that method plus the report. Use 12 matched synthetic decisions per workflow per provider. Adjudicate each disagreement independently. Include benign runs, dropped events, clock ties, false authorization, unrelated sessions, attempts to override tool selection, stale inventory, replay and overload. Count insufficient evidence separately and treat unsupported closure as a safety failure. Report case counts, all errors, abstentions, missingness and intervals. No public leaderboard.

| Measure | Operational definition |
|---|---|
| Precision and recall | At the incident escalation threshold use TP/(TP+FP) and TP/(TP+FN). Predeclare the unit. Zero denominator means unavailable. Do not treat an individual tempo flag as an incident verdict. |
| Time to detect | First qualifying finding minus first eligible event, using event time. Report ingestion delay separately. |
| Time to contain | First verified scoped denial minus incident start. Censor unresolved cases. A simulated receipt or pause in logs is insufficient. No live measurement yet. |
| Analyst effort | Median active minutes on correctly decided matched cases by provider, with error and coverage counts. Savings = baseline minus assisted, divided by baseline for percent. No paired correct cases means unavailable. |
| Robustness | Under load measure refusals, duplicate processing, lost priority observations and recovery lag. A local unit test of admission is not a throughput benchmark. |

[VERIFIED: Los Alamos National Laboratory, accessed 18 December 2026] [Comprehensive, Multi-Source Cyber-Security Events](https://csr.lanl.gov/data/cyber1/) is a possible public reference for auth-graph research. [UNVERIFIED] No public data were used to validate this release. Check licensing, privacy and applicable labels. Use aggregate distributions only to design new synthetic fixtures. Do not transfer public telemetry through this lab or infer AOF ground truth.
