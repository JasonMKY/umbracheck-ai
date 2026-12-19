# Concurrent fan-out

[ASSUMPTION] Discovery · replay · unvalidated hypothesis. Candidate mapping [T1595](https://attack.mitre.org/techniques/T1595/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — API time buckets. Group inside one authorized partition only.

**Review rule** — Five visits in one second. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Load test.

**Failure modes** — Batch replay can produce false positives. Clock skew splits buckets can hide the pattern.

**Synthetic validation** — Shift the fifth visit across a boundary. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
