# Regular cadence

[ASSUMPTION] Discovery · replay · unvalidated hypothesis. Candidate mapping [T1595](https://attack.mitre.org/techniques/T1595/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Edge time and actor. Group inside one authorized partition only.

**Review rule** — Six visits with low variation in positive intervals. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Uptime monitor.

**Failure modes** — Polling looks regular can produce false positives. Clock jitter masks rhythm can hide the pattern.

**Synthetic validation** — Vary intervals and remove one visit. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
