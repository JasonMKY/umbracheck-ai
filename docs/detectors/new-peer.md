# First remote pair

[ASSUMPTION] Movement · planned · unvalidated hypothesis. Candidate mapping [T1021](https://attack.mitre.org/techniques/T1021/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Remote sessions and peer baseline. Group inside one authorized partition only.

**Review rule** — Unexpected peer after identity event. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Failover.

**Failure modes** — New equipment can produce false positives. Sparse history can hide the pattern.

**Synthetic validation** — Add prior peer history. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
