# Account reappears

[ASSUMPTION] Privilege · planned · unvalidated hypothesis. Candidate mapping [T1136](https://attack.mitre.org/techniques/T1136/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Directory deletion and creation. Group inside one authorized partition only.

**Review rule** — Subject recreated after closure. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Directory reconciliation.

**Failure modes** — Migration can produce false positives. Changed aliases can hide the pattern.

**Synthetic validation** — Compare restore with fresh identity. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
