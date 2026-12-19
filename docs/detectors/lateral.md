# Linked remote service hops

[ASSUMPTION] Movement · replay · unvalidated hypothesis. Candidate mapping [T1021](https://attack.mitre.org/techniques/T1021/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — IdP remote logons and destinations. Group inside one authorized partition only.

**Review rule** — Two linked hops by the same subject. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Jump host.

**Failure modes** — Admin maintenance can produce false positives. Destination aliases can hide the pattern.

**Synthetic validation** — Break the intermediate link. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
