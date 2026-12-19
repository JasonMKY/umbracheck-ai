# Newly expanded rights

[ASSUMPTION] Privilege · planned · unvalidated hypothesis. Candidate mapping [T1098](https://attack.mitre.org/techniques/T1098/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Role delta and baseline. Group inside one authorized partition only.

**Review rule** — Expansion outside expected change window. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Policy update.

**Failure modes** — Delayed ticket can produce false positives. Stale entitlement inventory can hide the pattern.

**Synthetic validation** — Align and shift the ticket window. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
