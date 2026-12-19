# Fast grant after sign-in

[ASSUMPTION] Privilege · replay · unvalidated hypothesis. Candidate mapping [T1098](https://attack.mitre.org/techniques/T1098/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — IdP session and role grant. Group inside one authorized partition only.

**Review rule** — Grant within two minutes of linked success. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Just-in-time admin.

**Failure modes** — Incident rotation can produce false positives. Lost session link can hide the pattern.

**Synthetic validation** — Shift grant to a different session. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
