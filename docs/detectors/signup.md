# Signup burst

[ASSUMPTION] Initial access · planned · unvalidated hypothesis. Candidate mapping [T1136](https://attack.mitre.org/techniques/T1136/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Signup and tenant. Group inside one authorized partition only.

**Review rule** — Unusual account creation velocity. Compare adjacent timestamps and independent context before escalation. Alternative explanation — New cohort.

**Failure modes** — Customer onboarding can produce false positives. Signup identity rotation can hide the pattern.

**Synthetic validation** — Replay a scheduled import. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
