# East-west service alert

[ASSUMPTION] Movement · planned · unvalidated hypothesis. Candidate mapping [T1210](https://attack.mitre.org/techniques/T1210/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — EDR and service alert. Group inside one authorized partition only.

**Review rule** — Remote service alert with adjacent session. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Patch validation.

**Failure modes** — Version mismatch can produce false positives. Absent endpoint agent can hide the pattern.

**Synthetic validation** — Change session proximity. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
