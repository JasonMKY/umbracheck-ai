# Unexpected segment crossing

[ASSUMPTION] Movement · planned · unvalidated hypothesis. Candidate mapping [T1021](https://attack.mitre.org/techniques/T1021/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Flow and segment labels. Group inside one authorized partition only.

**Review rule** — New service edge between zones. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Backup route.

**Failure modes** — Zone changes can produce false positives. Missing network map can hide the pattern.

**Synthetic validation** — Remove boundary metadata. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
