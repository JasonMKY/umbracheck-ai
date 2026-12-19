# Decoy interaction

[ASSUMPTION] Discovery · replay · unvalidated hypothesis. Candidate mapping [T1595](https://attack.mitre.org/techniques/T1595/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Registered decoy event. Group inside one authorized partition only.

**Review rule** — Trusted classifier flags a decoy touch. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Control validation.

**Failure modes** — Accidental indexing can produce false positives. Stale decoy inventory can hide the pattern.

**Synthetic validation** — Remove the decoy tag and replay. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
