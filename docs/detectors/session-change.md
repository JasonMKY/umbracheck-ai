# Session context shift

[ASSUMPTION] Identity · planned · unvalidated hypothesis. Candidate mapping [T1550.004](https://attack.mitre.org/techniques/T1550/004/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Session and device labels. Group inside one authorized partition only.

**Review rule** — Stable session seen on incompatible devices. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Mobile roaming.

**Failure modes** — Browser update can produce false positives. Unstable device ID can hide the pattern.

**Synthetic validation** — Change device while holding session fixed. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
