# Breadth before depth

[ASSUMPTION] Discovery · replay · unvalidated hypothesis. Candidate mapping [T1595](https://attack.mitre.org/techniques/T1595/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Edge route classes and actor. Group inside one authorized partition only.

**Review rule** — Six distinct routes in a short window. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Authorized scanner.

**Failure modes** — Asset inventory can produce false positives. Route normalization collapses paths can hide the pattern.

**Synthetic validation** — Compare a repeated route with a route sweep. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
