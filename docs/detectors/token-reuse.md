# Token use outside client

[ASSUMPTION] Identity · planned · unvalidated hypothesis. Candidate mapping [T1550](https://attack.mitre.org/techniques/T1550/). Mapping describes possible behavior, never intent or a confirmed technique.

**Input** — Token alias and client. Group inside one authorized partition only.

**Review rule** — Alias used outside issuance context. Compare adjacent timestamps and independent context before escalation. Alternative explanation — Approved proxy.

**Failure modes** — Key rotation can produce false positives. Token alias missing can hide the pattern.

**Synthetic validation** — Replay with and without alias. Compare both outcomes, evidence references and event order. Record misses and false positives separately. Inventory rules use fixture review. Planned items have no executable detector yet.

[Catalog](../catalog.md) · [Method](../evaluation.md)
