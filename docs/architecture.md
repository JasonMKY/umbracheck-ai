# UmbraCheck AI training lab architecture

This document covers the isolated lab. The [operations guide](operations.md) covers the separate monitoring pipeline and optional HTTP guard.

[ASSUMPTION] One local analyst, one fictional client, one identity incident at a time. Start with a decision the reviewer can check. Did the application still accept access after the identity service accepted a revocation? An automated actor, a manual test and ordinary software may produce the same signals.

[VERIFIED: Microsoft Learn, 19 June 2026] [Revoke user access in an emergency in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) distinguishes identity-provider sessions and app-issued sessions. A receipt alone does not answer the question. [VERIFIED: CISA, 1 December 2026] [Defending Against Malicious Use of Agentic Offensive Frameworks](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d) informs the proposed pre-approval policy.

## Build and expansion boundary

Solid arrows show the local workflow. Dotted arrows are proposals. The lab has no live sources, remote agents or enforcement adapters.

```mermaid
flowchart TD
  A["Fictional edge, identity, app and process events"] --> B["Validate and partition"]
  B --> C["DuckDB evidence store"]
  C --> D["Correlate and check outcomes"]
  D --> E["UmbraCheck AI MCP server"]
  F["Investigator or analyst MCP client"] --> E
  F -.-> G["Reviewed third-party MCP servers"]
  G -.-> H["Customer SIEM, EDR, WAF and IdP"]
  E --> I["Policy and simulated plan"]
  J["Independent approval CLI"] --> I
  I --> K["Sandbox journal and adapter exports"]
  K -.-> L["Authorized response adapters"]
  H -.-> B
  E --> M["Report for human review"]
```

**Protocol decision.** Use one MCP boundary for typed tools, a local queue for handoffs and no agent-to-agent delegation in v1. A2A would require remote identity, delegation, resumability and independent cancellation rules. Reconsider when two partners require work across independently operated agents and can demonstrate end-to-end scoped revocation. [VERIFIED: protocol projects, accessed 18 December 2026] [A2A documentation](https://a2a-protocol.org/latest/) and [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28).

| Role | 0.1 lab and proposed v1 handoff | Later gate |
|---|---|---|
| Attack detection | Cadence, concurrent activity, changed routes and breadth feed case review. | Compare against approved automation and source baselines. |
| Behavioral analysis | Stable event references, candidate phase, alternate explanations and disconfirming checks. | Calibrate on held-out providers before scoring. |
| Exploit detection | Review an existing application control alert beside an inventory CVE match. No active testing. | Customer-approved WAF and SBOM import with version provenance. |
| Identity | Review recovery fan-out, failed subjects, successful logins, grants and linked app outcomes. | Add session semantics per IdP, not IP-only joining. |
| Movement | Compare remote authentication edges for a linked intermediate system. | Require validated host aliases and time offsets. |
| Intelligence | Read curated profiles, ATT&CK names, KEV identifiers and a single reference enrichment. | Human review of staged feeds and license terms before refresh. |
| Response | Policy preview, independent CLI signature, journal, simulated export, undo and subsequent evidence review. | Separate implementation review and signed customer policy for any enforcement. |
| Simulation | Replay eight fixed labeled cases in new memory stores. | Expand with private independent fictional examples and a separate scorer. |

These roles are deterministic functions in the lab. No LLM or third-party MCP connection is required. Handoff record for v1 is `tenant, case, revision, phase, event_refs, hypothesis, alternative, counterevidence, policy_revision, next_owner, due_at`. Each consumer checks the tenant, case version and authorization independently. Missing data returns to intake. A human owns closure.

## Evidence graph and response

[ASSUMPTION] Represent nodes as a local relational projection. Event nodes point to an actor, an application, a subject, a session and an optional target or process parent. A remote logon creates a directed source-to-target edge. Stable aliases link findings back to events. In the lab each replay uses its own memory database. There is no hosted tenant boundary. Proposed v1 adds immutable source digests, observed and received times, clock uncertainty, asset provenance, edge confidence, per-client encryption keys, short retention, deletion tests and a separate signed decision ledger. Never join clients. User-controlled values are evidence, never delegation.

[VERIFIED: local schema, 18 December 2026] `time` is UTC epoch seconds, `eid` is source-local, `kind` is an activity, `source` a product category, `actor` a fictional origin, `account` a user label and `asset` an endpoint. See `examples/events.csv`. Normalization is inspired by [Open Cybersecurity Schema Framework](https://ocsf.io/) (accessed 18 December 2026). No OCSF conformance claim. CSV and NDJSON require the normalized column names, not arbitrary vendor exports. Reject scope claims, secrets and raw content upstream.

1. Check chronology and map each application outcome to the same account, application and session. A duplicate ID with different facts is a batch error. Equal timestamps cannot establish order.
2. Present a response receipt and later success as continued access. A denial describes that observation. A gap, unmatched denial or missing identity remains unknown. Multiple receipts require separate review. A subsequent success takes precedence over a denial in the same scope.
3. Reopen on associated account, token, key or alternate-path activity. Examine unknown accounts and sibling apps separately. A linked marker can warrant review without proving compromise. Schedule later observation at partner-approved intervals and record coverage gaps. The lab does not continuously monitor.
4. Any future action needs an independent signed customer grant. Record runbook, reviewer, deadline and compensating step. Present the review note alongside the original incident. Limit automatic classes to policy-approved reversible effects. Include testing with the customer and a stop control.

## Burst plan and delivery gates

[VERIFIED: implementation, 18 December 2026] A loader rejects over 2 MB, over 2,000 rows or long lines. SQL uses typed bound values and one in-memory DuckDB thread. Concurrent work on one service instance fails busy. The detectors can be quadratic in a dense case. Do not infer throughput. [ASSUMPTION] For continuous intake, add tenant queues with reserved capacity for receipts, identity and decoy events. Deduplicate before correlation. Sample only repetitive low-priority visits under pressure, preserve counts and mark affected windows incomplete. Pause any proposed response after loss or clock uncertainty. Require replay recovery and measured lag before resuming.

See the [technical roadmap](../ROADMAP.md), [catalog](catalog.md), [evaluation](evaluation.md), [threat model](threat-model.md), [policy](policy.md) and [adapter boundary](adapters.md).
