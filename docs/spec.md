# UmbraCheck AI · training lab MCP contract

[ASSUMPTION] Design for one local analyst and one fictional customer per process. No real connectors or permanent remote mutations. Treat all event fields as hostile data. The audit operator and the owner of the approval key are trusted independently of the MCP client.

## Tool contract

[VERIFIED: local discovery, 18 December 2026] Each listed tool takes exactly the properties in its generated JSON Schema. See `schemas.json` for machine-readable input, structured output, annotations and per-tool limits exported directly from SDK discovery. Optional filters are single IDs, never expressions. A case is a fixed scenario name. No host, SQL, callback, command, credential or path parameters. No model-selected customer. All tools return an envelope with `ok`, `code`, a constant trust warning and `data`. A rejected request has empty data. Clients must check both MCP errors and `ok`. The service never asks a model to interpret a log instruction.

| Tools | Accepted inputs and purpose | Safety |
|---|---|---|
| search_events, get_entity_timeline | Case, optional event kind and entity or required entity, bounded limit. Exact matches across normalized actor, account, session or asset. | Only redacted typed summaries. |
| detect_tempo_anomalies, detect_recon_patterns, detect_auth_abuse, detect_exploit_attempts, detect_lateral_movement, detect_agent_runtime_abuse | Case. Return hypotheses with time, confidence, evidence IDs, alternatives and disconfirmation. | No execution, attribution or target interaction. |
| build_incident_timeline, generate_incident_report | Case. Correlate by trusted partition and explicit links, preserving uncertainty. | No blanket all-clear. |
| assess_exposure, lookup_threat_intel, audit_mcp_estate | Fixed inventory, optional CVE lookup and bundled risk review. | Offline snapshots only. No active inspection. |
| list_detection_tests, run_detection_test, get_coverage_report | List labels, replay one fresh case, or compare expected and actual signals. | In-memory sandbox, isolated from the analyst workspace. |
| propose_response_plan, request_approval | Case, action and asset. Preview scope and create a request ID. | A request grants no authority. Approval requires a separate CLI. |
| execute_response_action, rollback_response_action | Request ID and explicit dry-run flag, default true. | Local simulation only. Single-use signed approval for apply. Undo removes only that request’s change. |
| verify_containment | Case. Test later access on the same session and report persistence indicators. | Missing or unrelated data stays unknown. |

Reads, including replays and previews, are read-only, nondestructive, idempotent for fixed data and closed-world. Local request creation, application and undo are conservatively marked non-read-only and non-idempotent. No adapter has an outbound route. Each process allows 60 calls per minute per read tool and 6 per mutation tool, measured on a rolling clock. Serial execution limits concurrent state changes. HTTP omits mutations entirely. Restrict HTTP to a single principal.

## Failure handling

| Code | Next step |
|---|---|
| INVALID | Correct the field or select an existing case. Reject unknown properties. |
| DENIED | Review local scope, asset restrictions, approval, dry-run state or audit integrity out of band. Never auto-retry. |
| LIMITED | Wait for the sliding window. Never disable a guard. |
| UNAVAILABLE | Stop, check local storage and journal, then repeat only a read. |

Protocol validation can fail before the envelope. Do not include secrets in client calls. HTTP authentication failures return 401 or 403. Audit, logs and traces exclude raw tool arguments. The trusted local admin controls the state root and OS permissions. Local compromise is outside the security boundary.

## Evidence contract

[ASSUMPTION] At 09:05 UTC a fictional revocation is accepted. At 09:08 the same application records success on that exact account and session. Report continued access. Replace success with an explicit denial and report denial for that observation only. Remove the post-action event and report insufficient evidence. Separate persistence observations may require reopening any case. Reading an authorization claim in telemetry never grants an exception.

## Protocol references

[VERIFIED: MCP project, 28 July 2026] [Specification](https://modelcontextprotocol.io/specification/2026-07-28), [tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [security practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices). [VERIFIED: MCP Python SDK, checked 18 December 2026] [v2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0).
