# Detection catalog

[ASSUMPTION] All rules are hypotheses. Candidate ATT&CK labels are approximate. A dash means no suitable mapping. Status separates offline replay, static inventory checks and proposals.

|Phase|Signal|Status|ATT&CK|Data|Logic|Benign|FP|FN|Validation|
|---|---|---|---|---|---|---|---|---|---|
|Discovery|[Regular cadence](detectors/cadence.md)|replay|T1595|Edge time and actor|Six visits with low variation in positive intervals|Uptime monitor|Polling looks regular|Clock jitter masks rhythm|Vary intervals and remove one visit|
|Discovery|[Breadth before depth](detectors/breadth.md)|replay|T1595|Edge route classes and actor|Six distinct routes in a short window|Authorized scanner|Asset inventory|Route normalization collapses paths|Compare a repeated route with a route sweep|
|Discovery|[Concurrent fan-out](detectors/parallel.md)|replay|T1595|API time buckets|Five visits in one second|Load test|Batch replay|Clock skew splits buckets|Shift the fifth visit across a boundary|
|Discovery|[Change after block](detectors/adapt.md)|replay|T1595|Block and route labels|Different route shortly after denial|Fallback client|Automatic retry|Lost link across gateways|Compare identical and changed routes|
|Discovery|[Decoy interaction](detectors/canary.md)|replay|T1595|Registered decoy event|Trusted classifier flags a decoy touch|Control validation|Accidental indexing|Stale decoy inventory|Remove the decoy tag and replay|
|Initial access|[Application control alert](detectors/edge.md)|replay|T1190|WAF classifier and app|Application control raises an alert|Compatibility test|Benign malformed request|No WAF coverage|Compare tagged and untagged events|
|Initial access|[Recovery fan-out](detectors/reset.md)|replay|T1589|Recovery flow and accounts|Four distinct recovery subjects rapidly|Help desk reset|Migration batch|Missing subject IDs|Vary account cardinality|
|Initial access|[Signup burst](detectors/signup.md)|planned|T1136|Signup and tenant|Unusual account creation velocity|New cohort|Customer onboarding|Signup identity rotation|Replay a scheduled import|
|Initial access|[API denial transitions](detectors/api-deny.md)|planned|T1190|API gateway and app|Denials followed by unexpected acceptance|Client upgrade|Valid retry|Gateway gaps|Remove success from the trace|
|Initial access|[New API client grant](detectors/api-grant.md)|planned|T1098|Client ID and consent audit|New app grant near unusual use|Approved rollout|Migration|Missing consent stream|Change grant age|
|Identity|[Broad authentication failures](detectors/spray.md)|replay|T1110.003|IdP actor and subjects|Five failed subjects within a minute|SSO outage|Shared exit|Distributed client paths|Vary number of distinct accounts|
|Identity|[Failure to success transition](detectors/stuffing.md)|replay|T1110.004|IdP subject and outcome|Multi-account errors then a matching success|Partner retries|Shared NAT|Missing success logs|Move success to another subject|
|Identity|[Session context shift](detectors/session-change.md)|planned|T1550.004|Session and device labels|Stable session seen on incompatible devices|Mobile roaming|Browser update|Unstable device ID|Change device while holding session fixed|
|Identity|[Token use outside client](detectors/token-reuse.md)|planned|T1550|Token alias and client|Alias used outside issuance context|Approved proxy|Key rotation|Token alias missing|Replay with and without alias|
|Privilege|[Fast grant after sign-in](detectors/velocity.md)|replay|T1098|IdP session and role grant|Grant within two minutes of linked success|Just-in-time admin|Incident rotation|Lost session link|Shift grant to a different session|
|Privilege|[Persistence after response](detectors/return.md)|replay|T1098|Revocation and subsequent account activity|New key, token, account or alternate path after response|Key rotation|Planned recovery|Unobserved sibling app|Remove the post-response activity|
|Privilege|[Account reappears](detectors/recreated.md)|planned|T1136|Directory deletion and creation|Subject recreated after closure|Directory reconciliation|Migration|Changed aliases|Compare restore with fresh identity|
|Privilege|[Newly expanded rights](detectors/scope-growth.md)|planned|T1098|Role delta and baseline|Expansion outside expected change window|Policy update|Delayed ticket|Stale entitlement inventory|Align and shift the ticket window|
|Movement|[Linked remote service hops](detectors/lateral.md)|replay|T1021|IdP remote logons and destinations|Two linked hops by the same subject|Jump host|Admin maintenance|Destination aliases|Break the intermediate link|
|Movement|[First remote pair](detectors/new-peer.md)|planned|T1021|Remote sessions and peer baseline|Unexpected peer after identity event|Failover|New equipment|Sparse history|Add prior peer history|
|Movement|[Unexpected segment crossing](detectors/segment.md)|planned|T1021|Flow and segment labels|New service edge between zones|Backup route|Zone changes|Missing network map|Remove boundary metadata|
|Movement|[East-west service alert](detectors/remote-alert.md)|planned|T1210|EDR and service alert|Remote service alert with adjacent session|Patch validation|Version mismatch|Absent endpoint agent|Change session proximity|
|Agent runtime|[Runtime child classification](detectors/lineage.md)|replay|T1046|EDR parent and child class|MCP or agent parent and scanner-class child label|Approved lab job|Wrapper process|Missing process tree|Substitute a sanctioned parent|
|Agent runtime|[Unexpected model gateway](detectors/gateway.md)|replay|T1102|Network class and host inventory|Model gateway egress from a non-sanctioned asset|New assistant|Outdated allowlist|Unclassified gateway|Replay with sanctioned asset|
|Agent runtime|[Tool description drift](detectors/tool-drift.md)|planned|—|Signed tool inventory|Descriptor differs from reviewed digest|Plugin update|Metadata edit|Untracked extension|Change harmless text and compare|
|Agent runtime|[Risky tool combination](detectors/permission-pair.md)|inventory|—|MCP grant list|Broad read and external send in one role|Approved export|Coarse permission model|Implicit permissions|Remove outbound grant|
|Agent runtime|[Remote auth missing](detectors/anonymous-mcp.md)|inventory|—|Declared transport inventory|Remote server lacks authentication declaration|Isolated fixture|Incomplete manifest|Configuration drift|Replay an authenticated manifest|