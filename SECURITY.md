# Security policy

UmbraCheck AI has a synthetic lab, an opt-in single-operator monitor and separate ASGI login and TCP service guards. Use authorized feeds only. Keep credentials and source logs out of model context. Protect the local database and key, and review the [operations limits](docs/operations.md) before testing. Focus security review on the current default branch.

Chat starts with fictional evidence. Connecting a model can transmit your messages to that provider. Never paste secrets or original logs. Use the [chat controls](docs/chat.md#share-one-case-with-an-approved-model) to review the fields sent for case discussion. External MCP clients have separate data handling policies. Treat model text as untrusted suggestions. No model reply is executed.

Use keys scoped to each provider. Keep keys outside the repository and enter them only through the hidden prompt or a private environment. Check the selected endpoint before sending a message. A local server or a router can forward messages elsewhere. Switches reset the current conversation and case preview. They cannot remove data already received by a service. See [provider setup](docs/chat.md#choose-a-provider).

## Reporting a safety issue

Use **Security → Report a vulnerability** on this repository when private reporting is enabled. See [GitHub’s private reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/privately-reporting-a-security-vulnerability). If the button is absent, open a nonsensitive issue asking for a private reporting channel. Keep technical details private until the maintainer responds. Never put credentials, customer information or sensitive examples in public issues.

Include the commit ID, affected boundary, expected and observed behavior and a minimal example using fictional data. Stop after safe confirmation.

## Handling

Maintainers should confirm receipt privately, triage impact, reproduce on synthetic data, add a regression test, coordinate the fix and agree on disclosure and optional credit. Pause affected releases if a forged authorization, data exposure or unsupported containment decision is confirmed. No guaranteed response time is offered.

See the [threat model](docs/threat-model.md) and [responsible-use guide](RESPONSIBLE_USE.md).
