# UmbraCheck AI

UmbraCheck AI is an open-source [Model Context Protocol (MCP)](https://modelcontextprotocol.io/docs/2026-07-28/getting-started/intro) server for practicing how to investigate AI-assisted attacks and misuse of MCP tools. It runs locally on fictional data, with no API keys or customer logs.

**Can you tell whether a block worked?** In the sample incident, an MCP process launches a scanner and a host contacts a model gateway. At 09:05 UTC an identity provider revokes a session. At 09:08 the application accepts that same session. UmbraCheck AI flags continued access. Take out the application record and the answer changes to insufficient evidence.

[Quickstart](#quickstart) · [MCP clients](#connect-an-mcp-client) · [Tool reference](docs/spec.md) · [Detection catalog](docs/catalog.md) · [Contribute](CONTRIBUTING.md) · [Apache 2.0](LICENSE)

## What can it defend against?

Use the lab to practice spotting behavior that could accompany abuse of AI security tools, including frameworks such as [HexStrike AI](https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/). MCP connects applications to tools. A tool call alone cannot tell you who made it or why.

| Question | What UmbraCheck AI checks | Limit |
|---|---|---|
| Did an agent run a scanner? | `detect_agent_runtime_abuse` checks process relationships and unexpected model gateway traffic in sample events. | An authorized security test can look similar. |
| Could an MCP tool have too much access? | `audit_mcp_estate` reviews two sample configurations for broad permissions, missing authentication and suspicious tool descriptions. | It never inspects your installed servers. |
| Did access continue after revocation? | `verify_containment` matches the application, account and session before reporting the outcome. | One denial does not prove that every access path closed. |

> **Scope** — The checks use rules and synthetic data. They cannot attribute an attack to a particular framework or establish that AI was involved. UmbraCheck AI does not monitor live traffic or block real attacks. All response actions stay inside the simulation.

## Quickstart

Use Python 3.12 and [uv](https://docs.astral.sh/uv/getting-started/installation/). If you already downloaded the source, start in the project folder and skip the first two commands.

```sh
git clone https://github.com/JasonMKY/umbracheck-ai.git
cd umbracheck-ai
uv sync --frozen
uv run --frozen python examples/review.py
```

The example starts a local MCP process over stdio, reviews the agent and tool evidence, then checks four session outcomes. The first setup fetches dependencies. The replay itself runs offline.

| Fictional case | What the app recorded | Expected result |
|---|---|---|
| `intrusion` | Same session accepted after the block | `continued` |
| `denied` | One request from that session denied | `denied_for_observation` |
| `gap` | No subsequent record | `insufficient_evidence` |
| `unrelated` | Denial on a different session | `insufficient_evidence` |

**Run on GitHub** — When Actions is enabled, maintainers can open **Actions → Replay the MCP demo → Run workflow** on the default branch. Read the job summary. The [workflow](.github/workflows/demo.yml) takes no user input, requires no repository secrets and starts no persistent service. You can also run it on a fork with Actions enabled. [GitHub instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

## Connect an MCP client

Use a trusted local checkout. Replace `/absolute/umbracheck-ai` with your actual project folder. On Windows you can use forward slashes, for example `C:/Projects/umbracheck-ai`. Give your client the full path to uv if it cannot find the executable.

```json
{
  "mcpServers": {
    "umbracheck-ai": {
      "command": "uv",
      "args": ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "serve"]
    }
  }
}
```

For Codex, use the corresponding TOML entry.

```toml
[mcp_servers.umbracheck-ai]
command = "uv"
args = ["run", "--frozen", "--directory", "/absolute/umbracheck-ai", "umbracheck-ai", "serve"]
```

If you are upgrading an earlier checkout, run `uv sync --frozen`, update the command and folder in your MCP client, then restart it. The [change log](CHANGELOG.md) lists the new identifiers.

Try this prompt in a connected client.

> Use UmbraCheck AI to compare the intrusion and scanner cases. Explain which events suggest agent involvement, give a benign explanation and check whether the revoked session still worked. Only use read-only tools.

[More client examples, Docker and authenticated HTTP](docs/clients.md)

## Capabilities

[VERIFIED: local build, 18 December 2026] The stdio interface exposes 21 tools, six resources and four prompts. The optional loopback HTTP configuration omits three state-changing tools. [Tool schemas](docs/schemas.json) are exported from the official MCP Python SDK.

| Task | Tools to start with |
|---|---|
| Follow one session | `search_events`, `get_entity_timeline`, `build_incident_timeline` |
| Review behavior and timing | `detect_tempo_anomalies`, `detect_auth_abuse`, `detect_lateral_movement` |
| Inspect a fictional inventory | `assess_exposure`, `lookup_threat_intel`, `audit_mcp_estate` |
| Check benign look-alikes | `list_detection_tests`, `run_detection_test`, `get_coverage_report` |
| Check a response | `propose_response_plan`, `verify_containment`, `generate_incident_report` |

The [catalog](docs/catalog.md) separates 14 executable replay checks, two inventory checks and 11 proposed hypotheses. A cadence match can describe an uptime monitor. These exercises cannot identify a particular actor or establish field accuracy.

## Safety and architecture

```mermaid
flowchart TD
  A["Fictional case"] --> B["In-memory evidence store"]
  B --> C["Behavior checks"]
  D["MCP client"] --> E["Tool validation"]
  E --> C
  C --> F["Outcome and evidence gaps"]
  E --> G["Local simulation proposal"]
  H["Independent human signature"] --> I["Approval check"]
  G --> I
  I --> J["Reversible lab journal"]
```

By default the response tools have no authority to make changes. Only the separate human CLI can sign a simulated request. A claim inside an event cannot grant permission. A signed request can modify the local simulation once. The example never requests approval.

- [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Approval runbook](docs/policy.md)
- [Adapter and offline data guide](docs/adapters.md) · [Evaluation method](docs/evaluation.md) · [Responsible use](RESPONSIBLE_USE.md)

## Run the checks

```sh
uv run --frozen ruff check src tests evals examples
uv run --frozen mypy --strict src
uv run --frozen pytest -q --cov=umbracheck_ai --cov-fail-under=85
uv run --frozen python evals/replay.py
```

[VERIFIED: development environment, 18 December 2026] The implementation uses [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and the official [Python SDK 2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0). [UNVERIFIED] Production performance and interoperability with individual desktop clients.

## Join the project

Pick a [starter task](docs/starter-tasks.md), read the [contribution guide](CONTRIBUTING.md) and include a benign counterexample. Report sensitive concerns through the [security process](SECURITY.md).

[Roadmap](ROADMAP.md) · [Governance](GOVERNANCE.md) · [Change log](CHANGELOG.md) · [Code of conduct](CODE_OF_CONDUCT.md)

The project code is available under the [Apache License 2.0](LICENSE). Bundled public reference data retain their own terms. See [NOTICE](NOTICE). This independent project has no endorsement from government agencies, vendors or framework authors.
