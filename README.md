# ContainCheck

**Did access stop after the block?** ContainCheck is an open-source Model Context Protocol (MCP) server for practicing incident review with fictional security events. It runs locally and requires no API keys or customer logs.

An identity service accepts a revocation at 09:05 UTC. At 09:08 the application accepts the same session. ContainCheck reports continued access. Remove the application record and the finding changes to insufficient evidence.

[Quickstart](#quickstart) · [MCP clients](#connect-an-mcp-client) · [Tool reference](docs/spec.md) · [Detection catalog](docs/catalog.md) · [Contribute](CONTRIBUTING.md) · [Apache 2.0](LICENSE)

> **Scope** — Synthetic data only. The server has no live scanner, production connector or outbound response mechanism. GitHub hosts the source, docs, examples and workflows. Your client starts a local MCP process.

## Quickstart

Download the source from **Code → Download ZIP** or clone the repository. From the extracted project root, use Python 3.12 and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```sh
uv sync --frozen
uv run --frozen python examples/review.py
```

The example launches a real stdio MCP subprocess and calls `verify_containment` four times. The first setup fetches dependencies. The replay itself runs offline.

| Fictional case | What the app recorded | Expected result |
|---|---|---|
| `intrusion` | Same session accepted after the block | `continued` |
| `denied` | One request from that session denied | `denied_for_observation` |
| `gap` | No subsequent record | `insufficient_evidence` |
| `unrelated` | Denial on a different session | `insufficient_evidence` |

**Run on GitHub** — When Actions is enabled, maintainers can open **Actions → Replay the MCP demo → Run workflow** on the default branch. Read the job summary. The [workflow](.github/workflows/demo.yml) takes no user input, requires no repository secrets and starts no persistent service. You can also run it on a fork with Actions enabled. [GitHub instructions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

## Connect an MCP client

Use a trusted local checkout. Replace `/absolute/containcheck` with your actual project folder. On Windows you can use forward slashes, for example `C:/Projects/containcheck`. Give your client the full path to uv if it cannot find the executable.

```json
{
  "mcpServers": {
    "containcheck": {
      "command": "uv",
      "args": ["run", "--frozen", "--directory", "/absolute/containcheck", "containcheck", "serve"]
    }
  }
}
```

For Codex, use the corresponding TOML entry.

```toml
[mcp_servers.containcheck]
command = "uv"
args = ["run", "--frozen", "--directory", "/absolute/containcheck", "containcheck", "serve"]
```

Try this prompt in a connected client.

> Use ContainCheck to review the intrusion and gap cases. Compare their application records, note missing evidence and explain what could change the result. Only use read-only tools.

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
uv run --frozen pytest -q --cov=containcheck --cov-fail-under=85
uv run --frozen python evals/replay.py
```

[VERIFIED: development environment, 18 December 2026] The implementation uses [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and the official [Python SDK 2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0). [UNVERIFIED] Production performance and interoperability with individual desktop clients.

## Join the project

Pick a [starter task](docs/starter-tasks.md), read the [contribution guide](CONTRIBUTING.md) and include a benign counterexample. Report sensitive concerns through the [security process](SECURITY.md).

[Roadmap](ROADMAP.md) · [Governance](GOVERNANCE.md) · [Change log](CHANGELOG.md) · [Code of conduct](CODE_OF_CONDUCT.md)

The project code is available under the [Apache License 2.0](LICENSE). Bundled public reference data retain their own terms. See [NOTICE](NOTICE). This independent project has no endorsement from government agencies, vendors or framework authors.
