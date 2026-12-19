# Changelog

## 0.2.0 · Operations pilot · 18 December 2026

- Add passive Suricata and Zeek JSON intake, operator-supplied structured events, local anomaly detection, evidence timelines, append-only reviews and integrity checks.
- Add five read-only operations tools under `ops serve` and an optional ASGI login guard. Existing lab commands stay isolated from live data.
- Add a streaming MCP example and a disposable HTTP exercise. See the [operations guide](docs/operations.md) for setup, assumptions, limits and rollback.

## Project rename · UmbraCheck AI

- The repository, Python distribution and console command now use `umbracheck-ai`. Python imports use `umbracheck_ai`. The MCP server identifies itself as **UmbraCheck AI** and exposes resources under `umbracheck-ai://lab/`.
- Existing clones can run `git remote set-url origin https://github.com/JasonMKY/umbracheck-ai.git` and `git pull --ff-only` on main. Run `uv sync --frozen`, update the client command and path, then restart the client. Existing `CC_` settings and all 21 tool names are unchanged.
- The read-only example now checks simulated agent activity and sample MCP permissions before reviewing session outcomes.

## 0.1.0 · local candidate · 18 December 2026

GitHub-first documentation, a manual four-case MCP replay workflow, synthetic event loaders and scenario corpus, 14 replay checks, session outcome review, offline references, local response journal, typed MCP tools and an optional read-only HTTP resource server. No public release or compatibility guarantee.
