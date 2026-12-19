# Client and transport notes

For the live pilot see [operations MCP setup](operations.md#read-only-analyst-mcp). The following instructions apply to the separate lab.

Start with the [local client examples](../README.md#connect-an-mcp-client). Use `uv run --frozen umbracheck-ai serve` for stdio. Logs go to stderr. The service waits for a client. For a one-shot summary use `uv run --frozen umbracheck-ai demo`. Use `uv run --frozen umbracheck-ai evaluate` for the full case set. For a trusted checkout you can also run `uvx --from . umbracheck-ai demo`. Do not install an unverified package by name.

## Desktop clients and Inspector

[ASSUMPTION] Use the JSON example for Claude Desktop or a compatible Cursor configuration. Check your installed client’s settings and version. If you already have a configuration file, merge the entry with existing servers. For MCP Inspector, after reviewing its installer, run `npx @modelcontextprotocol/inspector@2.20.0 uv run --frozen umbracheck-ai serve` from the checkout. Keep Inspector local. GitHub does not provide an MCP endpoint for this repository. No ChatGPT cloud connector is configured.

[VERIFIED: reference pages checked 18 December 2026] [MCP local servers](https://modelcontextprotocol.io/docs/develop/connect-local-servers), [Inspector](https://modelcontextprotocol.io/docs/tools/inspector), [OpenAI client setup](https://developers.openai.com/codex/mcp/). [UNVERIFIED] Client-specific installation on individual devices.

## Docker

```sh
docker build -t umbracheck-ai:local .
docker run --rm --network none umbracheck-ai:local demo
docker run --rm --network none -i umbracheck-ai:local serve
```

The last command is a client transport. Run `docker compose run --rm lab` for the Compose demo. [UNVERIFIED] Container execution requires a separate Docker host.

## HTTP resource-server lab

Set CC_ISSUER to an external trusted HTTPS authorization server, CC_JWT_PUBLIC_KEY to the absolute path to its pinned Ed25519 public PEM, and CC_SUBJECT to a single authorized test subject. Run `uv run --frozen umbracheck-ai http`. The SDK provides Streamable HTTP at http://127.0.0.1:8765/mcp with protected resource metadata. Use audience equal to that URL, an EdDSA access token of type at+jwt, client_id, sub, iat, exp, exact iss and lab.read. Maximum lifetime 15 minutes. The HTTP manifest excludes all three mutations. No fallback token or issuer is bundled. Local simulation only. External OAuth discovery, consent, TLS and key rotation need separate validation.
