import json
from typing import Any

import jwt
from mcp import types
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

from .service import MUTATIONS, PROMPTS, WARNING, Result, Service, cap, resources

AUD = "http://127.0.0.1:8765/mcp"


class Verifier:
    def __init__(self, issuer: str, key: bytes, subject: str) -> None:
        if not issuer.startswith("https://") or not subject:
            raise ValueError("invalid settings")
        self.issuer, self.key, self.subject = issuer, key, subject

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            if len(token) > 8192 or jwt.get_unverified_header(token).get("typ") != "at+jwt":
                return None
            c = jwt.decode(
                token,
                self.key,
                algorithms=["EdDSA"],
                issuer=self.issuer,
                audience=AUD,
                options={
                    "strict_aud": True,
                    "require": ["exp", "iat", "aud", "iss", "sub", "client_id", "scope"],
                },
            )
            if (
                c["sub"] != self.subject
                or not isinstance(c["scope"], str)
                or not isinstance(c["client_id"], str)
                or not c["client_id"]
            ):
                return None
            if c["exp"] - c["iat"] > 900 or "lab.read" not in c["scope"].split():
                return None
            return AccessToken(
                token=token,
                client_id=c["client_id"],
                scopes=["lab.read"],
                expires_at=c["exp"],
                resource=AUD,
                subject=c["sub"],
            )
        except (ValueError, TypeError, jwt.PyJWTError, OverflowError):
            return None


class Lab(MCPServer[None]):
    def __init__(self, svc: Service, verifier: Verifier | None = None):
        if svc.remote != (verifier is not None):
            raise ValueError("remote authentication mismatch")
        auth = (
            AuthSettings(
                issuer_url=AnyHttpUrl(verifier.issuer),
                resource_server_url=AnyHttpUrl(AUD),
                required_scopes=["lab.read"],
                validate_token_resource=True,
            )
            if verifier
            else None
        )
        super().__init__(
            "UmbraCheck AI",
            version="0.4.0",
            instructions=WARNING,
            auth=auth,
            token_verifier=verifier,
            log_level="ERROR",
        )
        self.svc = svc
        for name, data in resources().items():
            self.resource("umbracheck-ai://lab/" + name, name=name, mime_type="application/json")(
                reader(data)
            )
        for name, body in PROMPTS.items():
            self.prompt(name=name)(prompt(body))

    def _tool_input_schema(self, name: str) -> dict[str, Any] | None:
        if name not in self.svc.tools:
            return None
        return self.svc.tools[name][0].model_json_schema()

    async def list_tools(self) -> list[types.Tool]:
        return [
            types.Tool(
                name=k,
                description=desc,
                input_schema=model.model_json_schema(),
                output_schema=Result.model_json_schema(),
                annotations=types.ToolAnnotations(
                    read_only_hint=k not in MUTATIONS,
                    destructive_hint=False,
                    idempotent_hint=k not in MUTATIONS,
                    open_world_hint=False,
                ),
                _meta={"io.github.jasonmky.umbracheck-ai/requestsPerMinute": cap(k)},
            )
            for k, (model, desc) in self.svc.tools.items()
        ]

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Any = None
    ) -> types.CallToolResult:
        r = self.svc.call(name, arguments)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=r.model_dump_json())],
            structured_content=r.model_dump(mode="json"),
            is_error=not r.ok,
        )


from collections.abc import Callable


def reader(data: Any) -> Callable[[], str]:
    def get() -> str:
        return json.dumps({"trust": WARNING, "data": data})

    return get


def prompt(body: str) -> Callable[[], str]:
    def get() -> str:
        return WARNING + " " + body

    return get
