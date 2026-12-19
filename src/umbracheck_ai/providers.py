"""Explicit provider choices and destinations. No model can select its own endpoint."""

import os
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit


class ModelError(Exception):
    """Safe for display. Do not include credentials, raw URLs or provider error bodies."""


@dataclass(frozen=True)
class Provider:
    label: str
    base: str
    key_env: str
    kind: Literal["hosted", "local", "custom"]
    protocol: Literal["completions", "responses", "messages", "ollama"] = "completions"

    @property
    def route(self) -> str:
        return {
            "completions": "/chat/completions",
            "responses": "/responses",
            "messages": "/messages",
            "ollama": "/chat",
        }[self.protocol]


PROVIDERS = {
    "openai": Provider(
        "OpenAI", "https://api.openai.com/v1", "OPENAI_API_KEY", "hosted", "responses"
    ),
    "anthropic": Provider(
        "Anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY", "hosted", "messages"
    ),
    "gemini": Provider(
        "Google Gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "GEMINI_API_KEY",
        "hosted",
    ),
    "deepseek": Provider("DeepSeek", "https://api.deepseek.com", "DEEPSEEK_API_KEY", "hosted"),
    "openrouter": Provider(
        "OpenRouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "hosted"
    ),
    "modelscope": Provider(
        "ModelScope", "https://api-inference.modelscope.cn/v1", "MODELSCOPE_API_TOKEN", "hosted"
    ),
    "xai": Provider("xAI", "https://api.x.ai/v1", "XAI_API_KEY", "hosted"),
    "ollama": Provider("Ollama", "http://127.0.0.1:11434/api", "", "local", "ollama"),
    "lmstudio": Provider("LM Studio", "http://127.0.0.1:1234/v1", "LM_STUDIO_API_KEY", "local"),
    "llamacpp": Provider("llama.cpp", "http://127.0.0.1:8080/v1", "LLAMA_CPP_API_KEY", "local"),
    "vllm": Provider("vLLM", "http://127.0.0.1:8000/v1", "VLLM_API_KEY", "local"),
    "jan": Provider("Jan.ai", "http://127.0.0.1:1337/v1", "JAN_API_KEY", "local"),
    "custom": Provider("Custom", "", "UMBRA_CUSTOM_API_KEY", "custom"),
}
CUSTOM_BASE = "UMBRA_CUSTOM_BASE_URL"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def provider_id(value: str) -> str:
    name = re.sub(r"[ ._-]", "", value.lower()).replace("++", "cpp")
    name = {"googlegemini": "gemini", "janai": "jan"}.get(name, name)
    if name not in PROVIDERS:
        raise ModelError("Unknown provider. Use /providers or --providers for the list.")
    return name


def catalog() -> str:
    lines = ["Choose a provider by name or number. Listing providers makes no requests."]
    previous = ""
    for n, (name, spec) in enumerate(PROVIDERS.items(), 1):
        if spec.kind != previous:
            previous = spec.kind
            lines.append(
                {
                    "hosted": "\nHosted · API key required",
                    "local": "\nLocal · start your server first",
                    "custom": "\nOpenAI-compatible server",
                }[spec.kind]
            )
        if spec.kind == "hosted":
            detail = spec.key_env
        elif spec.kind == "local":
            detail = spec.base
        else:
            detail = CUSTOM_BASE
        lines.append(f"  {n:>2}  {spec.label:<14} {name:<12} {detail}")
    lines.append("\nUse /connect NAME [MODEL] to switch or /offline to disconnect.")
    return "\n".join(lines)


def endpoint(name: str, override: str | None = None) -> str:
    """Use an absolute API root. Never accept userinfo, queries, redirects or ambiguous hosts."""
    spec = PROVIDERS[name]
    if spec.kind == "hosted" or name == "ollama":
        if override is not None:
            raise ModelError("This provider has a fixed URL. Use Custom for a compatible server.")
        return spec.base
    url = override if override is not None else spec.base or os.getenv(CUSTOM_BASE, "")
    if not url:
        raise ModelError(f"Set {CUSTOM_BASE} or use --base-url with your API root ending in /v1.")
    try:
        if len(url) > 512 or not re.fullmatch(r"[A-Za-z0-9.:/_\[\]-]+", url):
            raise ValueError
        parts = urlsplit(url)
        host = parts.hostname
        if not host or parts.port == 0 or parts.scheme not in ("http", "https"):
            raise ValueError
        if host != "::1" and not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host):
            raise ValueError
        authority = "[::1]" if host == "::1" else host
        if parts.port is not None:
            authority += f":{parts.port}"
        if parts.netloc.lower() != authority or any(
            p in (".", "..") for p in parts.path.split("/")
        ):
            raise ValueError
        if parts.path.rstrip("/").endswith(("/chat/completions", "/responses", "/messages")):
            raise ModelError(
                "Use the API root, such as https://example.org/v1, without the method."
            )
    except ValueError:
        raise ModelError(
            "Invalid API root. Remove credentials, parameters and fragments."
        ) from None
    if host not in LOOPBACK and (parts.scheme != "https" or spec.kind == "local"):
        raise ModelError("Use loopback for local servers. Remote Custom endpoints require HTTPS.")
    return url.rstrip("/")


def credentials(name: str, base: str) -> str:
    spec = PROVIDERS[name]
    key = os.getenv(spec.key_env, "") if spec.key_env else ""
    # Changing destinations must not send an existing secret to a different service.
    if key and spec.kind == "custom" and base != os.getenv(CUSTOM_BASE, "").rstrip("/"):
        raise ModelError(f"Set {CUSTOM_BASE} to match the destination before using {spec.key_env}.")
    if key and spec.kind == "local" and base != spec.base:
        raise ModelError("Use Custom with its own key for an authenticated non-default local URL.")
    return key


def check_key(spec: Provider, key: str) -> None:
    if not key and spec.kind == "hosted":
        raise ModelError(f"Set {spec.key_env} privately or use /connect in the terminal.")
    if key and not re.fullmatch(r"[!-~]{1,4096}", key):
        raise ModelError(f"Check {spec.key_env}. Use a single key without spaces.")
