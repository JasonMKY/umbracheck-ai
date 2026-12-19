"""Only the separate human command can sign a pending review."""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .detection import detect, verify
from .events import load, ordered
from .guard import Guard, need, setup
from .intel import refresh
from .server import Lab, Verifier
from .service import Service


def emit(data: Any) -> None:
    print(json.dumps(data, indent=2))


def main() -> None:
    if sys.argv[1:2] in (["start"], ["chat"]):
        from .chat import main as chat

        chat(launcher=sys.argv[1] == "start")
        return
    if sys.argv[1:2] == ["ops"]:
        from .operations import main as operations

        operations()
        return
    parser = argparse.ArgumentParser(
        prog="umbracheck-ai",
        description="Run umbracheck-ai start to chat, or umbracheck-ai chat --help for model options.",
        epilog="For live monitoring and read-only operations tools, use umbracheck-ai ops --help.",
    )
    parser.add_argument(
        "mode",
        choices=[
            "serve",
            "http",
            "demo",
            "evaluate",
            "init",
            "approve",
            "export",
            "refresh",
            "inspect",
        ],
        default="serve",
        nargs="?",
    )
    parser.add_argument("--request")
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--state", type=Path, default=Path(os.environ.get("CC_STATE", ".lab")))
    parser.add_argument("--inbox", type=Path, default=Path("examples"))
    parser.add_argument("--format", choices=["ndjson", "csv"], default="ndjson")
    a = parser.parse_args()
    state = a.state.absolute()
    os.umask(0o077)
    try:
        guard = Guard(state, os.environ.get("CC_PIN", ""))
        if a.mode == "init":
            if a.keys is None:
                parser.error("--keys required in a separate directory")
            emit({"CC_PIN": setup(state, a.keys.absolute()), "valid_hours": 24})
        elif a.mode == "approve":
            if a.keys is None or not a.request:
                parser.error("--keys and --request required")
            doc = guard.review(a.request)
            emit(doc)
            need(
                sys.stdin.isatty()
                and input("Approve this lab change? Type the full request ID to sign it. ")
                == a.request
            )
            guard.approve(a.request, a.keys.absolute(), doc)
            emit({"signed": True, "valid_seconds": 120})
        elif a.mode == "export":
            guard.export()
            emit({"status": "lab projection saved"})
        elif a.mode == "http":
            key = Path(os.environ["CC_JWT_PUBLIC_KEY"]).read_bytes()
            v = Verifier(os.environ["CC_ISSUER"], key, os.environ["CC_SUBJECT"])
            Lab(Service(remote=True), v).run(
                "streamable-http",
                host="127.0.0.1",
                port=8765,
                stateless_http=True,
                json_response=True,
                max_request_body_size=32768,
            )
        elif a.mode == "serve":
            Lab(Service(guard if guard.pin else None)).run("stdio")
        elif a.mode == "refresh":
            refresh(a.inbox, Path.cwd())
        elif a.mode == "inspect":
            rows = ordered(load(a.inbox, "events." + a.format))
            emit(
                {
                    "trust": "Untrusted synthetic records only",
                    "findings": detect(rows),
                    "verification": verify(rows),
                }
            )
        elif a.mode == "demo":
            report = Service().call("generate_incident_report", {}).data
            emit(
                {
                    "case": report["case"],
                    "signals": [r["id"] for r in report["findings"]],
                    "outcome": report["verification"]["outcome"],
                    "decision": report["decision"],
                }
            )
        else:
            emit(Service().call("get_coverage_report", {}).data)
    except Exception:  # noqa: BLE001 - sanitize failures at trust boundary
        sys.exit(
            "Operation refused. Check local inputs, independent approval, clock and permissions."
        )


if __name__ == "__main__":
    main()
