"""Conversational terminal with an explicit boundary between local evidence and model chat."""

import argparse
import getpass
import os
import shutil
import sqlite3
import sys
import warnings
from collections import Counter, deque
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from .advisor import Advisor, evidence, route
from .chat_model import MAX_QUESTION, Assistant, clean, installed, valid_name
from .ledger import Ledger
from .providers import (
    CUSTOM_BASE,
    PROVIDERS,
    ModelError,
    catalog,
    credentials,
    endpoint,
    provider_id,
)
from .telemetry import lines
from .welcome import BANNER, demo, menu, sample

Scope = Literal["Fictional demo", "Private workspace", "Temporary import"]
HELP = """Talk to UmbraCheck AI

  What happened?            Explain the selected or latest finding
  Show urgent alerts        List findings by priority
  Investigate #7            Pick a finding for follow-up questions
  What should I do next?    Get response steps backed by evidence
  How can I prevent this?   Review hardening checks
  Write an incident report  Build a local Markdown brief

  /status   /alerts   /urgent   /case N   /timeline   /why   /next
  /harden   /report   /verify   /rules    /hunt RULE  /cve ID
  /monitor  Monitoring instructions      /menu  File and MCP checks

  /providers  List hosted and local providers without connecting
  /connect [PROVIDER] [MODEL]  Choose a provider and start with empty history
  /ask TEXT Send an ordinary message to the connected model
  /preview  See the case summary eligible for a one-time model request
  /explain [TEXT]  Send that summary and this question to the model
  /discuss  Discuss the reviewed summary with AI until /end or a local command
  /offline  Disconnect    /clear  Forget chat and selection    /exit  Quit"""
MONITOR = """Chat has read-only access. Run an approved collector separately in your checkout.

  uv run --frozen umbracheck-ai ops endpoint
  uv run --frozen umbracheck-ai ops monitor --file approved.ndjson

Then open the workspace with umbracheck-ai chat --workspace.
Use /status to check intake. Chat cannot start a collector or block traffic."""
BOUNDARY = "I cannot execute commands, block traffic or change a system. Use /next for review steps or /monitor for setup."
OFFLINE = (
    "I'm in built-in mode. I can investigate findings here. For general conversation, "
    "type /connect to choose a provider or /providers to see the options. "
    "Use /help for examples."
)


class Conversation:
    def __init__(self, db: Ledger, scope: Scope, model: Assistant | None = None):
        self.local = Advisor(db)
        self.scope = scope
        self.model = model
        self.last_general = False
        self.preview: str | None = None
        self.context = ""
        self.followups: deque[dict[str, str]] = deque(maxlen=6)

    def end_discussion(self) -> None:
        self.context = ""
        self.followups.clear()
        self.preview = None

    def discuss(self, question: str) -> str:
        if not self.model:
            return OFFLINE
        if evidence(self.local.case(), self.scope) != self.context:
            self.end_discussion()
            return "The case summary changed. Review /preview again. No message was sent."
        return "AI case draft · Verify against /report\n" + self.model.ask(
            question, evidence=self.context, followups=self.followups
        )

    def mode(self) -> str:
        if not self.model:
            return "Built-in security chat · No model connected"
        return (
            f"{PROVIDERS[self.model.provider].label} / {self.model.model} · {self.model.base}\n"
            "General messages go to this destination. Use /offline to disconnect."
        )

    def switch(self, model: Assistant | None) -> str:
        if self.model:
            self.model.history.clear()
        self.model = model
        self.end_discussion()
        self.last_general = False
        return self.mode()

    def reply(self, text: str) -> str:
        if len(text) > MAX_QUESTION or "\n" in text or text != clean(text):
            return "Enter one line of up to 3,000 characters without control codes."
        text = text.strip()
        if self.context:
            if not text.startswith("/") and route(text) != ("boundary", ""):
                return self.discuss(text or "Explain this finding in plain language.")
            self.end_discussion()
            if text.lower() == "/end":
                return "Case discussion ended. Case history was discarded."
        if not text:
            text = "What happened?"
        if text.lower().startswith("/ask "):
            return self.general(text[5:].strip())
        command = route(text)
        if (
            self.last_general
            and not text.startswith("/")
            and command in (("why", ""), ("next", ""), ("case", ""), ("harden", ""), ("hello", ""))
            and text.lower().rstrip("?.!") not in ("what happened", "investigate")
        ):
            command = None
        if command is None:
            return self.general(text)
        view, arg = command
        self.last_general = False
        if view == "providers":
            return self.mode() + "\n" + catalog()
        if view == "help":
            return HELP
        if view == "hello":
            return f"Hello! I'm UmbraCheck AI. {self.mode()}. Try “Show my alerts” or /help."
        if view == "boundary":
            return BOUNDARY
        if view == "monitor":
            return MONITOR
        if view == "offline":
            return self.switch(None)
        if view == "clear":
            self.local.focus = None
            self.switch(self.model)
            return "Forgot the selection and in-memory chat. Terminal scrollback and source evidence are unchanged."
        if view == "latest":
            self.local.focus = None
            view = "case"
        if view in ("preview", "explain", "discuss"):
            context = evidence(self.local.case(), self.scope)
            if view == "preview":
                self.preview = context
                return (
                    context
                    + "\nUse /explain once or /discuss for follow-ups only with an approved model."
                )
            if not self.model:
                return OFFLINE
            if self.scope != "Fictional demo" and context != self.preview:
                return "Review /preview first. No case data was sent."
            self.preview = None
            if view == "discuss":
                self.context = context
                return (
                    f"Discussing #{self.local.focus} with {self.model.provider}. "
                    "Each question sends the selected summary and up to three prior case turns. "
                    "Type /end or a local command to leave."
                )
            prompt = text.partition(" ")[2].strip() or "Explain this finding in plain language."
            return "AI case draft · Verify against /report\n" + self.model.ask(
                prompt, evidence=context
            )
        self.preview = None
        return f"{self.scope} · Local evidence\n" + self.local.respond(view, arg)

    def general(self, text: str) -> str:
        self.preview = None
        if not self.model:
            return OFFLINE
        answer = self.model.ask(text)
        self.last_general = True
        return f"AI · {self.model.provider} · No ledger context\n{answer}"


def safe_reply(chat: Conversation, text: str) -> str:
    try:
        return clean(chat.reply(text))
    except (ModelError, LookupError) as exc:
        if type(exc) in (LookupError, ModelError):
            return str(exc)
        return "Unable to read the selected evidence. Check your workspace."
    except (ValueError, OSError, sqlite3.Error, OverflowError, TypeError):
        return "Unable to verify or read this evidence. Check the workspace and ledger integrity."


def choose(value: str, choices: list[str]) -> str:
    if value.isascii() and value.isdecimal():
        if len(value) > 4 or not 1 <= int(value) <= len(choices):
            raise ModelError("Use a number from the list.")
        return choices[int(value) - 1]
    return value


def private_key(variable: str, *, optional: bool = False) -> str:
    # Never accept a key in the echoed chat input or on a command line.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            empty = "Enter for no key" if optional else "Enter cancels"
            return getpass.getpass(f"{variable} for this session only (hidden, {empty})  ")
    except (getpass.GetPassWarning, OSError, EOFError):
        raise ModelError(f"Hidden input unavailable. Set {variable} in your environment.") from None


def configure(
    provider: str, model: str | None, base_url: str | None = None, *, interactive: bool
) -> Assistant:
    name = provider_id(provider)
    spec = PROVIDERS[name]
    if interactive and name == "custom" and base_url is None and not os.getenv(CUSTOM_BASE):
        base_url = input("Trusted API root including /v1 (no credentials)  ").strip()
    base = endpoint(name, base_url)
    key = credentials(name, base)
    if interactive:
        print(f"{spec.label}  ·  {base}")
        if spec.kind != "local":
            print("General messages go to this server. Usage charges may apply.")
    if model is None:
        if not interactive:
            raise ModelError("Use --provider NAME --model MODEL_ID for a noninteractive run.")
        choices: list[str] = []
        if spec.kind == "local":
            try:
                choices = installed(name, key=key, base_url=base_url)[:50]
            except ModelError as exc:
                if name == "ollama":
                    raise
                print(f"{exc} You can enter an exact model ID instead.")
            for n, item in enumerate(choices, 1):
                print(f"  {n:>2}  {item}")
        prompt = "Number or model ID" if choices else "Model ID from your provider"
        model = input(prompt + " (Enter cancels)  ").strip()
        if choices:
            model = choose(model, choices)
    if not model:
        raise ModelError("No model selected.")
    if not valid_name(model):
        raise ModelError("Enter a model ID without spaces or credentials.")
    if interactive and not key and spec.kind != "local":
        key = private_key(spec.key_env, optional=name == "custom")
    return Assistant(name, model, key=key, base_url=base if name == "custom" else base_url)


def connect(chat: Conversation, selection: str = "") -> str:
    # A cancelled or failed switch must never send the next message to the old provider.
    chat.switch(None)
    try:
        if not selection:
            print(catalog())
            selection = input("Provider name or number (Enter stays offline)  ").strip()
            if not selection:
                return chat.mode()
        try:
            name = provider_id(selection)
            model = None
        except ModelError:
            parts = selection.split()
            if len(parts) not in (1, 2):
                raise ModelError(
                    "Use /connect NAME [MODEL] with the short name in /providers."
                ) from None
            name = provider_id(choose(parts[0], list(PROVIDERS)))
            model = parts[1] if len(parts) > 1 else None
        return chat.switch(configure(name, model, interactive=True))
    except ModelError as exc:
        return f"{exc}\n{chat.mode()}"


def interact(chat: Conversation) -> None:
    if (
        shutil.get_terminal_size().columns > max(map(len, BANNER.splitlines()))
        and sys.stdout.encoding.lower() == "utf-8"
    ):
        print(BANNER)
    print(f"\nUmbraCheck AI  /  {chat.scope}\n{chat.mode()}")
    print("I can review alerts, explain a timeline or draft a report.")
    if not chat.model:
        print("Type /connect to choose an AI provider, or /providers to see all options.")
    else:
        print(
            "Ask an everyday question or type /ask followed by a message. Keep secrets out of chat."
        )
    print("Press Enter for the latest case. Try /help, /menu or /exit.\n")
    while True:
        prefix = f"Case #{chat.local.focus}" if chat.context else "You"
        text = input(
            prefix + ("  › " if sys.stdout.encoding.lower() == "utf-8" else "  > ")
        ).strip()
        if text.lower() in ("/exit", "/quit", "exit", "quit", "0"):
            return
        if text.lower() == "/menu":
            chat.end_discussion()
            menu()
            print(f"Back in chat · {chat.scope} · {chat.mode()}")
            continue
        parts = text.split(maxsplit=1)
        if parts and parts[0].lower() == "/connect":
            answer = connect(chat, parts[1] if len(parts) > 1 else "")
        else:
            answer = safe_reply(chat, text)
        print(f"\nUmbra  {answer}\n")


def open_source(
    stack: ExitStack, state: Path | None, source: Path | None
) -> tuple[Ledger, Scope, str]:
    if state:
        return stack.enter_context(closing(Ledger(state))), "Private workspace", ""
    folder = Path(stack.enter_context(TemporaryDirectory())) / "chat"
    counts: Counter[str] = Counter()
    with closing(Ledger(folder, writer=True)) as writer:
        if source:
            if not source.is_file() or source.is_symlink():
                raise ValueError
            with source.open("rb") as stream:
                for row in lines(stream):
                    counts[writer.ingest(row)["result"]] += 1
        else:
            sample(writer)
    notice = ""
    if source:
        notice = (
            f"Imported {counts['stored']} rows · {counts['invalid']} invalid · "
            f"{counts['ignored']} skipped · {counts['duplicate']} duplicates"
        )
    return (
        stack.enter_context(closing(Ledger(folder))),
        "Temporary import" if source else "Fictional demo",
        notice,
    )


def main(*, launcher: bool = False) -> None:
    command = "start" if launcher else "chat"
    parser = argparse.ArgumentParser(prog=f"umbracheck-ai {command}", description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--workspace",
        dest="state",
        action="store_const",
        const=Path.home() / ".umbracheck",
        help="Read your existing default operations workspace",
    )
    source.add_argument("--state", type=Path, help="Read an existing operations directory")
    source.add_argument("--file", type=Path, help="Review approved JSON lines in temporary storage")
    ai = parser.add_mutually_exclusive_group()
    ai.add_argument(
        "--mcp",
        action="store_true",
        help="Expose read-only analyst tools to an approved chat client over stdio",
    )
    ai.add_argument("--providers", action="store_true", help="List providers offline and exit")
    ai.add_argument("--provider", metavar="NAME", help="Choose a provider from --providers")
    parser.add_argument("--model", metavar="ID", help="Exact model ID for --provider")
    parser.add_argument(
        "--base-url", metavar="ROOT", help="API root for Custom or a local compatible server"
    )
    ai.add_argument("--ollama", metavar="MODEL", help="Use an installed model at 127.0.0.1:11434")
    ai.add_argument(
        "--openai", metavar="MODEL", help="Send general messages to OpenAI with OPENAI_API_KEY"
    )
    ai.add_argument(
        "--offline", action="store_true", help="Ignore model preferences and start disconnected"
    )
    parser.add_argument(
        "--ask", metavar="QUESTION", help="Answer once and exit. Avoid secrets in shell history."
    )
    if launcher:
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument(
            "--demo", action="store_true", help="Run the original fictional walkthrough and exit"
        )
        mode.add_argument(
            "--menu", action="store_true", help="Open the file review and configuration menu"
        )
    args = parser.parse_args(sys.argv[2:])
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if (args.model is not None or args.base_url is not None) and args.provider is None:
        parser.error("--model and --base-url require --provider")
    if args.providers:
        print(catalog())
        return
    if args.mcp:
        if args.file or args.ask is not None or (launcher and (args.demo or args.menu)):
            parser.error("--mcp accepts only a demo or an existing --workspace or --state")
        from .operations import ops_server

        with ExitStack() as stack:
            root = args.state
            if root is None:
                root = Path(stack.enter_context(TemporaryDirectory())) / "chat"
                with closing(Ledger(root, writer=True)) as db:
                    sample(db)
            try:
                with closing(Ledger(root)) as reader:
                    reader.head()
            except (OSError, ValueError, sqlite3.Error):
                raise SystemExit("Check the operations workspace and its permissions.") from None
            ops_server(root, fictional=args.state is None).run("stdio")
        return
    if launcher and args.demo:
        demo()
        return
    if launcher and args.menu:
        if not interactive:
            parser.error("--menu needs an interactive terminal")
        try:
            menu()
        except (EOFError, KeyboardInterrupt):
            print("\nExited.")
        return
    if launcher and not interactive and len(sys.argv) == 2:
        demo()
        return
    if args.ask and args.ask.lower().strip().split(" ")[0] == "/discuss":
        parser.error("Use /discuss in an interactive session.")
    if not interactive and args.ask is None:
        parser.error('Use --ask "What happened?" for a noninteractive run.')
    try:
        with ExitStack() as stack:
            db, scope, notice = open_source(stack, args.state, args.file)
            if notice:
                print(notice)
            model = None
            provider, model_id = args.provider, args.model
            if args.openai is not None:
                provider, model_id = "openai", args.openai
            elif args.ollama is not None:
                provider, model_id = "ollama", args.ollama
            elif not args.offline and provider is None and os.getenv("UMBRA_OLLAMA_MODEL"):
                provider, model_id = "ollama", os.environ["UMBRA_OLLAMA_MODEL"]
            if provider is not None:
                try:
                    model = configure(
                        provider,
                        model_id,
                        args.base_url,
                        interactive=interactive and args.ask is None,
                    )
                except ModelError as exc:
                    if args.ask is not None:
                        raise
                    print(f"{exc} Starting in built-in mode.")
            chat = Conversation(db, scope, model)
            if args.ask is not None:
                print(clean(chat.reply(args.ask)))
            else:
                interact(chat)
    except (EOFError, KeyboardInterrupt):
        print("\nExited.")
    except (LookupError, ModelError) as exc:
        raise SystemExit(
            str(exc) if type(exc) in (LookupError, ModelError) else "Invalid selection."
        ) from None
    except (OSError, ValueError, TypeError, sqlite3.Error, OverflowError):
        raise SystemExit(
            "Cannot read this input. Check permissions and source format. Run chat without a source for fictional data."
        ) from None
