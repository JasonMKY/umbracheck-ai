"""Conversational terminal with an explicit boundary between local evidence and model chat."""

import argparse
import os
import shutil
import sqlite3
import sys
from collections import Counter, deque
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from .advisor import Advisor, evidence, route
from .chat_model import MAX_QUESTION, Assistant, ModelError, clean, installed
from .ledger import Ledger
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

  /connect  Select an installed Ollama model on this computer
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
    "type /connect to select an installed Ollama model or start chat with --openai MODEL. "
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
        return f"{self.model.provider} / {self.model.model} · General messages go to this provider"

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


def connect(chat: Conversation) -> str:
    try:
        choices = installed()[:20]
        print("Select a trusted Ollama model. General messages will go to its server.")
        for n, name in enumerate(choices, 1):
            print(f"  {n}  {name}")
        value = input("Number, or Enter to cancel  ").strip()
        if (
            not value.isascii()
            or not value.isdecimal()
            or len(value) > 2
            or not 1 <= int(value) <= len(choices)
        ):
            return "No changes made."
        return chat.switch(Assistant("ollama", choices[int(value) - 1]))
    except ModelError as exc:
        return str(exc)


def interact(chat: Conversation) -> None:
    if (
        shutil.get_terminal_size().columns > max(map(len, BANNER.splitlines()))
        and sys.stdout.encoding.lower() == "utf-8"
    ):
        print(BANNER)
    print(f"\nUmbraCheck AI  /  {chat.scope}\n{chat.mode()}")
    print("I can review alerts, explain a timeline or draft a report.")
    if not chat.model:
        print("For everyday AI chat, type /connect to choose an installed Ollama model.")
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
        if text.lower() == "/connect":
            chat.end_discussion()
            answer = connect(chat)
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
        parser.add_argument(
            "--demo", action="store_true", help="Run the original fictional walkthrough and exit"
        )
        parser.add_argument(
            "--menu", action="store_true", help="Open the file review and configuration menu"
        )
    args = parser.parse_args(sys.argv[2:])
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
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
        menu()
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
            if args.openai:
                model = Assistant("openai", args.openai, key=os.environ.get("OPENAI_API_KEY", ""))
            elif not args.offline and (name := args.ollama or os.environ.get("UMBRA_OLLAMA_MODEL")):
                try:
                    model = Assistant("ollama", name)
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
