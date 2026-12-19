"""Guided console. No persistent state, credentials or live actions."""

import argparse
import json
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from .investigation import investigate, markdown
from .ledger import Ledger
from .telemetry import LIMIT, audit, lines

BANNER = """██╗ ██╗███╗ ███╗████╗ ████╗   ███╗  ████╗██╗██╗█████╗ ████╗██╗ ██╗   ███╗ ██╗
██║ ██║████████║██╔██╗██╔██╗ ██╔██╗██╔══╝██║██║██╔══╝██╔══╝██║██╔╝  ██╔██╗██║
██║ ██║██╔██╔██║████╔╝████╔╝ █████║██║   █████║████╗ ██║   ████╔╝   █████║██║
██║ ██║██║╚═╝██║██╔██╗██╔██╗ ██╔██║██║   ██╔██║██╔═╝ ██║   ██╔██╗   ██╔██║██║
╚████╔╝██║   ██║████╔╝██║ ██╗██║██║╚████╗██║██║█████╗╚████╗██║ ██╗  ██║██║██║
 ╚═══╝ ╚═╝   ╚═╝╚═══╝ ╚═╝ ╚═╝╚═╝╚═╝ ╚═══╝╚═╝╚═╝╚════╝ ╚═══╝╚═╝ ╚═╝  ╚═╝╚═╝╚═╝"""


def sample(db: Ledger) -> str:
    for n, event in enumerate(["failure"] * 5 + ["success", "grant"]):
        result = db.ingest(
            json.dumps(
                {
                    "ts": 1735732800 + n,
                    "source": "idp",
                    "peer": "192.0.2.7",
                    "asset": "198.51.100.9",
                    "event": event,
                }
            ).encode()
        )
        if result["result"] != "stored":
            raise RuntimeError("sample ingestion failed")
    case = investigate(db, 7)
    if not case["paths"] or case["paths"][0]["evidence"] != [5, 6, 7]:
        raise RuntimeError("could not reproduce sample sequence")
    return markdown(case)


def demo() -> None:
    with TemporaryDirectory() as folder, closing(Ledger(Path(folder) / "demo", writer=True)) as db:
        print("## UmbraCheck AI · guided demo\n")
        print("Seven fictional events. No live monitoring or blocking.\n")
        print("Five failed sign-ins were followed by a successful sign-in and a privilege grant.")
        print("Check whether the account owner expected both the login and the new permissions.\n")
        print(sample(db))
    print("\nDemo complete. The temporary workspace has been removed.")


def review(path: Path, config: bool) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("choose a regular file")
    with path.open("rb") as source:
        if config:
            checks = audit(source.read(LIMIT + 1))
            print(f"Reviewed {len(checks)} MCP entries. No server commands were run.")
            for server in checks:
                flags = ", ".join(s.replace("-", " ") for s in server["checks"])
                print(f"  Server {server['ordinal']}  {flags or 'No static flags'}")
            return
        counts: Counter[str] = Counter()
        with (
            TemporaryDirectory() as folder,
            closing(Ledger(Path(folder) / "review", writer=True)) as db,
        ):
            for line in lines(source):
                counts[db.ingest(line)["result"]] += 1
            print(
                f"Stored {counts['stored']} · Skipped {counts['ignored']} · Invalid {counts['invalid']} · Repeats {counts['duplicate']}"
            )
            recent = db.hunt(minimum=1, limit=5)
            if not recent:
                print("No findings in accepted rows. Check sensor coverage and skipped rows.")
                return
            print("Recent findings")
            for item in recent:
                print(f"  #{item['seq']}  " + ", ".join(item["rules"]))
            print(markdown(investigate(db, recent[0]["seq"])))


def menu() -> None:
    while True:
        print("\n  1  Try the fictional incident")
        print("  2  Review an approved JSON lines file")
        print("  3  Check an MCP configuration file")
        print("  4  See monitoring commands")
        print("  0  Exit\n")
        choice = input("Choose an option [1]  ").strip() or "1"
        if choice == "0":
            return
        if choice == "1":
            demo()
        elif choice in ("2", "3"):
            print("Temporary local review. Files stay on this computer. Use approved inputs only.")
            path = input("Enter a file path, or press Enter to go back  ").strip().strip('"')
            if path:
                try:
                    review(Path(path).expanduser(), choice == "3")
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    print("Cannot review this file. Check the path, permissions and JSON format.")
        elif choice == "4":
            print("Run these separately in the project folder with authorized inputs.")
            print("  uv run --frozen umbracheck-ai ops endpoint")
            print(
                "  uv run --frozen umbracheck-ai ops monitor --investigate --file approved.ndjson"
            )
            print("  uv run --frozen umbracheck-ai ops report")
            print("Monitoring saves a private workspace. Stop a live watch with Ctrl+C.")
        else:
            print("Choose a number from 0 through 4.")


def start() -> None:
    import shutil

    parser = argparse.ArgumentParser(prog="umbracheck-ai start", description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Run the sample and exit")
    args = parser.parse_args(sys.argv[2:])
    if args.demo or not (sys.stdin.isatty() and sys.stdout.isatty()):
        demo()
        return
    if (
        shutil.get_terminal_size().columns > max(map(len, BANNER.splitlines()))
        and sys.stdout.encoding.lower() == "utf-8"
    ):
        print(BANNER)
    print("UmbraCheck AI  /  Local threat hunting and incident review")
    try:
        menu()
    except (EOFError, KeyboardInterrupt):
        print("\nExited.")
