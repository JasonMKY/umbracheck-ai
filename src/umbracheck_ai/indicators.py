"""Offline exact-match intelligence. Only validated metadata leaves this index."""

import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .telemetry import Observation, alias, lines, parse

CATEGORIES = ("malware", "phishing", "botnet", "abuse")


@dataclass(frozen=True)
class Indicator:
    reference: int
    category: str
    expires: float


class Indicators:
    def __init__(self, path: Path, key: bytes):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4_194_304:
            raise ValueError("invalid feed")
        self.index: dict[str, Indicator] = {}
        references: set[int] = set()
        with path.open("rb") as source:
            for line in lines(source):
                row = parse(line)
                if set(row) != {"ip", "reference", "category", "expires"}:
                    raise ValueError("unexpected fields")
                peer = alias(key, row["ip"])
                ref = row["reference"]
                expiry = datetime.fromisoformat(row["expires"])
                if (
                    peer in self.index
                    or type(ref) is not int
                    or not 0 < ref < 2**32
                    or ref in references
                    or len(references) >= 10_000
                    or row["category"] not in CATEGORIES
                    or expiry.tzinfo is None
                ):
                    raise ValueError("invalid indicator")
                references.add(ref)
                self.index[peer] = Indicator(ref, row["category"], expiry.timestamp())
        if not self.index:
            raise ValueError("empty feed")

    def match(self, event: Observation) -> dict[str, Any]:
        item = self.index.get(event.peer)
        if event.source == "watch" or not item or item.expires <= max(event.ts, time.time()):
            return {}
        return asdict(item)
