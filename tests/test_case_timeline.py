"""Local regression checks for consistent selected-case timelines."""

import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from umbracheck_ai.ledger import Ledger


class CaseTimelineTests(unittest.TestCase):
    def test_selected_finding_is_retained_in_batched_events(self) -> None:
        with TemporaryDirectory() as directory, closing(
            Ledger(Path(directory) / "ops", writer=True)
        ) as ledger:
            for index in range(40):
                row = {
                    "event_type": "alert",
                    "timestamp": "2025-01-01T00:00:00+00:00",
                    "src_ip": "192.0.2.19",
                    "dest_ip": "198.51.100.8",
                    "dest_port": 443,
                    "proto": "TCP",
                    "alert": {"signature_id": index + 1},
                }
                self.assertEqual(ledger.ingest(json.dumps(row).encode())["result"], "stored")
            case = ledger.case(40)
            sequence = [item["seq"] for item in case["timeline"]]
            self.assertEqual(len(sequence), 32)
            self.assertIn(case["finding"]["seq"], sequence)
            self.assertEqual(sequence, sorted(sequence))
