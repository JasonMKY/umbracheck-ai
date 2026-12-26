"""Filesystem-only tests: no model, network, or live evidence required."""

import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from umbracheck_ai.private_output import private_output


class PrivateOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.output = self.root / "report.md"

    def test_complete_output(self) -> None:
        with private_output(self.output) as out:
            out.write("Fictional incident · reviewed\n")
            self.assertFalse(self.output.exists())
        self.assertEqual(self.output.read_text(encoding="utf-8"), "Fictional incident · reviewed\n")
        self.assertEqual(list(self.root.iterdir()), [self.output])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_permissions(self) -> None:
        with private_output(self.output) as out:
            out.write("Fictional evidence")
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode) & 0o077, 0)

    def test_existing_output_preserved(self) -> None:
        self.output.write_text("existing", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            with private_output(self.output):
                self.fail("existing file was accepted")
        self.assertEqual(self.output.read_text(encoding="utf-8"), "existing")
        self.assertEqual(list(self.root.iterdir()), [self.output])

    def test_write_failure_and_interrupt_leave_no_output(self) -> None:
        for failure in (OSError("write failed"), KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__):
                with self.assertRaises(type(failure)):
                    with private_output(self.output) as out:
                        out.write("partial fictional evidence")
                        raise failure
                self.assertEqual(list(self.root.iterdir()), [])

    def test_publish_failure_leaves_no_output(self) -> None:
        with patch("umbracheck_ai.private_output.os.link", side_effect=OSError("not supported")):
            with self.assertRaises(OSError):
                with private_output(self.output) as out:
                    out.write("complete fictional evidence")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_concurrent_destination_preserved(self) -> None:
        with self.assertRaises(FileExistsError):
            with private_output(self.output) as out:
                out.write("new")
                self.output.write_text("other writer", encoding="utf-8")
        self.assertEqual(self.output.read_text(encoding="utf-8"), "other writer")
        self.assertEqual(list(self.root.iterdir()), [self.output])
