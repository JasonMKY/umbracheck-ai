"""Check the documents and workflow surface shipped with the public repository."""

import asyncio
import json
import re
from pathlib import Path

from mcp import Client

from containcheck.detection import CAT
from containcheck.server import Lab
from containcheck.service import Service

ROOT = Path(__file__).parents[1]


def test_checked_in_schemas_match_mcp_discovery():
    async def run():
        async with Client(Lab(Service())) as client:
            return [
                t.model_dump(mode="json", by_alias=True, exclude_none=True)
                for t in (await client.list_tools()).tools
            ]

    expected = json.loads((ROOT / "docs/schemas.json").read_text(encoding="utf-8"))
    actual = asyncio.run(run())
    assert len(actual) == 21
    assert actual == expected


def test_markdown_and_catalog_links():
    for file in [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")]:
        content = file.read_text(encoding="utf-8")
        for link in re.findall(r"\]\(([^)]+)\)", content):
            if link.startswith(("https://", "http://", "#")):
                continue
            path = (file.parent / link.split("#", 1)[0]).resolve()
            assert path.is_relative_to(ROOT) and path.is_file(), (file, link)
    assert set(CAT) == {p.stem for p in (ROOT / "docs/detectors").glob("*.md")}


def test_reference_notices_present():
    folder = ROOT / "src/containcheck/data/licenses"
    assert "The MITRE Corporation" in (folder / "MITRE.txt").read_text(encoding="utf-8")
    assert "Creative Commons" in (folder / "KEV.txt").read_text(encoding="utf-8")
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").strip().startswith("Apache License")
