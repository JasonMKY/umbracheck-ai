"""Check the documents and workflow surface shipped with the public repository."""

import asyncio
import json
import re
from pathlib import Path

from mcp import Client

from umbracheck_ai.detection import CAT
from umbracheck_ai.server import Lab
from umbracheck_ai.service import Service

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
    folder = ROOT / "src/umbracheck_ai/data/licenses"
    assert "The MITRE Corporation" in (folder / "MITRE.txt").read_text(encoding="utf-8")
    assert "Creative Commons" in (folder / "KEV.txt").read_text(encoding="utf-8")
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").strip().startswith("Apache License")


def test_package_and_server_identity():
    import tomllib
    from importlib import metadata

    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert config["project"]["name"] == "umbracheck-ai"
    entry = next(
        item
        for item in metadata.distribution("umbracheck-ai").entry_points
        if item.group == "console_scripts" and item.name == "umbracheck-ai"
    )
    assert entry.value == "umbracheck_ai.cli:main"
    assert callable(entry.load())

    async def check():
        async with Client(Lab(Service())) as client:
            assert client.server_info.name == "UmbraCheck AI"
            resources = (await client.list_resources()).resources
            assert len(resources) == 6
            assert all(str(r.uri).startswith("umbracheck-ai://lab/") for r in resources)

    asyncio.run(check())


def test_docker_python_matches_package_support():
    import tomllib

    from packaging.specifiers import SpecifierSet

    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    supported = SpecifierSet(config["project"]["requires-python"])
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    version = re.search(r"(?m)^FROM python:(\d+\.\d+\.\d+)-", dockerfile)
    assert version is not None, "Pin a concrete Python version in Dockerfile"
    assert version.group(1) in supported
