# Contributing

Start with a proposal, a benign counterexample and a small fictional fixture. Run `uv sync --frozen`, `uv run --frozen ruff check src tests evals examples`, `uv run mypy --strict src`, `uv run pytest --cov=umbracheck_ai --cov-fail-under=85` and `uv run python evals/replay.py`. Update the schemas and catalog when relevant. Reject changes that turn data into permissions.

Use `git commit -s` to sign off under [Developer Certificate of Origin 1.1](https://developercertificate.org/). Contribute only code and data you have authority to license. Do not upload logs, screenshots of private systems, customer identifiers or secrets. Disclose safety problems privately.
