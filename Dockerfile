FROM ghcr.io/astral-sh/uv:0.13.15 AS uvbin
FROM python:3.12.16-slim
COPY --from=uvbin /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --no-cache && useradd --create-home --uid 10001 analyst
USER 10001
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/app/.venv/bin/umbracheck-ai"]
CMD ["serve"]
