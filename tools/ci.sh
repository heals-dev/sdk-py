#!/usr/bin/env bash
# The checks CI runs: locked install, format, lint, strict types, tests with a
# 90% coverage floor, and known vulnerabilities in every installed package.
set -euo pipefail
cd "$(dirname "$0")/.."
# Dependencies: uv.lock matches pyproject.toml, and installs exactly what it pins.
uv lock --check
uv sync --locked --all-groups
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest --cov --cov-report=term-missing
uv run pip-audit --skip-editable --progress-spinner off
