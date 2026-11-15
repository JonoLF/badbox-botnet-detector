.PHONY: check fix format test

check:
	uv run ruff check
	uv run ruff format --check
	uv run ty check
	shellcheck scripts/*.sh

fix:
	uv run ruff check --fix

format:
	uv run ruff format

test:
	uv run python -m unittest discover --start-directory tests --top-level-directory .
	bats tests/bash
