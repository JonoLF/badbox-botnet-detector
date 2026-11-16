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
	uv run pytest
	bats --jobs 8 tests/bash
