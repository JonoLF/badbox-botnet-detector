.PHONY: check fix format test indicators release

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

INDICATORS_URL := https://raw.githubusercontent.com/synthient/public-research/37354c9eb5347b92137aa969842ea827007002b1/2026/11/Videostrong/README.md
INDICATORS_SHA256 := d91c705a3c001784abf57effbd040d471f2ea5b0c29d48b780b5826bc0d6786e
INDICATORS_FILE := src/badbox_botnet_detector/data/synthient_readme.md

indicators:
	@set -eu; \
	mkdir -p "$(dir $(INDICATORS_FILE))"; \
	temporary=$$(mktemp "$(INDICATORS_FILE).XXXXXX"); \
	trap 'rm -f "$$temporary"' EXIT; \
	curl --fail --silent --show-error --max-time 60 "$(INDICATORS_URL)" > "$$temporary"; \
	printf '%s  %s\n' "$(INDICATORS_SHA256)" "$$temporary" | sha256sum --check -; \
	mv -T "$$temporary" "$(INDICATORS_FILE)"

release:
	./scripts/release.sh
