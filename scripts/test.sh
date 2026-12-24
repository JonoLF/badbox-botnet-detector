#!/usr/bin/env bash
set -euo pipefail

uv run pytest
bats --jobs 8 tests/bash
