#!/usr/bin/env bash
set -euo pipefail

default_url='https://raw.githubusercontent.com/synthient/public-research'
default_url+='/37354c9eb5347b92137aa969842ea827007002b1/2026/11/Videostrong/README.md'
source_url="${INDICATORS_URL-${default_url}}"
expected_checksum="${INDICATORS_SHA256-d91c705a3c001784abf57effbd040d471f2ea5b0c29d48b780b5826bc0d6786e}"
destination="${INDICATORS_FILE-src/badbox_botnet_detector/data/synthient_readme.md}"

mkdir -p -- "$(dirname -- "$destination")"
temporary_file=$(mktemp -- "$destination.XXXXXX")
trap 'rm -f -- "$temporary_file"' EXIT
curl --fail --silent --show-error --max-time 60 -- "$source_url" > "$temporary_file"
printf '%s  %s\n' "$expected_checksum" "$temporary_file" | sha256sum --check -
mv -T -- "$temporary_file" "$destination"
