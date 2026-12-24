#!/usr/bin/env bash
set -euo pipefail

tag="${TAG:-}"
if [[ -z "$tag" ]]; then
    tag=$(git for-each-ref --count=1 --sort=-creatordate --format='%(refname:lstrip=2)' refs/tags)
fi
if [[ -z "$tag" ]]; then
    printf '%s\n' 'No local Git tags. Create a tag before you run make release.' >&2
    exit 1
fi

reference="refs/tags/$tag"
if ! tag_object=$(git show-ref --verify --hash "$reference"); then
    printf 'No local Git tag named %s.\n' "$tag" >&2
    exit 1
fi
if ! command -v gh >/dev/null; then
    printf '%s\n' 'Install the GitHub CLI (gh) before you run make release.' >&2
    exit 1
fi

repository=$(git remote get-url --push origin)
archive_name="badbox-botnet-detector-$(printf '%s' "$tag" | LC_ALL=C tr -c '[:alnum:]._-' '-')"
temporary_directory=$(mktemp -d)
trap 'rm -rf -- "$temporary_directory"' EXIT
zip_archive="$temporary_directory/$archive_name.zip"
tar_archive="$temporary_directory/$archive_name.tar.gz"
git archive --format=zip --prefix="$archive_name/" --output="$zip_archive" "$tag_object"
git archive --format=tar.gz --prefix="$archive_name/" --output="$tar_archive" "$tag_object"
git push --no-follow-tags origin "$tag_object:$reference"
gh release create --repo "$repository" --verify-tag --generate-notes -- "$tag" "$zip_archive" "$tar_archive"
