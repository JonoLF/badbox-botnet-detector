setup() {
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL=file
    export RELEASE_REMOTE="$BATS_TEST_TMPDIR/remote.git"
    export RELEASE_LOG="$BATS_TEST_TMPDIR/release.log"
    export TAG=
    git init -q --bare "$RELEASE_REMOTE"
    git init -q "$BATS_TEST_TMPDIR/checkout"
    cd "$BATS_TEST_TMPDIR/checkout" || return 1
    git config user.name 'Release test'
    git config user.email 'release@example.invalid'
    git remote add origin "$RELEASE_REMOTE"

    printf '%s\n' 'Tagged content' > source.txt
    git add source.txt
    git commit -qm 'Add sample source'
    printf '%s\n' 'Working tree content' > source.txt

    cp "$BATS_TEST_DIRNAME/../../Makefile" .
    mkdir scripts bin
    cp "$BATS_TEST_DIRNAME/../../scripts/release.sh" scripts/
    export PATH="$BATS_TEST_TMPDIR/checkout/bin:$PATH"
    cat > bin/gh <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${8:-}" >> "$RELEASE_LOG"
[[ "$#" == 10 && "$1 $2 $3" == 'release create --repo' && "$4" == "$RELEASE_REMOTE" ]]
[[ "$5 $6 $7" == '--verify-tag --generate-notes --' ]]
tag="$8"
reference="refs/tags/$tag"
[[ "$(git --git-dir="$RELEASE_REMOTE" rev-parse "$reference")" == "$(git rev-parse "$reference")" ]]
archive_name="badbox-botnet-detector-$tag"
[[ "${9##*/}" == "$archive_name.zip" && "${10##*/}" == "$archive_name.tar.gz" ]]
git archive --format=zip --prefix="$archive_name/" "$reference" | cmp - "$9"
git archive --format=tar.gz --prefix="$archive_name/" "$reference" | cmp - "${10}"
STUB
    chmod +x bin/gh
}

@test "release publishes the most recent tag with both archives by default" {
    GIT_COMMITTER_DATE=2020-01-01T00:00:00Z git tag -am 'Older tag' v9.0.0
    GIT_COMMITTER_DATE=2020-02-01T00:00:00Z git tag -am 'Newer tag' v0.1.0
    run make release
    [ "$status" -eq 0 ]
    [ "$(cat "$RELEASE_LOG")" = v0.1.0 ]
    [ "$(git --git-dir="$RELEASE_REMOTE" for-each-ref --format='%(refname)')" = refs/tags/v0.1.0 ]
}

@test "release accepts an explicit tag" {
    GIT_COMMITTER_DATE=2020-01-01T00:00:00Z git tag -am 'Older tag' v0.1.0
    GIT_COMMITTER_DATE=2020-02-01T00:00:00Z git tag -am 'Newer tag' v0.2.0
    run make release TAG=v0.1.0
    [ "$status" -eq 0 ]
    [ "$(cat "$RELEASE_LOG")" = v0.1.0 ]
}

@test "release rejects a missing tag before pushing" {
    run make release TAG=missing
    [ "$status" -ne 0 ]
    [[ "$output" == *'No local Git tag named missing.'* ]]
    [ ! -e "$RELEASE_LOG" ]
    [ -z "$(git --git-dir="$RELEASE_REMOTE" for-each-ref)" ]
}

@test "release stops when the tag push fails" {
    git tag v0.1.0
    git remote set-url origin "$BATS_TEST_TMPDIR/missing.git"
    run make release TAG=v0.1.0
    [ "$status" -ne 0 ]
    [ ! -e "$RELEASE_LOG" ]
}
