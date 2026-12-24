setup() {
    cp "$BATS_TEST_DIRNAME/../../Makefile" "$BATS_TEST_TMPDIR/"
    mkdir "$BATS_TEST_TMPDIR/scripts"
    cp "$BATS_TEST_DIRNAME/../../scripts/indicators.sh" "$BATS_TEST_TMPDIR/scripts/"
    cd "$BATS_TEST_TMPDIR" || return 1
    export PATH="$BATS_TEST_TMPDIR:$PATH"
    cat > curl <<'STUB'
#!/bin/sh
printf 'test data'
exit "$DOWNLOAD_STATUS"
STUB
    chmod +x curl
    export DOWNLOAD_STATUS=0
    destination=src/badbox_botnet_detector/data/synthient_readme.md
    checksum=$(printf 'test data' | sha256sum | cut -d ' ' -f 1)
}

@test "indicators installs the verified download in a fresh checkout" {
    run make indicators INDICATORS_SHA256="$checksum"
    [ "$status" -eq 0 ]
    [ "$(cat "$destination")" = "test data" ]
    [ "$(find src -type f | wc -l)" -eq 1 ]
}

@test "indicators preserves the previous file on a checksum mismatch" {
    mkdir -p "$(dirname "$destination")"
    printf 'previous' > "$destination"
    run make indicators
    [ "$status" -ne 0 ]
    [ "$(cat "$destination")" = "previous" ]
    [ "$(find src -type f | wc -l)" -eq 1 ]
}

@test "indicators discards partial output when the download fails" {
    export DOWNLOAD_STATUS=22
    run make indicators INDICATORS_SHA256="$checksum"
    [ "$status" -ne 0 ]
    [ -z "$(find src -type f)" ]
}
