setup() {
    cp "$BATS_TEST_DIRNAME/../../Makefile" "$BATS_TEST_TMPDIR/"
    cp -a "$BATS_TEST_DIRNAME/../../scripts" "$BATS_TEST_TMPDIR/"
    cd "$BATS_TEST_TMPDIR" || return 1
    mkdir bin
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    export COMMAND_LOG="$BATS_TEST_TMPDIR/commands.log"
    export FAILING_COMMAND=
    cat > bin/command-stub <<'STUB'
#!/usr/bin/env bash
command_line="${0##*/} $*"
printf '%s\n' "$command_line" >> "$COMMAND_LOG"
[[ "$command_line" != "$FAILING_COMMAND" ]]
STUB
    chmod +x bin/command-stub
    ln -s command-stub bin/uv
    ln -s command-stub bin/shellcheck
    ln -s command-stub bin/bats
}

@test "check runs the linters and the format check" {
    scripts=(scripts/*.sh)
    run make check
    [ "$status" -eq 0 ]
    [ "$(cat "$COMMAND_LOG")" = "$(printf '%s\n' \
        'uv run ruff check' 'uv run ruff format --check' 'uv run ty check' "shellcheck ${scripts[*]}")" ]
}

@test "check stops when a command fails" {
    export FAILING_COMMAND='uv run ruff format --check'
    run make check
    [ "$status" -ne 0 ]
    [ "$(tail -n 1 "$COMMAND_LOG")" = "$FAILING_COMMAND" ]
}

@test "fix runs Ruff with automatic fixes" {
    run make fix
    [ "$status" -eq 0 ]
    [ "$(cat "$COMMAND_LOG")" = 'uv run ruff check --fix' ]
}

@test "format runs the Ruff formatter" {
    run make format
    [ "$status" -eq 0 ]
    [ "$(cat "$COMMAND_LOG")" = 'uv run ruff format' ]
}

@test "test runs the Python and Bash suites" {
    run make test
    [ "$status" -eq 0 ]
    [ "$(cat "$COMMAND_LOG")" = $'uv run pytest\nbats --jobs 8 tests/bash' ]
}

@test "test stops when the Python suite fails" {
    export FAILING_COMMAND='uv run pytest'
    run make test
    [ "$status" -ne 0 ]
    [ "$(cat "$COMMAND_LOG")" = "$FAILING_COMMAND" ]
}
