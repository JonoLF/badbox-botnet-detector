#!/usr/bin/env bats
# Tests for scripts/quarantine_network.sh. The real nmcli, iptables, ip6tables, conntrack, ss, dnsmasq, sleep and rm are
# never run:
# setup puts logging stubs first on PATH, and checks that it worked before any test body runs. Teardown puts the
# original PATH back, because bats removes its own files with rm after teardown, in the same shell.
#
# The script opens files that no stub can intercept (the lock file, the pid file and the interface directory in /sys),
# so the tests source a copy of the script whose /run/ and /sys/class/net/ paths point into the test directory. Setup
# refuses to run when a real path of those survives the rewrite. The real flock runs, but only on the lock file in the
# test directory.
#
# Hang protection: a background process that keeps the stdout pipe of "run" or descriptor 3 of bats open blocks the
# test for ever, so every background process that a test starts closes both ("> /dev/null 2>&1 3>&-"), and bats ends a
# test after BATS_TEST_TIMEOUT seconds. Teardown kills every process that a test recorded or that runs the test copy of
# the script, by process id.
#
# Stub control, all through files in ${STUB_STATE}:
#   <tool>.fail_pattern  a glob; a call whose arguments match it prints an error and exits
#   <tool>.fail_status   the exit status of that failure, 1 when the file is missing
#   <tool>.hold_pattern  a glob; a call whose arguments match it writes its process id to <tool>.process_id and
#                        blocks until a line is written to hold.fifo (a kill ends it at once)
#   <tool>.exit_status   the exit status of every call that is not forced to fail
#   <tool>.ignore_term   when the file exists, the call ignores TERM (only KILL ends it)
#   conntrack.no_match_status  when the file exists, a call that is not forced to fail answers as the real tool does
#                        when no entry matched: "0 flow entries have been deleted" on standard error and this exit status
#                        (the real tool may use 0 or 1, and the script must accept both)
#   conntrack.vanished_entry_calls  the number of the next calls that fail as the real tool does when an entry
#                        disappears between its dump and its destroy: status 1 and "such conntrack doesn't exist"
#   dnsmasq.delay_pid_file  when the file exists, dnsmasq blocks like a hold before it writes its pid file
#   device_states        one line per nmcli device state poll, the last line repeats
# The stubs keep a little state so that the script can look up what it created: the profile (nmcli) and the rules
# of each address family (iptables, ip6tables). A conntrack or ss call saves the rules of both families as they were at
# that moment, in <tool>.rules_at_line_<number of the call in the log>.<family tool>. The ss stub exits with 0 and
# prints only the header line (without -H), as the real ss does when no socket matched; it never closes anything.
# ss.remaining_listing_calls  the number of the next listing calls (without -K) that still show a socket, as when the
#                        close did not work; the real ss -K exits with 0 whether or not a socket closed.
# The iptables stub fails as the real one does. The dnsmasq stub is called dnsmasq in /proc and writes its own process
# id to the file of its --pid-file option, as the real one does.
# "sleep 0.1" (the poll of the script) really waits 0.1 seconds and is not logged.
#
# The monitor loop checks the firewall every MONITOR_TURNS_PER_FIREWALL_CHECK turns of 0.1 seconds, which would make
# every test of a restore wait 3 seconds. The test copy of the script therefore checks every 3 turns, and a test of the
# real value reads the original file. Standard input of main is /dev/null unless a test sets MAIN_STANDARD_INPUT, and
# the tests of --stop-when-input-closes hold the write end of a fifo on descriptor 7 (closed again for main itself).

# Read by bats before the test starts, so it is set here and not in setup.
BATS_TEST_TIMEOUT=60
SCRIPT_PATH="${BATS_TEST_DIRNAME}/../../scripts/quarantine_network.sh"
ACTIVE_MESSAGE="Quarantine is active. The address of the box is in the DHCPACK line. Press Ctrl-C to stop."
USAGE_ERROR="error: usage: quarantine_network.sh --interface NAME [--stop-when-input-closes]"
RESTORED_WARNING="warning: firewall rules were missing and were restored"
# The permanent rules. The chain BOX_QUARANTINE decides about what the box sends, BOX_QUARANTINE_OUTPUT about what the
# computer sends to the box. Both decide by the direction of the connection in the tracking table.
INPUT_ESTABLISHED_TAIL="-p tcp --sport 5555 -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT"
INPUT_DHCP_TAIL="-p udp --dport 67 -j ACCEPT"
OUTPUT_DHCP_TAIL="-p udp --sport 67 --dport 68 -j ACCEPT"
OUTPUT_NEW_TAIL="-p tcp --dport 5555 --syn -m conntrack --ctstate NEW -j ACCEPT"
OUTPUT_ESTABLISHED_TAIL="-p tcp --dport 5555 -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j ACCEPT"
UNPLUG_MESSAGE='Unplug the box, then run "nmcli device connect eno1" to use the port normally again.'

setup() {
    STUB_BIN="${BATS_TEST_TMPDIR}/bin"
    export STUB_LOG="${BATS_TEST_TMPDIR}/calls.log"
    export STUB_STATE="${BATS_TEST_TMPDIR}/state"
    mkdir -p "${STUB_BIN}" "${STUB_STATE}"
    mkfifo "${STUB_STATE}/hold.fifo" "${STUB_STATE}/pause.fifo"
    : > "${STUB_LOG}"

    cat > "${STUB_BIN}/nmcli" <<'STUB'
#!/usr/bin/env bash
name="${0##*/}"
if [[ "${name} $*" == "sleep 0.1" ]]; then
    read -r -t 0.1 <> "${STUB_STATE}/pause.fifo" || true
    exit 0
fi
# The wait option of the script is recorded apart and removed, so that the call log and the rules stay as they were.
if [[ "${name}" == iptables || "${name}" == ip6tables ]]; then
    if [[ "${1:-}" == -w && "${2:-}" == 5 ]]; then
        echo "${name} with" >> "${STUB_STATE}/lock_wait.log"
        shift 2
    else
        echo "${name} without $*" >> "${STUB_STATE}/lock_wait.log"
    fi
fi
echo "${name} $*" >> "${STUB_LOG}"
printf '%s\n' "$@" > "${STUB_STATE}/${name}.arguments"

# The clean-up must stop the background tools before it removes anything.
case "${name} $*" in
    "nmcli device disconnect"* | "nmcli connection delete"* | "iptables -D"* | "ip6tables -D"* | "rm -f"*)
        process_id_file="${STUB_STATE}/dnsmasq.process_id"
        # A zombie has ended, and an orphan stays one until its adoptive parent collects it.
        if [[ -e "${process_id_file}" ]] && kill -0 "$(<"${process_id_file}")" 2>/dev/null \
            && ! grep -q '^State:[[:space:]]*Z' "/proc/$(<"${process_id_file}")/status" 2>/dev/null; then
            echo "dnsmasq was still running during: ${name} $*" >> "${STUB_STATE}/violations"
        fi
        ;;
esac

fail_pattern_file="${STUB_STATE}/${name}.fail_pattern"
if [[ -f "${fail_pattern_file}" ]]; then
    fail_pattern="$(<"${fail_pattern_file}")"
    if [[ "$*" == ${fail_pattern} ]]; then
        echo "${name}: forced failure" >&2
        exit "$(<"${STUB_STATE}/${name}.fail_status")"
    fi
fi

if [[ "${name}" == dnsmasq ]]; then
    echo dnsmasq > "/proc/$$/comm"
    if [[ -e "${STUB_STATE}/dnsmasq.delay_pid_file" ]]; then
        echo "$$" > "${STUB_STATE}/dnsmasq.process_id"
        read -r <> "${STUB_STATE}/hold.fifo"
    fi
    for argument in "$@"; do
        if [[ "${argument}" == --pid-file=* ]]; then
            echo "$$" > "${argument#--pid-file=}"
        fi
    done
fi

if [[ -e "${STUB_STATE}/${name}.ignore_term" ]]; then
    trap '' TERM
fi

hold_pattern_file="${STUB_STATE}/${name}.hold_pattern"
if [[ -f "${hold_pattern_file}" ]]; then
    hold_pattern="$(<"${hold_pattern_file}")"
    if [[ "$*" == ${hold_pattern} ]]; then
        echo "$$" > "${STUB_STATE}/${name}.process_id"
        read -r <> "${STUB_STATE}/hold.fifo"
    fi
fi

if [[ -f "${STUB_STATE}/${name}.exit_status" ]]; then
    exit "$(<"${STUB_STATE}/${name}.exit_status")"
fi

refuse() {
    echo "${name}: $1" >&2
    exit 1
}

chain_exists() {
    [[ "$1" == INPUT || "$1" == FORWARD || "$1" == OUTPUT ]] && return 0
    local line
    for line in "${rules[@]}"; do
        [[ "${line}" == ":$1" ]] && return 0
    done
    return 1
}

require_known_target() {
    local previous_argument="" argument
    for argument in "$@"; do
        if [[ "${previous_argument}" == -j && "${argument}" != ACCEPT && "${argument}" != DROP ]]; then
            # The real tools exit with status 2 (PARAMETER_PROBLEM), not 1, for a jump to a chain that is missing.
            if ! chain_exists "${argument}"; then
                echo "${name}: Chain '${argument}' does not exist" >&2
                exit 2
            fi
        fi
        previous_argument="${argument}"
    done
}

save_rules() {
    if [[ "${#rules[@]}" -gt 0 ]]; then
        printf '%s\n' "${rules[@]}" > "${rules_file}"
    else
        : > "${rules_file}"
    fi
}

case "${name}" in
    ss)
        call_line="$(wc -l < "${STUB_LOG}")"
        if [[ "$*" != *-H* ]]; then
            echo "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process"
        fi
        remaining_file="${STUB_STATE}/ss.remaining_listing_calls"
        if [[ "$*" != *-K* && -f "${remaining_file}" ]] && [[ "$(<"${remaining_file}")" -gt 0 ]]; then
            echo $(($(<"${remaining_file}") - 1)) > "${remaining_file}"
            echo "tcp ESTAB 0 0 192.168.77.1:5555 192.168.77.50:41000"
        fi
        for family_tool in iptables ip6tables; do
            if [[ -e "${STUB_STATE}/${family_tool}.rules" ]]; then
                cp "${STUB_STATE}/${family_tool}.rules" "${STUB_STATE}/ss.rules_at_line_${call_line}.${family_tool}"
            else
                : > "${STUB_STATE}/ss.rules_at_line_${call_line}.${family_tool}"
            fi
        done
        ;;
    conntrack)
        call_line="$(wc -l < "${STUB_LOG}")"
        for family_tool in iptables ip6tables; do
            if [[ -e "${STUB_STATE}/${family_tool}.rules" ]]; then
                cp "${STUB_STATE}/${family_tool}.rules" \
                    "${STUB_STATE}/conntrack.rules_at_line_${call_line}.${family_tool}"
            else
                : > "${STUB_STATE}/conntrack.rules_at_line_${call_line}.${family_tool}"
            fi
        done
        vanished_file="${STUB_STATE}/conntrack.vanished_entry_calls"
        if [[ -f "${vanished_file}" ]] && [[ "$(<"${vanished_file}")" -gt 0 ]]; then
            echo $(($(<"${vanished_file}") - 1)) > "${vanished_file}"
            echo "conntrack v1.4.6 (conntrack-tools): Operation failed: such conntrack doesn't exist" >&2
            exit 1
        fi
        if [[ -f "${STUB_STATE}/conntrack.no_match_status" ]]; then
            echo "conntrack v1.4.6 (conntrack-tools): 0 flow entries have been deleted." >&2
            exit "$(<"${STUB_STATE}/conntrack.no_match_status")"
        fi
        echo "conntrack v1.4.6 (conntrack-tools): 3 flow entries have been deleted." >&2
        ;;
    nmcli)
        case "${1:-} ${2:-}" in
            "connection show") [[ -e "${STUB_STATE}/profile" ]] || exit 10 ;;
            "connection add") : > "${STUB_STATE}/profile" ;;
            "connection delete") [[ -e "${STUB_STATE}/profile" ]] || exit 10; unlink "${STUB_STATE}/profile" ;;
            "-g GENERAL.STATE")
                poll_count=0
                if [[ -f "${STUB_STATE}/poll_count" ]]; then
                    poll_count="$(<"${STUB_STATE}/poll_count")"
                fi
                echo $((poll_count + 1)) > "${STUB_STATE}/poll_count"
                states=("100 (connected)")
                if [[ -f "${STUB_STATE}/device_states" ]]; then
                    mapfile -t states < "${STUB_STATE}/device_states"
                fi
                last_index=$((${#states[@]} - 1))
                echo "${states[$((poll_count < last_index ? poll_count : last_index))]}"
                ;;
        esac
        ;;
    iptables | ip6tables)
        rules_file="${STUB_STATE}/${name}.rules"
        [[ -e "${rules_file}" ]] || : > "${rules_file}"
        mapfile -t rules < "${rules_file}"
        action="$1"
        shift
        case "${action}" in
            -N)
                chain_exists "$1" && refuse "chain $1 already exists"
                rules+=(":$1")
                save_rules
                ;;
            -A)
                chain="$1"
                shift
                chain_exists "${chain}" || refuse "no chain ${chain}"
                require_known_target "$@"
                rules+=("${chain} $*")
                save_rules
                ;;
            -I)
                chain="$1"
                shift
                position=1
                if [[ "${1:-}" =~ ^[0-9]+$ ]]; then
                    position="$1"
                    shift
                fi
                chain_exists "${chain}" || refuse "no chain ${chain}"
                require_known_target "$@"
                new_rules=()
                seen_in_chain=0
                inserted=false
                for line in "${rules[@]}"; do
                    if [[ "${line}" == "${chain} "* ]]; then
                        seen_in_chain=$((seen_in_chain + 1))
                        if [[ "${seen_in_chain}" -eq "${position}" ]]; then
                            new_rules+=("${chain} $*")
                            inserted=true
                        fi
                    fi
                    new_rules+=("${line}")
                done
                if [[ "${inserted}" == false ]]; then
                    new_rules+=("${chain} $*")
                fi
                rules=("${new_rules[@]}")
                save_rules
                ;;
            -C)
                chain_exists "$1" || refuse "no chain $1"
                require_known_target "$@"
                found=false
                for line in "${rules[@]}"; do
                    [[ "${line}" == "$*" ]] && found=true
                done
                [[ "${found}" == true ]] || refuse "bad rule (does a matching rule exist in that chain?)"
                ;;
            -D)
                chain_exists "$1" || refuse "no chain $1"
                require_known_target "$@"
                new_rules=()
                removed=false
                for line in "${rules[@]}"; do
                    if [[ "${removed}" == false && "${line}" == "$*" ]]; then
                        removed=true
                    else
                        new_rules+=("${line}")
                    fi
                done
                [[ "${removed}" == true ]] || refuse "bad rule (does a matching rule exist in that chain?)"
                rules=("${new_rules[@]}")
                save_rules
                ;;
            -F)
                chain_exists "$1" || refuse "no chain $1"
                new_rules=()
                for line in "${rules[@]}"; do
                    [[ "${line}" == "$1 "* ]] || new_rules+=("${line}")
                done
                rules=("${new_rules[@]}")
                save_rules
                ;;
            -X)
                chain_exists "$1" || refuse "no chain $1"
                new_rules=()
                for line in "${rules[@]}"; do
                    [[ "${line}" == "$1 "* ]] && refuse "chain $1 is not empty"
                    [[ "${line}" == *" -j $1" ]] && refuse "chain $1 is still referenced"
                    [[ "${line}" == ":$1" ]] || new_rules+=("${line}")
                done
                rules=("${new_rules[@]}")
                save_rules
                ;;
            -S)
                chain_exists "$1" || refuse "no chain $1"
                for line in "${rules[@]}"; do
                    [[ "${line}" == "$1 "* || "${line}" == ":$1" ]] && echo "${line}"
                done
                ;;
        esac
        ;;
esac
exit 0
STUB
    chmod +x "${STUB_BIN}/nmcli"
    local tool
    for tool in iptables ip6tables conntrack ss dnsmasq sleep rm; do
        ln -s nmcli "${STUB_BIN}/${tool}"
    done
    REAL_FLOCK_PATH="$(command -v flock)"
    REAL_SETSID_PATH="$(command -v setsid)"
    ORIGINAL_PATH="${PATH}"
    PATH="${STUB_BIN}:${PATH}"

    for tool in nmcli iptables ip6tables conntrack ss dnsmasq sleep rm; do
        if [[ "$(command -v "${tool}")" != "${STUB_BIN}/${tool}" ]]; then
            echo "refusing to run: ${tool} is not the stub" >&2
            exit 1
        fi
    done

    HERMETIC_ROOT="${BATS_TEST_TMPDIR}/root"
    RUN_DIRECTORY="${HERMETIC_ROOT}/run"
    TEST_LOCK_FILE="${RUN_DIRECTORY}/box-quarantine.lock"
    TEST_PID_FILE="${RUN_DIRECTORY}/box-quarantine.pid"
    TEST_INTERFACE="eno1"
    TEST_INTERFACE_DIRECTORY="${HERMETIC_ROOT}/sys/class/net/${TEST_INTERFACE}"
    mkdir -p "${RUN_DIRECTORY}" "${HERMETIC_ROOT}/sys/class/net"
    SCRIPT_COPY="${BATS_TEST_TMPDIR}/quarantine_network.sh"
    sed -e "s#/sys/class/net/#${HERMETIC_ROOT}/sys/class/net/#g" \
        -e "s#/run/#${RUN_DIRECTORY}/#g" \
        -e 's#^readonly MONITOR_TURNS_PER_FIREWALL_CHECK=.*#readonly MONITOR_TURNS_PER_FIREWALL_CHECK=3#' \
        "${SCRIPT_PATH}" > "${SCRIPT_COPY}"
    if ! grep -qx 'readonly MONITOR_TURNS_PER_FIREWALL_CHECK=3' "${SCRIPT_COPY}"; then
        echo "refusing to run: the check interval of the test copy was not shortened" >&2
        exit 1
    fi
    if grep -qE '(^|[^[:alnum:]_])/(run|sys)/' "${SCRIPT_COPY}"; then
        echo "refusing to run: a real system path survived the rewrite" >&2
        exit 1
    fi

    PROFILE_ADD_CALL="nmcli connection add type ethernet ifname eno1 con-name box-quarantine"
    PROFILE_ADD_CALL+=" ipv4.method manual ipv4.addresses 192.168.77.1/24 ipv4.never-default yes"
    PROFILE_ADD_CALL+=" ipv6.method disabled connection.autoconnect no"
    PROFILE_MODIFY_CALL="nmcli connection modify box-quarantine connection.autoconnect yes"
    PROFILE_MODIFY_CALL+=" connection.autoconnect-priority 999"
    DNSMASQ_CALL="dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --log-facility=- --log-dhcp"
    DNSMASQ_CALL+=" --interface=eno1 --bind-interfaces"
    DNSMASQ_CALL+=" --dhcp-range=192.168.77.10,192.168.77.20,1h"
    DNSMASQ_CALL+=" --dhcp-option=3,192.168.77.1 --dhcp-option=6,192.168.77.1"
    DNSMASQ_CALL+=" --dhcp-leasefile=${RUN_DIRECTORY}/box-quarantine.leases --pid-file=${RUN_DIRECTORY}/box-quarantine.pid"
    CLEANUP_FILES_CALL="rm -f ${RUN_DIRECTORY}/box-quarantine.leases ${RUN_DIRECTORY}/box-quarantine.pid"

    # Exported because many tests source the script in a shell of their own.
    export INTERFACE="${TEST_INTERFACE}"
    # shellcheck source=/dev/null
    source "${SCRIPT_COPY}"
}

teardown() {
    # bats runs "rm -f" after this function, in this shell, and a stub rm with a fail pattern would break it.
    PATH="${ORIGINAL_PATH}"
    local process_id_file process_id
    for process_id_file in "${STUB_STATE}"/*.process_id; do
        [[ -e "${process_id_file}" ]] || continue
        process_id="$(<"${process_id_file}")"
        if grep -qF "${STUB_BIN}" "/proc/${process_id}/cmdline" 2>/dev/null; then
            kill -KILL "${process_id}" 2>/dev/null || true
        fi
    done
    if [[ -n "${MAIN_PROCESS_ID:-}" ]]; then
        kill -KILL "${MAIN_PROCESS_ID}" 2>/dev/null || true
    fi
    # The path of the test copy is unique to this test, so only watchdogs of this test match.
    local watchdog_process_id
    for watchdog_process_id in $(pgrep -f -- "run_watchdog bash ${SCRIPT_COPY}" || true); do
        kill -KILL "${watchdog_process_id}" 2>/dev/null || true
    done
}

# EUID is read-only, so this predicate is replaced. The interface is a directory in the test copy of /sys.
pretend_host_is_ready() {
    running_as_root() { return 0; }
    mkdir -p "${HERMETIC_ROOT}/sys/class/net/${TEST_INTERFACE}"
}

make_call_fail() {
    printf '%s' "$2" > "${STUB_STATE}/$1.fail_pattern"
    printf '%s' "${3:-1}" > "${STUB_STATE}/$1.fail_status"
}

make_call_hold() {
    printf '%s' "$2" > "${STUB_STATE}/$1.hold_pattern"
}

make_tool_exit_with() {
    printf '%s' "$2" > "${STUB_STATE}/$1.exit_status"
}

profile_is_present() {
    : > "${STUB_STATE}/profile"
}

# Builds the same rules that add_firewall_rules builds. The calls of the set-up are not part of the test.
firewall_is_set_up() {
    add_firewall_rules
    : > "${STUB_LOG}"
}

# What a set-up leaves when it stops after the chain and the jump from INPUT.
firewall_is_partly_set_up() {
    iptables -N BOX_QUARANTINE
    iptables -I INPUT -i eno1 -j BOX_QUARANTINE
    ip6tables -N BOX_QUARANTINE
    : > "${STUB_LOG}"
}

assert_calls() {
    diff - "${STUB_LOG}"
}

assert_call_logged() {
    grep -Fxq -- "$1" "${STUB_LOG}"
}

assert_call_not_logged() {
    ! grep -Fxq -- "$1" "${STUB_LOG}"
}

assert_nothing_called() {
    [[ ! -s "${STUB_LOG}" ]]
}

first_line_of() {
    local line_number
    line_number="$(grep -Fnx -- "$1" "${STUB_LOG}" | head -n 1 | cut -d: -f1)"
    if [[ -z "${line_number}" ]]; then
        echo "call was not logged: $1" >&2
        return 1
    fi
    echo "${line_number}"
}

assert_no_rule_or_chain_left() {
    local filter_command
    for filter_command in iptables ip6tables; do
        if [[ -s "${STUB_STATE}/${filter_command}.rules" ]]; then
            echo "${filter_command} still holds:" >&2
            cat "${STUB_STATE}/${filter_command}.rules" >&2
            return 1
        fi
    done
}

assert_nothing_left_behind() {
    [[ ! -e "${STUB_STATE}/profile" ]]
    assert_no_rule_or_chain_left
}

assert_rejects_extra_arguments() {
    local function_name="$1"
    run "${function_name}" unexpected
    [ "$status" -eq 1 ]
    [ "$output" = "error: ${function_name} takes no arguments" ]
    assert_nothing_called
}

expected_add_firewall_calls() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -N BOX_QUARANTINE" \
            "${filter_command} -A BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}" \
            "${filter_command} -A BOX_QUARANTINE -j DROP" \
            "${filter_command} -N BOX_QUARANTINE_OUTPUT"
        if [[ "${filter_command}" == iptables ]]; then
            echo "iptables -A BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
        fi
        printf '%s\n' \
            "${filter_command} -A BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}" \
            "${filter_command} -A BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}" \
            "${filter_command} -A BOX_QUARANTINE_OUTPUT -j DROP" \
            "${filter_command} -I INPUT -i eno1 -j BOX_QUARANTINE" \
            "${filter_command} -I OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -I FORWARD -i eno1 -j DROP" \
            "${filter_command} -I FORWARD -o eno1 -j DROP"
    done
    echo "iptables -I BOX_QUARANTINE 2 ${INPUT_DHCP_TAIL}"
}

expected_remove_firewall_calls() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -S BOX_QUARANTINE" \
            "${filter_command} -C INPUT -i eno1 -j BOX_QUARANTINE" \
            "${filter_command} -D INPUT -i eno1 -j BOX_QUARANTINE" \
            "${filter_command} -S BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -C OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -D OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -C FORWARD -i eno1 -j DROP" \
            "${filter_command} -D FORWARD -i eno1 -j DROP" \
            "${filter_command} -C FORWARD -o eno1 -j DROP" \
            "${filter_command} -D FORWARD -o eno1 -j DROP" \
            "${filter_command} -S BOX_QUARANTINE" \
            "${filter_command} -F BOX_QUARANTINE" \
            "${filter_command} -X BOX_QUARANTINE" \
            "${filter_command} -S BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -F BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -X BOX_QUARANTINE_OUTPUT"
    done
}

# What remove_firewall_rules logs when nothing is there: no chain, so no jump is checked, and the FORWARD checks fail.
expected_remove_firewall_calls_without_a_chain() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -S BOX_QUARANTINE" \
            "${filter_command} -S BOX_QUARANTINE_OUTPUT" \
            "${filter_command} -C FORWARD -i eno1 -j DROP" \
            "${filter_command} -C FORWARD -o eno1 -j DROP" \
            "${filter_command} -S BOX_QUARANTINE" \
            "${filter_command} -S BOX_QUARANTINE_OUTPUT"
    done
}

TEMPORARY_RULE_TAIL="-m comment --comment box-quarantine-temporary -j DROP"

# What add_temporary_drops logs: input, output, forwarding from and forwarding to the interface, per family.
expected_add_temporary_drop_calls() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -I INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -I OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -I FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -I FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
    done
}

# What remove_temporary_drops logs when no drop is there.
expected_remove_temporary_drop_calls_without_drops() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -C INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
    done
}

# What remove_temporary_drops logs when every drop is there.
expected_remove_temporary_drop_calls() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} -C INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -D OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -D FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -C FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
    done
}

expected_conntrack_calls() {
    printf '%s\n' "conntrack -D --orig-src 192.168.77.0/24" "conntrack -D --orig-dst 192.168.77.0/24"
}

SOCKET_CLOSE_CALL="ss -K dst 192.168.77.0/24"
SOCKET_CHECK_CALL="ss -H -n -t -u state connected exclude syn-sent exclude syn-recv exclude time-wait"
SOCKET_CHECK_CALL+=" dst 192.168.77.0/24"

# Puts the temporary drops of a restore in both families, as an interrupted restore leaves them.
temporary_drops_are_present() {
    add_temporary_drops
    : > "${STUB_LOG}"
}

assert_no_temporary_drop_left() {
    local filter_command
    for filter_command in iptables ip6tables; do
        if grep -q "box-quarantine-temporary" "${STUB_STATE}/${filter_command}.rules"; then
            echo "${filter_command} still holds a temporary forward drop" >&2
            return 1
        fi
    done
}

# Fails unless every rule line of the file occurs exactly once, for the permanent rules of the set-up.
assert_exactly_one_copy_of_each_permanent_rule() {
    local rule_words rule_line copies
    while read -r -a rule_words; do
        rule_line="${rule_words[*]:1}"
        copies="$(grep -Fxc -- "${rule_line}" "${STUB_STATE}/${rule_words[0]}.rules")" || copies=0
        if [[ "${copies}" -ne 1 ]]; then
            echo "${rule_words[0]} holds ${copies} copies of: ${rule_line}" >&2
            return 1
        fi
    done < <(firewall_rule_cases)
}

# The numbers of the log lines on which the exact call was logged, one per line.
logged_line_numbers() {
    grep -Fnx -- "$1" "${STUB_LOG}" | cut -d: -f1
}

# The rules of one family as the conntrack call on the given log line saw them.
rules_seen_by_conntrack_call() {
    cat "${STUB_STATE}/conntrack.rules_at_line_$1.$2"
}

# The rules of one family as the ss call on the given log line saw them.
rules_seen_by_ss_call() {
    cat "${STUB_STATE}/ss.rules_at_line_$1.$2"
}

# A PATH holding the stubs and flock for every tool but one, for the tests of a missing tool.
require_host_prerequisites_without() {
    local missing_tool="$1"
    local limited_path="${BATS_TEST_TMPDIR}/path_without_${missing_tool}"
    mkdir -p "${limited_path}"
    local tool
    for tool in nmcli iptables ip6tables conntrack ss dnsmasq; do
        if [[ "${tool}" != "${missing_tool}" ]]; then
            ln -s "${STUB_BIN}/${tool}" "${limited_path}/${tool}"
        fi
    done
    if [[ "${missing_tool}" != flock ]]; then
        ln -s "${REAL_FLOCK_PATH}" "${limited_path}/flock"
    fi
    if [[ "${missing_tool}" != setsid ]]; then
        ln -s "${REAL_SETSID_PATH}" "${limited_path}/setsid"
    fi
    local PATH="${limited_path}"
    require_host_prerequisites
}

# Waits on a fifo that nobody writes to, because sleep is a stub.
pause_briefly() {
    read -r -t 0.1 <> "${STUB_STATE}/pause.fifo" || true
}

# Polls for up to ten seconds, so that a hang fails a test instead of blocking it.
wait_until() {
    local attempt
    for attempt in $(seq 1 100); do
        if "$@"; then
            return 0
        fi
        pause_briefly
    done
    echo "timed out waiting for: $*" >&2
    return 1
}

# A process that is gone, or ended but not yet collected by its parent, has ended.
process_has_ended() {
    local process_state
    process_state="$(ps -o stat= -p "$1")" || true
    [[ -z "${process_state}" || "${process_state}" == Z* ]]
}

file_exists() {
    [[ -e "$1" ]]
}

# A write end blocks until the held stub reads, so the line cannot be lost. The timeout ends it if no stub ever reads.
release_held_process() {
    timeout 10 bash -c 'echo release > "$1"' bash "${STUB_STATE}/hold.fifo"
}

watchdog_process_id() {
    pgrep -f -- "run_watchdog bash ${SCRIPT_COPY}" | head -n 1
}

watchdog_is_running() {
    [[ -n "$(watchdog_process_id)" ]]
}

watchdog_has_ended() {
    ! watchdog_is_running
}

# Prints the targets of the open descriptors of a process, one per line.
open_descriptor_targets() {
    local descriptor
    for descriptor in /proc/"$1"/fd/*; do
        readlink "${descriptor}" || true
    done
}

process_holds_file() {
    open_descriptor_targets "$1" | grep -Fxq -- "$2"
}

process_does_not_hold_file() {
    ! process_holds_file "$1" "$2"
}

session_of() {
    ps -o sid= -p "$1" | tr -d ' '
}

lock_is_free() {
    flock --exclusive --nonblock "${TEST_LOCK_FILE}" true
}

file_contains() {
    grep -Fq -- "$2" "$1"
}

# Runs main as the script runs it, with the real shell options, in a process of its own. env restores the default
# handling of INT because a process that a non-interactive shell starts in the background ignores it.
# MAIN_LAUNCHER=setsid makes main the leader of a process group of its own, which a test can signal as a terminal does.
start_main_without_waiting() {
    MAIN_OUTPUT="${BATS_TEST_TMPDIR}/main.output"
    pretend_host_is_ready
    local launcher=()
    if [[ -n "${MAIN_LAUNCHER:-}" ]]; then
        launcher=("${MAIN_LAUNCHER}")
    fi
    env --default-signal=INT,TERM,HUP "${launcher[@]}" bash -c '
        set -euo pipefail
        source "$1"
        running_as_root() { return 0; }
        main --interface "$2" "${@:3}"
    ' bash "${SCRIPT_COPY}" "${TEST_INTERFACE}" ${MAIN_EXTRA_ARGUMENTS[@]+"${MAIN_EXTRA_ARGUMENTS[@]}"} \
        < "${MAIN_STANDARD_INPUT:-/dev/null}" > "${MAIN_OUTPUT}" 2>&1 3>&- 7>&- &
    MAIN_PROCESS_ID=$!
}

start_main_in_separate_process() {
    make_call_hold dnsmasq "*"
    start_main_without_waiting
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    wait_until file_contains "${MAIN_OUTPUT}" "Quarantine is active."
}

# Sets MAIN_STATUS to the exit status of the separate process.
wait_for_main_to_end() {
    wait_until process_has_ended "${MAIN_PROCESS_ID}"
    MAIN_STATUS=0
    wait "${MAIN_PROCESS_ID}" || MAIN_STATUS=$?
}

assert_log_does_not_mention() {
    ! grep -qF -- "$1" "${STUB_LOG}"
}

expected_unplug_message() {
    echo "Unplug the box, then run \"nmcli device connect ${TEST_INTERFACE}\" to use the port normally again."
}

assert_dnsmasq_stopped_and_everything_removed() {
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [[ ! -s "${STUB_STATE}/violations" ]]
    assert_nothing_left_behind
    assert_call_logged "nmcli device disconnect ${TEST_INTERFACE}"
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    file_contains "${MAIN_OUTPUT}" "$(expected_unplug_message)"
}

assert_everything_removed_although_dnsmasq_never_ran() {
    [[ ! -e "${STUB_STATE}/dnsmasq.process_id" ]]
    [[ ! -s "${STUB_STATE}/violations" ]]
    assert_nothing_left_behind
    assert_call_logged "nmcli device disconnect ${TEST_INTERFACE}"
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    file_contains "${MAIN_OUTPUT}" "$(expected_unplug_message)"
}

process_is_still_running() {
    ! process_has_ended "$1"
}

# A dnsmasq that is held, with its pid file, as a real dnsmasq that main started would be.
start_held_dnsmasq_with_pid_file() {
    make_call_hold dnsmasq "*"
    dnsmasq --pid-file="${TEST_PID_FILE}" > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
}

# Runs main in a shell of its own, as the script does, for the tests that need a second run.
run_second_main() {
    bash -c '
        source "$1"
        running_as_root() { return 0; }
        main --interface eno1
    ' bash "${SCRIPT_COPY}"
}

count_logged_calls() {
    grep -Fxc -- "$1" "${STUB_LOG}" || true
}

# Standard input of main becomes a fifo whose write end the test holds on descriptor 7, and main gets the option.
open_main_input() {
    MAIN_STANDARD_INPUT="${BATS_TEST_TMPDIR}/main.input"
    mkfifo "${MAIN_STANDARD_INPUT}"
    exec 7<> "${MAIN_STANDARD_INPUT}"
    MAIN_EXTRA_ARGUMENTS=(--stop-when-input-closes)
}

close_main_input() {
    exec 7>&-
}

# One line per rule that the set-up makes, as "<command> <chain> <rule>". The DHCP rules exist for IPv4 only.
firewall_rule_cases() {
    local filter_command
    for filter_command in iptables ip6tables; do
        printf '%s\n' \
            "${filter_command} INPUT -i eno1 -j BOX_QUARANTINE" \
            "${filter_command} OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" \
            "${filter_command} FORWARD -i eno1 -j DROP" \
            "${filter_command} FORWARD -o eno1 -j DROP" \
            "${filter_command} BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}" \
            "${filter_command} BOX_QUARANTINE -j DROP" \
            "${filter_command} BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}" \
            "${filter_command} BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}" \
            "${filter_command} BOX_QUARANTINE_OUTPUT -j DROP"
    done
    printf '%s\n' "iptables BOX_QUARANTINE ${INPUT_DHCP_TAIL}" "iptables BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
}

# The exact rules that the set-up leaves in one chain of one family, in order, as the stub stores them.
expected_chain_rules() {
    local filter_command="$1" chain="$2"
    case "${chain}" in
        BOX_QUARANTINE)
            echo "BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}"
            if [[ "${filter_command}" == iptables ]]; then
                echo "BOX_QUARANTINE ${INPUT_DHCP_TAIL}"
            fi
            echo "BOX_QUARANTINE -j DROP"
            ;;
        BOX_QUARANTINE_OUTPUT)
            if [[ "${filter_command}" == iptables ]]; then
                echo "BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
            fi
            echo "BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}"
            echo "BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}"
            echo "BOX_QUARANTINE_OUTPUT -j DROP"
            ;;
        INPUT) echo "INPUT -i eno1 -j BOX_QUARANTINE" ;;
        OUTPUT) echo "OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" ;;
        FORWARD) printf '%s\n' "FORWARD -o eno1 -j DROP" "FORWARD -i eno1 -j DROP" ;;
    esac
}

# Fails unless every chain of both families holds exactly the rules that the set-up makes, in the same order.
assert_exact_rule_set() {
    local filter_command chain
    for filter_command in iptables ip6tables; do
        for chain in BOX_QUARANTINE BOX_QUARANTINE_OUTPUT INPUT OUTPUT FORWARD; do
            diff <(expected_chain_rules "${filter_command}" "${chain}") \
                <(grep -E "^${chain} " "${STUB_STATE}/${filter_command}.rules") || {
                echo "${filter_command} ${chain} differs" >&2
                return 1
            }
        done
        grep -Fxq ":BOX_QUARANTINE" "${STUB_STATE}/${filter_command}.rules"
        grep -Fxq ":BOX_QUARANTINE_OUTPUT" "${STUB_STATE}/${filter_command}.rules"
    done
}

# Removes the chain with its rules and the jump to it, as a flush by another firewall manager would.
remove_chain_with_jump() {
    "$1" -F BOX_QUARANTINE
    "$1" -D INPUT -i eno1 -j BOX_QUARANTINE
    "$1" -X BOX_QUARANTINE
}

remove_output_chain_with_jump() {
    "$1" -F BOX_QUARANTINE_OUTPUT
    "$1" -D OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT
    "$1" -X BOX_QUARANTINE_OUTPUT
}

snapshot_firewall_rules() {
    cp "${STUB_STATE}/iptables.rules" "${STUB_STATE}/iptables.rules.snapshot"
    cp "${STUB_STATE}/ip6tables.rules" "${STUB_STATE}/ip6tables.rules.snapshot"
}

firewall_rules_match_snapshot() {
    # The order of the rules inside each chain counts; the order of the chains in the file does not.
    local filter_command
    for filter_command in iptables ip6tables; do
        cmp -s <(sort -s -k1,1 "${STUB_STATE}/${filter_command}.rules") \
            <(sort -s -k1,1 "${STUB_STATE}/${filter_command}.rules.snapshot") || return 1
    done
}

assert_firewall_rules_match_snapshot() {
    firewall_rules_match_snapshot
}

count_restored_warnings() {
    grep -c -- "^${RESTORED_WARNING}\$" "${MAIN_OUTPUT}" || true
}

assert_no_second_clean_up_by_the_watchdog() {
    wait_until lock_is_free
    wait_until watchdog_has_ended
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
    ! file_contains "${MAIN_OUTPUT}" "The quarantine script ended without a clean-up"
}

bats_require_minimum_version 1.5.0

# --- fail ---

@test "incorrect input: fail rejects zero arguments" {
    run fail
    [ "$status" -eq 1 ]
    [ "$output" = "error: fail requires exactly one non-empty message" ]
}

@test "incorrect input: fail rejects two arguments" {
    run fail "first" "second"
    [ "$status" -eq 1 ]
    [ "$output" = "error: fail requires exactly one non-empty message" ]
}

@test "incorrect input: fail rejects an empty message" {
    run fail ""
    [ "$status" -eq 1 ]
    [ "$output" = "error: fail requires exactly one non-empty message" ]
}

@test "correct behaviour: fail prints the message and exits with status 1" {
    run fail "something broke"
    [ "$status" -eq 1 ]
    [ "$output" = "error: something broke" ]
}

# --- warn ---

@test "incorrect input: warn rejects zero arguments, two arguments and an empty message" {
    run warn
    [ "$status" -eq 1 ]
    [ "$output" = "error: warn requires exactly one non-empty message" ]
    run warn "first" "second"
    [ "$status" -eq 1 ]
    [ "$output" = "error: warn requires exactly one non-empty message" ]
    run warn ""
    [ "$status" -eq 1 ]
    [ "$output" = "error: warn requires exactly one non-empty message" ]
}

@test "internal error: warn does not fail when it cannot write, even under errexit" {
    run bash -c 'set -euo pipefail; source "$1"; warn "closed terminal" 2>&-; echo still running' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [ "$output" = "still running" ]
}

@test "correct behaviour: warn prints the message with a prefix to standard error and returns 0" {
    run --separate-stderr warn "something odd"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$stderr" = "warning: something odd" ]
}

# --- running_as_root ---

@test "incorrect input: running_as_root rejects extra arguments" {
    assert_rejects_extra_arguments running_as_root
}

@test "correct behaviour: running_as_root succeeds only for user id 0" {
    run running_as_root
    if [[ "${EUID}" -eq 0 ]]; then
        [ "$status" -eq 0 ]
    else
        [ "$status" -eq 1 ]
    fi
}

# --- validate_interface_name ---

INVALID_NAME_MESSAGE="error: invalid interface name, use 1 to 15 letters, digits, _, . or -"
INVALID_NAME_MESSAGE+=" and start with a letter or digit"

@test "incorrect input: validate_interface_name rejects zero arguments and two arguments" {
    run validate_interface_name
    [ "$status" -eq 1 ]
    [ "$output" = "error: validate_interface_name requires exactly one interface name" ]
    run validate_interface_name eno1 enp3s0
    [ "$status" -eq 1 ]
    [ "$output" = "error: validate_interface_name requires exactly one interface name" ]
}

@test "incorrect input: validate_interface_name rejects names of the wrong shape" {
    local invalid_name
    for invalid_name in "" "-eth0" ".eth0" "_eth0" "sixteen_chars_xx" "eth 0" "eth/0" "eth;0" 'eth0$(id)' \
        "eth0"$'\n'"x" "eth0"$'\n' "ethé" "eth*"; do
        run validate_interface_name "${invalid_name}"
        [ "$status" -eq 1 ]
        [ "$output" = "${INVALID_NAME_MESSAGE}" ]
    done
    assert_nothing_called
}

@test "internal error: validate_interface_name keeps the character ranges strict in any locale" {
    local invalid_name
    for invalid_name in "ethé" "eth€"; do
        LC_ALL=C.UTF-8 run validate_interface_name "${invalid_name}"
        [ "$status" -eq 1 ]
        [ "$output" = "${INVALID_NAME_MESSAGE}" ]
    done
}

@test "correct behaviour: validate_interface_name accepts 1 to 15 letters, digits, _, . and -" {
    local valid_name
    for valid_name in eno1 e 0abc enp3s0 eth0.100 br-lan_1 a23456789012345 ETH_0; do
        run validate_interface_name "${valid_name}"
        [ "$status" -eq 0 ]
        [ -z "$output" ]
    done
}

# --- parse_arguments ---

@test "incorrect input: parse_arguments accepts only the two forms of the options" {
    local arguments
    for arguments in "" "--interface" "--interface eno1 extra" "eno1" "-i eno1" "--interface=eno1" "eno1 --interface" \
        "--stop-when-input-closes --interface eno1" "--interface --stop-when-input-closes eno1" \
        "--interface eno1 --unknown" "--interface eno1 --stop-when-input-closes=1" \
        "--interface eno1 --stop-when-input-closes extra" \
        "--interface eno1 --stop-when-input-closes --stop-when-input-closes" \
        "--interface eno1 --stop-when-input-closes --interface eno1"; do
        # shellcheck disable=SC2086
        run parse_arguments ${arguments}
        [ "$status" -eq 1 ]
        [ "$output" = "${USAGE_ERROR}" ]
    done
    run parse_arguments --interface eno1 ""
    [ "$status" -eq 1 ]
    [ "$output" = "${USAGE_ERROR}" ]
    assert_nothing_called
}

@test "internal error: parse_arguments stops at an invalid name and sets nothing" {
    run bash -c '
        unset INTERFACE
        source "$1"
        parse_arguments --interface "bad name" --stop-when-input-closes
        echo "still running: ${INTERFACE:-unset}"
    ' bash "${SCRIPT_COPY}"
    [ "$status" -eq 1 ]
    [ "$output" = "${INVALID_NAME_MESSAGE}" ]
}

@test "correct behaviour: parse_arguments sets the interface that --interface names" {
    parse_arguments --interface enp3s0
    [ "${INTERFACE}" = enp3s0 ]
    [ "${STOP_WHEN_INPUT_CLOSES}" = false ]
}

@test "correct behaviour: parse_arguments accepts --stop-when-input-closes after the interface and sets the flag" {
    parse_arguments --interface enp3s0 --stop-when-input-closes
    [ "${INTERFACE}" = enp3s0 ]
    [ "${STOP_WHEN_INPUT_CLOSES}" = true ]
    parse_arguments --interface enp3s0
    [ "${STOP_WHEN_INPUT_CLOSES}" = false ]
}

# --- interface_exists ---

@test "incorrect input: interface_exists rejects extra arguments" {
    assert_rejects_extra_arguments interface_exists
}

@test "internal error: interface_exists is false when the interface directory is missing" {
    run interface_exists
    [ "$status" -eq 1 ]
    [ -z "$output" ]
}

@test "correct behaviour: interface_exists is true when the interface directory is there" {
    mkdir -p "${TEST_INTERFACE_DIRECTORY}"
    run interface_exists
    [ "$status" -eq 0 ]
}

# --- require_host_prerequisites ---

@test "incorrect input: require_host_prerequisites rejects extra arguments" {
    pretend_host_is_ready
    assert_rejects_extra_arguments require_host_prerequisites
}

@test "internal error: require_host_prerequisites refuses to run without root" {
    running_as_root() { return 1; }
    mkdir -p "${TEST_INTERFACE_DIRECTORY}"
    run require_host_prerequisites
    [ "$status" -eq 1 ]
    [ "$output" = "error: run this script with sudo" ]
}

@test "internal error: require_host_prerequisites names each missing tool" {
    pretend_host_is_ready
    local tool
    for tool in nmcli iptables ip6tables conntrack ss dnsmasq flock setsid; do
        run require_host_prerequisites_without "${tool}"
        [ "$status" -eq 1 ]
        [ "$output" = "error: ${tool} is not installed" ]
    done
}

@test "internal error: require_host_prerequisites refuses a missing interface" {
    running_as_root() { return 0; }
    run require_host_prerequisites
    [ "$status" -eq 1 ]
    [ "$output" = "error: interface eno1 does not exist" ]
}

@test "correct behaviour: require_host_prerequisites succeeds when root, the tools and the interface are there" {
    pretend_host_is_ready
    run require_host_prerequisites
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# --- acquire_quarantine_lock ---

@test "incorrect input: acquire_quarantine_lock rejects extra arguments" {
    assert_rejects_extra_arguments acquire_quarantine_lock
}

@test "internal error: acquire_quarantine_lock reports a lock file that cannot be opened" {
    rmdir "${RUN_DIRECTORY}"
    run acquire_quarantine_lock
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not open the lock file ${TEST_LOCK_FILE}" ]]
}

@test "internal error: acquire_quarantine_lock refuses while another process holds the lock" {
    local held_descriptor
    exec {held_descriptor}> "${TEST_LOCK_FILE}"
    flock --exclusive --nonblock "${held_descriptor}"
    run acquire_quarantine_lock
    [ "$status" -eq 1 ]
    [ "$output" = "error: a quarantine is already running" ]
}

@test "internal error: acquire_quarantine_lock reports a flock that fails for another reason than a held lock" {
    local failing_bin="${BATS_TEST_TMPDIR}/failing_bin"
    mkdir -p "${failing_bin}"
    printf '#!/usr/bin/env bash\nexit 2\n' > "${failing_bin}/flock"
    chmod +x "${failing_bin}/flock"
    PATH="${failing_bin}:${PATH}" run acquire_quarantine_lock
    [ "$status" -eq 1 ]
    [[ "$output" == "error: flock failed with status 2 on the lock file ${TEST_LOCK_FILE}" ]]
}

@test "correct behaviour: acquire_quarantine_lock keeps the lock until the process ends" {
    acquire_quarantine_lock
    run flock --exclusive --nonblock "${TEST_LOCK_FILE}" true
    [ "$status" -eq 1 ]
}

@test "correct behaviour: the lock is free again once the process that held it has ended" {
    run acquire_quarantine_lock
    [ "$status" -eq 0 ]
    run flock --exclusive --nonblock "${TEST_LOCK_FILE}" true
    [ "$status" -eq 0 ]
}

# --- profile_exists ---

@test "incorrect input: profile_exists rejects extra arguments" {
    assert_rejects_extra_arguments profile_exists
}

@test "internal error: profile_exists reports an nmcli failure as an error, not as an absent profile" {
    make_call_fail nmcli "connection show*" 1
    run profile_exists
    [ "$status" -eq 2 ]
    [[ "$output" == *"nmcli connection show box-quarantine failed with status 1"* ]]
}

@test "correct behaviour: profile_exists is true when nmcli knows the profile" {
    profile_is_present
    run profile_exists
    [ "$status" -eq 0 ]
    echo "nmcli connection show box-quarantine" | assert_calls
}

@test "correct behaviour: profile_exists is false, without a message, when nmcli exits with 10" {
    run profile_exists
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    echo "nmcli connection show box-quarantine" | assert_calls
}

# --- chain_exists ---

@test "incorrect input: chain_exists rejects zero arguments, extra arguments, other commands and other chains" {
    local message="error: chain_exists requires iptables or ip6tables and one of the two chains"
    run chain_exists
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run chain_exists iptables
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run chain_exists iptables BOX_QUARANTINE unexpected
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run chain_exists nft BOX_QUARANTINE
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run chain_exists iptables INPUT
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    assert_nothing_called
}

@test "internal error: chain_exists reports a status other than 1 as an error" {
    make_call_fail iptables "-S*" 4
    run chain_exists iptables BOX_QUARANTINE
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -S BOX_QUARANTINE failed with status 4"* ]]
    run chain_exists iptables BOX_QUARANTINE_OUTPUT
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -S BOX_QUARANTINE_OUTPUT failed with status 4"* ]]
}

@test "correct behaviour: chain_exists is true for a chain that exists and false for one that does not" {
    iptables -N BOX_QUARANTINE
    : > "${STUB_LOG}"
    run chain_exists iptables BOX_QUARANTINE
    [ "$status" -eq 0 ]
    run chain_exists ip6tables BOX_QUARANTINE
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    run chain_exists iptables BOX_QUARANTINE_OUTPUT
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    printf '%s\n' "iptables -S BOX_QUARANTINE" "ip6tables -S BOX_QUARANTINE" "iptables -S BOX_QUARANTINE_OUTPUT" \
        | assert_calls
}

# --- add_firewall_rules ---

@test "incorrect input: add_firewall_rules rejects extra arguments" {
    assert_rejects_extra_arguments add_firewall_rules
}

@test "internal error: add_firewall_rules stops at a chain that cannot be created" {
    make_call_fail iptables "-N*"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not create chain BOX_QUARANTINE" ]]
    echo "iptables -N BOX_QUARANTINE" | assert_calls
}

@test "internal error: add_firewall_rules stops at the output chain that cannot be created" {
    make_call_fail iptables "-N BOX_QUARANTINE_OUTPUT"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not create chain BOX_QUARANTINE_OUTPUT" ]]
    assert_call_not_logged "iptables -I INPUT -i eno1 -j BOX_QUARANTINE"
}

@test "internal error: add_firewall_rules stops at each rule that cannot be added, in each family" {
    local filter_command pattern message out=BOX_QUARANTINE_OUTPUT
    local cases=(
        "-A BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}|could not accept replies to the computer in BOX_QUARANTINE"
        "-A BOX_QUARANTINE -j DROP|could not drop other traffic in BOX_QUARANTINE"
        "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}|could not accept new connections of the computer in ${out}"
        "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}|could not accept connections of the computer in ${out}"
        "-A BOX_QUARANTINE_OUTPUT -j DROP|could not drop other traffic in ${out}"
        "-I INPUT*|could not send input from eno1 to BOX_QUARANTINE"
        "-I OUTPUT*|could not send output to eno1 to BOX_QUARANTINE_OUTPUT"
        "-I FORWARD -i*|could not drop forwarding from eno1"
    )
    local case_line
    for filter_command in iptables ip6tables; do
        for case_line in "${cases[@]}"; do
            pattern="${case_line%%|*}"
            message="${case_line#*|}"
            : > "${STUB_STATE}/iptables.rules"
            : > "${STUB_STATE}/ip6tables.rules"
            make_call_fail "${filter_command}" "${pattern}"
            run add_firewall_rules
            [ "$status" -eq 1 ]
            [[ "$output" == *"error: ${filter_command} ${message}" ]]
        done
        unlink "${STUB_STATE}/${filter_command}.fail_pattern"
    done
}

@test "internal error: add_firewall_rules reports a DHCP answer rule that cannot be added" {
    make_call_fail iptables "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not allow DHCP answers in BOX_QUARANTINE_OUTPUT" ]]
    assert_call_not_logged "iptables -I INPUT -i eno1 -j BOX_QUARANTINE"
}

@test "internal error: add_firewall_rules stops at the first IPv6 call that fails" {
    make_call_fail ip6tables "-I FORWARD -o*"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables could not drop forwarding to eno1" ]]
    assert_call_logged "ip6tables -I FORWARD -o eno1 -j DROP"
    assert_call_not_logged "iptables -I BOX_QUARANTINE 2 ${INPUT_DHCP_TAIL}"
}

@test "internal error: add_firewall_rules reports a DHCP rule that cannot be inserted" {
    make_call_fail iptables "-I BOX_QUARANTINE*"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not allow DHCP requests" ]]
}

@test "correct behaviour: add_firewall_rules makes the exact iptables and ip6tables calls" {
    run add_firewall_rules
    [ "$status" -eq 0 ]
    expected_add_firewall_calls | assert_calls
}

@test "correct behaviour: add_firewall_rules leaves the exact rule set in both families" {
    add_firewall_rules
    assert_exact_rule_set
}

@test "correct behaviour: add_firewall_rules fills both chains before it adds any jump to them" {
    add_firewall_rules
    local jump_line last_rule_line
    jump_line="$(first_line_of "iptables -I INPUT -i eno1 -j BOX_QUARANTINE")"
    last_rule_line="$(first_line_of "iptables -A BOX_QUARANTINE_OUTPUT -j DROP")"
    [ "${last_rule_line}" -lt "${jump_line}" ]
    jump_line="$(first_line_of "ip6tables -I INPUT -i eno1 -j BOX_QUARANTINE")"
    last_rule_line="$(first_line_of "ip6tables -A BOX_QUARANTINE_OUTPUT -j DROP")"
    [ "${last_rule_line}" -lt "${jump_line}" ]
}

@test "correct behaviour: add_firewall_rules leaves the DHCP rule second in the IPv4 chain" {
    add_firewall_rules
    mapfile -t chain_lines < <(iptables -S BOX_QUARANTINE)
    [ "${chain_lines[2]}" = "BOX_QUARANTINE ${INPUT_DHCP_TAIL}" ]
}

@test "correct behaviour: add_firewall_rules matches by interface and direction, never by an address" {
    add_firewall_rules
    run ! grep -E '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|\s-[sd]\s|--ctorig|--ctrepl' "${STUB_STATE}/iptables.rules"
    run ! grep -E '\s-[sd]\s|--ctorig|--ctrepl' "${STUB_STATE}/ip6tables.rules"
    run ! grep -F 'RELATED' "${STUB_STATE}/iptables.rules" "${STUB_STATE}/ip6tables.rules"
}

# --- rule_is_present ---

@test "incorrect input: rule_is_present rejects fewer than three arguments or another command" {
    run rule_is_present iptables INPUT
    [ "$status" -eq 1 ]
    [ "$output" = "error: rule_is_present requires iptables or ip6tables, a chain and a rule" ]
    run rule_is_present nft INPUT -j DROP
    [ "$status" -eq 1 ]
    [ "$output" = "error: rule_is_present requires iptables or ip6tables, a chain and a rule" ]
    assert_nothing_called
}

@test "internal error: rule_is_present reports a check that fails with a status other than 1 as an error" {
    make_call_fail iptables "-C*" 2
    run rule_is_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -C INPUT -i eno1 -j DROP failed with status 2"* ]]
    make_call_fail ip6tables "-C*" 4
    run rule_is_present ip6tables INPUT -i eno1 -j DROP
    [ "$status" -eq 2 ]
}

@test "correct behaviour: rule_is_present is true for a rule that is there and false, silently, for one that is not" {
    iptables -I INPUT -i eno1 -j DROP
    : > "${STUB_LOG}"
    run rule_is_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    run rule_is_present iptables FORWARD -i eno1 -j DROP
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    run rule_is_present ip6tables INPUT -i eno1 -j DROP
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    printf '%s\n' "iptables -C INPUT -i eno1 -j DROP" "iptables -C FORWARD -i eno1 -j DROP" \
        "ip6tables -C INPUT -i eno1 -j DROP" | assert_calls
}

# --- family_firewall_is_intact ---

@test "incorrect input: family_firewall_is_intact rejects zero arguments, extra arguments and other commands" {
    run family_firewall_is_intact
    [ "$status" -eq 1 ]
    [ "$output" = "error: family_firewall_is_intact requires iptables or ip6tables" ]
    run family_firewall_is_intact iptables unexpected
    [ "$status" -eq 1 ]
    [ "$output" = "error: family_firewall_is_intact requires iptables or ip6tables" ]
    run family_firewall_is_intact nft
    [ "$status" -eq 1 ]
    [ "$output" = "error: family_firewall_is_intact requires iptables or ip6tables" ]
    assert_nothing_called
}

@test "internal error: family_firewall_is_intact reports a chain check and a rule check that fail as errors" {
    firewall_is_set_up
    make_call_fail iptables "-S*" 4
    run family_firewall_is_intact iptables
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -S BOX_QUARANTINE failed with status 4"* ]]
    unlink "${STUB_STATE}/iptables.fail_pattern"
    make_call_fail iptables "-S BOX_QUARANTINE_OUTPUT" 4
    run family_firewall_is_intact iptables
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -S BOX_QUARANTINE_OUTPUT failed with status 4"* ]]
    unlink "${STUB_STATE}/iptables.fail_pattern"
    make_call_fail iptables "-C FORWARD -o*" 2
    run family_firewall_is_intact iptables
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -C FORWARD -o eno1 -j DROP failed with status 2"* ]]
    unlink "${STUB_STATE}/iptables.fail_pattern"
    make_call_fail iptables "-C OUTPUT*" 2
    run family_firewall_is_intact iptables
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -C OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT failed with status 2"* ]]
}

@test "correct behaviour: family_firewall_is_intact is false when the chain is missing, after one call" {
    run family_firewall_is_intact iptables
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    echo "iptables -S BOX_QUARANTINE" | assert_calls
}

@test "correct behaviour: family_firewall_is_intact is false when only the output chain is missing" {
    firewall_is_set_up
    remove_output_chain_with_jump iptables
    : > "${STUB_LOG}"
    run family_firewall_is_intact iptables
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    printf '%s\n' "iptables -S BOX_QUARANTINE" "iptables -S BOX_QUARANTINE_OUTPUT" | assert_calls
}

@test "correct behaviour: family_firewall_is_intact is false for each rule that is missing, in each family" {
    local rule_words
    while read -r -a rule_words; do
        firewall_is_set_up
        "${rule_words[0]}" -D "${rule_words[@]:1}"
        run family_firewall_is_intact "${rule_words[0]}"
        [ "$status" -eq 1 ]
        [ -z "$output" ]
        run bash -c 'source "$1"; remove_firewall_rules' bash "${SCRIPT_COPY}"
        [ "$status" -eq 0 ]
    done < <(firewall_rule_cases)
}

@test "correct behaviour: family_firewall_is_intact is true when the chain and every rule are there" {
    firewall_is_set_up
    run family_firewall_is_intact iptables
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    printf '%s\n' \
        "iptables -S BOX_QUARANTINE" \
        "iptables -S BOX_QUARANTINE_OUTPUT" \
        "iptables -C INPUT -i eno1 -j BOX_QUARANTINE" \
        "iptables -C OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" \
        "iptables -C FORWARD -i eno1 -j DROP" \
        "iptables -C FORWARD -o eno1 -j DROP" \
        "iptables -C BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}" \
        "iptables -C BOX_QUARANTINE -j DROP" \
        "iptables -C BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}" \
        "iptables -C BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}" \
        "iptables -C BOX_QUARANTINE_OUTPUT -j DROP" \
        "iptables -C BOX_QUARANTINE ${INPUT_DHCP_TAIL}" \
        "iptables -C BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}" | assert_calls
}

@test "correct behaviour: family_firewall_is_intact does not look for a DHCP rule in the IPv6 chains" {
    firewall_is_set_up
    : > "${STUB_LOG}"
    run family_firewall_is_intact ip6tables
    [ "$status" -eq 0 ]
    assert_call_not_logged "ip6tables -C BOX_QUARANTINE ${INPUT_DHCP_TAIL}"
    assert_call_not_logged "ip6tables -C BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
    [ "$(wc -l < "${STUB_LOG}")" -eq 11 ]
}

# --- firewall_is_intact ---

@test "incorrect input: firewall_is_intact rejects extra arguments" {
    assert_rejects_extra_arguments firewall_is_intact
}

@test "internal error: firewall_is_intact reports a failed check as 2 and does not go on" {
    firewall_is_set_up
    make_call_fail iptables "-C INPUT*" 2
    run firewall_is_intact
    [ "$status" -eq 2 ]
    [[ "$output" == *"iptables -C INPUT -i eno1 -j BOX_QUARANTINE failed with status 2"* ]]
    assert_call_not_logged "ip6tables -S BOX_QUARANTINE"
}

@test "correct behaviour: firewall_is_intact is false when one family misses a rule, after it checked both" {
    firewall_is_set_up
    ip6tables -D FORWARD -i eno1 -j DROP
    : > "${STUB_LOG}"
    run firewall_is_intact
    [ "$status" -eq 1 ]
    [ -z "$output" ]
    assert_call_logged "iptables -C BOX_QUARANTINE ${INPUT_DHCP_TAIL}"
    assert_call_logged "ip6tables -C FORWARD -i eno1 -j DROP"
}

@test "correct behaviour: firewall_is_intact is true when both families are intact" {
    firewall_is_set_up
    run firewall_is_intact
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# --- delete_rule_if_present ---

@test "incorrect input: delete_rule_if_present rejects fewer than three arguments or another command" {
    run delete_rule_if_present iptables INPUT
    [ "$status" -eq 1 ]
    [ "$output" = "error: delete_rule_if_present requires iptables or ip6tables, a chain and a rule" ]
    run delete_rule_if_present nft INPUT -j DROP
    [ "$status" -eq 1 ]
    [ "$output" = "error: delete_rule_if_present requires iptables or ip6tables, a chain and a rule" ]
    assert_nothing_called
}

@test "internal error: delete_rule_if_present reports a check that fails with a status other than 1" {
    make_call_fail iptables "-C*" 2
    run delete_rule_if_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 1 ]
    [[ "$output" == *"iptables -C INPUT -i eno1 -j DROP failed with status 2"* ]]
    assert_call_not_logged "iptables -D INPUT -i eno1 -j DROP"
}

@test "internal error: delete_rule_if_present reports a rule that cannot be deleted" {
    iptables -I INPUT -i eno1 -j DROP
    : > "${STUB_LOG}"
    make_call_fail iptables "-D*"
    run delete_rule_if_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 1 ]
}

@test "correct behaviour: delete_rule_if_present deletes a rule that is there" {
    iptables -I INPUT -i eno1 -j DROP
    : > "${STUB_LOG}"
    run delete_rule_if_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 0 ]
    printf '%s\n' "iptables -C INPUT -i eno1 -j DROP" "iptables -D INPUT -i eno1 -j DROP" | assert_calls
    assert_no_rule_or_chain_left
}

@test "correct behaviour: delete_rule_if_present does nothing, without a message, for a rule that is not there" {
    run delete_rule_if_present iptables INPUT -i eno1 -j DROP
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    echo "iptables -C INPUT -i eno1 -j DROP" | assert_calls
}

# --- delete_chain_if_present ---

@test "incorrect input: delete_chain_if_present rejects zero arguments, extra arguments, other commands and chains" {
    local message="error: delete_chain_if_present requires iptables or ip6tables and one of the two chains"
    run delete_chain_if_present
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run delete_chain_if_present iptables
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run delete_chain_if_present iptables BOX_QUARANTINE unexpected
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run delete_chain_if_present nft BOX_QUARANTINE
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    run delete_chain_if_present iptables INPUT
    [ "$status" -eq 1 ]
    [ "$output" = "${message}" ]
    assert_nothing_called
}

@test "internal error: delete_chain_if_present reports a chain that cannot be checked" {
    make_call_fail iptables "-S*" 4
    run delete_chain_if_present iptables BOX_QUARANTINE_OUTPUT
    [ "$status" -eq 1 ]
    [[ "$output" == *"iptables -S BOX_QUARANTINE_OUTPUT failed with status 4"* ]]
    echo "iptables -S BOX_QUARANTINE_OUTPUT" | assert_calls
}

@test "internal error: delete_chain_if_present reports a chain that cannot be deleted" {
    iptables -N BOX_QUARANTINE
    iptables -I INPUT -i eno1 -j BOX_QUARANTINE
    iptables -N BOX_QUARANTINE_OUTPUT
    iptables -I OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT
    : > "${STUB_LOG}"
    run delete_chain_if_present iptables BOX_QUARANTINE
    [ "$status" -eq 1 ]
    printf '%s\n' "iptables -S BOX_QUARANTINE" "iptables -F BOX_QUARANTINE" "iptables -X BOX_QUARANTINE" | assert_calls
    : > "${STUB_LOG}"
    run delete_chain_if_present iptables BOX_QUARANTINE_OUTPUT
    [ "$status" -eq 1 ]
    printf '%s\n' "iptables -S BOX_QUARANTINE_OUTPUT" "iptables -F BOX_QUARANTINE_OUTPUT" \
        "iptables -X BOX_QUARANTINE_OUTPUT" | assert_calls
}

@test "correct behaviour: delete_chain_if_present flushes and deletes each chain that is there" {
    local chain
    for chain in BOX_QUARANTINE BOX_QUARANTINE_OUTPUT; do
        iptables -N "${chain}"
        iptables -A "${chain}" -j DROP
        : > "${STUB_LOG}"
        run delete_chain_if_present iptables "${chain}"
        [ "$status" -eq 0 ]
        printf '%s\n' "iptables -S ${chain}" "iptables -F ${chain}" "iptables -X ${chain}" | assert_calls
        assert_no_rule_or_chain_left
    done
}

@test "correct behaviour: delete_chain_if_present does nothing, without a message, for a chain that is not there" {
    run delete_chain_if_present iptables BOX_QUARANTINE
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    echo "iptables -S BOX_QUARANTINE" | assert_calls
    : > "${STUB_LOG}"
    run delete_chain_if_present iptables BOX_QUARANTINE_OUTPUT
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    echo "iptables -S BOX_QUARANTINE_OUTPUT" | assert_calls
}

# --- remove_firewall_rules ---

@test "incorrect input: remove_firewall_rules rejects extra arguments" {
    assert_rejects_extra_arguments remove_firewall_rules
}

@test "internal error: remove_firewall_rules tries every step and then reports the failure" {
    firewall_is_set_up
    make_call_fail iptables "-D INPUT*"
    run remove_firewall_rules
    [ "$status" -eq 1 ]
    expected_remove_firewall_calls | assert_calls
}

@test "internal error: remove_firewall_rules reports a check that fails and carries on" {
    firewall_is_set_up
    make_call_fail iptables "-C INPUT*" 2
    run remove_firewall_rules
    [ "$status" -eq 1 ]
    assert_call_logged "ip6tables -X BOX_QUARANTINE"
}

@test "correct behaviour: remove_firewall_rules makes the exact iptables and ip6tables calls" {
    firewall_is_set_up
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    expected_remove_firewall_calls | assert_calls
    assert_no_rule_or_chain_left
}

@test "internal error: remove_firewall_rules tries every step when the output rules cannot be deleted" {
    firewall_is_set_up
    make_call_fail iptables "-D OUTPUT*"
    run remove_firewall_rules
    [ "$status" -eq 1 ]
    assert_call_logged "iptables -X BOX_QUARANTINE_OUTPUT"
    assert_call_logged "ip6tables -X BOX_QUARANTINE_OUTPUT"
}

@test "correct behaviour: remove_firewall_rules leaves no rule and no chain in OUTPUT" {
    firewall_is_set_up
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    ! grep -F "OUTPUT" "${STUB_STATE}/iptables.rules" "${STUB_STATE}/ip6tables.rules"
}

@test "correct behaviour: remove_firewall_rules removes what a partial set-up left, without a false warning" {
    firewall_is_partly_set_up
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_no_rule_or_chain_left
}

@test "correct behaviour: remove_firewall_rules on a clean start checks no jump and succeeds" {
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_remove_firewall_calls_without_a_chain | assert_calls
}

@test "correct behaviour: remove_firewall_rules removes what a set-up left that stopped between the two chains" {
    make_call_fail iptables "-N BOX_QUARANTINE_OUTPUT"
    run add_firewall_rules
    [ "$status" -eq 1 ]
    unlink "${STUB_STATE}/iptables.fail_pattern"
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_no_rule_or_chain_left
}

@test "internal error: remove_firewall_rules reports a chain check that fails and carries on" {
    firewall_is_set_up
    make_call_fail iptables "-S BOX_QUARANTINE_OUTPUT" 2
    run remove_firewall_rules
    [ "$status" -eq 1 ]
    assert_call_not_logged "iptables -C OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT"
    assert_call_logged "ip6tables -X BOX_QUARANTINE_OUTPUT"
}

# --- add_temporary_drops ---

@test "incorrect input: add_temporary_drops rejects extra arguments" {
    assert_rejects_extra_arguments add_temporary_drops
}

@test "internal error: add_temporary_drops stops with the error of each call that fails" {
    local filter_command
    for filter_command in iptables ip6tables; do
        make_call_fail "${filter_command}" "-I INPUT*"
        run add_temporary_drops
        [ "$status" -eq 1 ]
        [[ "$output" == *"error: ${filter_command} could not drop input from eno1 during the restore" ]]
        make_call_fail "${filter_command}" "-I OUTPUT*"
        run add_temporary_drops
        [ "$status" -eq 1 ]
        [[ "$output" == *"error: ${filter_command} could not drop output to eno1 during the restore" ]]
        make_call_fail "${filter_command}" "-I FORWARD -i*"
        run add_temporary_drops
        [ "$status" -eq 1 ]
        [[ "$output" == *"error: ${filter_command} could not drop forwarding from eno1 during the restore" ]]
        make_call_fail "${filter_command}" "-I FORWARD -o*"
        run add_temporary_drops
        [ "$status" -eq 1 ]
        [[ "$output" == *"error: ${filter_command} could not drop forwarding to eno1 during the restore" ]]
        unlink "${STUB_STATE}/${filter_command}.fail_pattern"
    done
}

@test "correct behaviour: add_temporary_drops makes the exact calls and leaves the temporary rules in both families" {
    run add_temporary_drops
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_add_temporary_drop_calls | assert_calls
    local filter_command
    for filter_command in iptables ip6tables; do
        grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/${filter_command}.rules"
        grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/${filter_command}.rules"
        grep -Fxq "FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/${filter_command}.rules"
        grep -Fxq "FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/${filter_command}.rules"
    done
}

# --- delete_tracking_entries_matching ---

@test "incorrect input: delete_tracking_entries_matching rejects zero arguments, two arguments and other options" {
    local arguments
    for arguments in "" "--orig-src extra" "--src" "--reply-src" "-s" "orig-src"; do
        # shellcheck disable=SC2086
        run delete_tracking_entries_matching ${arguments}
        [ "$status" -eq 1 ]
        [ "$output" = "error: delete_tracking_entries_matching requires --orig-src or --orig-dst" ]
    done
    run delete_tracking_entries_matching ""
    [ "$status" -eq 1 ]
    assert_nothing_called
}

@test "internal error: delete_tracking_entries_matching reports a conntrack that fails, with its status and message" {
    make_call_fail conntrack "-D*" 2
    run delete_tracking_entries_matching --orig-src
    [ "$status" -eq 1 ]
    [ "$output" = "error: conntrack -D --orig-src 192.168.77.0/24 failed with status 2: conntrack: forced failure" ]
}

@test "internal error: delete_tracking_entries_matching treats status 1 without the no-match message as a failure" {
    make_call_fail conntrack "-D*" 1
    run delete_tracking_entries_matching --orig-dst
    [ "$status" -eq 1 ]
    [[ "$output" == "error: conntrack -D --orig-dst 192.168.77.0/24 failed with status 1: "* ]]
}

@test "internal error: delete_tracking_entries_matching treats the no-match message with another status as a failure" {
    echo 2 > "${STUB_STATE}/conntrack.no_match_status"
    run delete_tracking_entries_matching --orig-src
    [ "$status" -eq 1 ]
    [[ "$output" == "error: conntrack -D --orig-src 192.168.77.0/24 failed with status 2: "* ]]
}

@test "correct behaviour: delete_tracking_entries_matching makes the exact call and is silent after a deletion" {
    run delete_tracking_entries_matching --orig-dst
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    echo "conntrack -D --orig-dst 192.168.77.0/24" | assert_calls
}

@test "correct behaviour: delete_tracking_entries_matching accepts no matching entry, with exit status 0 or 1, silently" {
    local no_match_status
    for no_match_status in 0 1; do
        echo "${no_match_status}" > "${STUB_STATE}/conntrack.no_match_status"
        run delete_tracking_entries_matching --orig-src
        [ "$status" -eq 0 ]
        [ -z "$output" ]
    done
}

@test "correct behaviour: delete_tracking_entries_matching repeats a delete that lost an entry to a race, silently" {
    echo 2 > "${STUB_STATE}/conntrack.vanished_entry_calls"
    run delete_tracking_entries_matching --orig-src
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    printf '%s\n' "conntrack -D --orig-src 192.168.77.0/24" "conntrack -D --orig-src 192.168.77.0/24" \
        "conntrack -D --orig-src 192.168.77.0/24" | assert_calls
}

@test "internal error: delete_tracking_entries_matching fails after three deletes that keep losing an entry" {
    echo 9 > "${STUB_STATE}/conntrack.vanished_entry_calls"
    run delete_tracking_entries_matching --orig-dst
    [ "$status" -eq 1 ]
    [[ "$output" == "error: conntrack -D --orig-dst 192.168.77.0/24 failed with status 1: "*"such conntrack doesn't exist" ]]
    [ "$(grep -c '^conntrack' "${STUB_LOG}")" -eq 3 ]
}

# --- delete_quarantine_tracking_entries ---

@test "incorrect input: delete_quarantine_tracking_entries rejects extra arguments" {
    assert_rejects_extra_arguments delete_quarantine_tracking_entries
}

@test "internal error: delete_quarantine_tracking_entries tries both deletions and then reports the failure" {
    local match_option
    for match_option in --orig-src --orig-dst; do
        : > "${STUB_LOG}"
        make_call_fail conntrack "-D ${match_option}*"
        run delete_quarantine_tracking_entries
        [ "$status" -eq 1 ]
        [[ "$output" == "error: conntrack -D ${match_option} 192.168.77.0/24 failed with status 1: "* ]]
        expected_conntrack_calls | assert_calls
    done
}

@test "correct behaviour: delete_quarantine_tracking_entries deletes by original source and original destination" {
    run delete_quarantine_tracking_entries
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_conntrack_calls | assert_calls
}

@test "correct behaviour: delete_quarantine_tracking_entries succeeds, silently, when no entry matched" {
    echo 1 > "${STUB_STATE}/conntrack.no_match_status"
    run delete_quarantine_tracking_entries
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_conntrack_calls | assert_calls
}

# --- close_quarantine_sockets ---

@test "incorrect input: close_quarantine_sockets rejects extra arguments" {
    assert_rejects_extra_arguments close_quarantine_sockets
}

@test "internal error: close_quarantine_sockets reports an ss that fails, with its status and message" {
    make_call_fail ss "-K*" 2
    run close_quarantine_sockets
    [ "$status" -eq 1 ]
    [ "$output" = "error: ss -K dst 192.168.77.0/24 failed with status 2: ss: forced failure" ]
}

@test "internal error: close_quarantine_sockets reports a failing check, with its status and message" {
    make_call_fail ss "-H*" 2
    run close_quarantine_sockets
    [ "$status" -eq 1 ]
    [ "$output" = "error: ${SOCKET_CHECK_CALL} failed with status 2: ss: forced failure" ]
}

@test "internal error: close_quarantine_sockets fails when ss -K exits with 0 and a socket stays open" {
    echo 10 > "${STUB_STATE}/ss.remaining_listing_calls"
    run close_quarantine_sockets
    [ "$status" -eq 1 ]
    [[ "$output" == "error: sockets of 192.168.77.0/24 are still open after 3 attempts: "*"192.168.77.50:41000" ]]
    [ "$(grep -c -F -x "${SOCKET_CLOSE_CALL}" "${STUB_LOG}")" -eq 3 ]
    [ "$(grep -c -F -x "${SOCKET_CHECK_CALL}" "${STUB_LOG}")" -eq 3 ]
}

@test "correct behaviour: close_quarantine_sockets tries again when a socket is open after the first close" {
    echo 1 > "${STUB_STATE}/ss.remaining_listing_calls"
    run close_quarantine_sockets
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    printf '%s\n' "${SOCKET_CLOSE_CALL}" "${SOCKET_CHECK_CALL}" "${SOCKET_CLOSE_CALL}" "${SOCKET_CHECK_CALL}" \
        | assert_calls
}

@test "correct behaviour: close_quarantine_sockets makes the exact calls, without options for listening sockets" {
    run close_quarantine_sockets
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    printf '%s\n' "${SOCKET_CLOSE_CALL}" "${SOCKET_CHECK_CALL}" | assert_calls
}

@test "correct behaviour: close_quarantine_sockets is silent, with status 0, when no socket matched" {
    # The real ss prints a header without -H, which the script discards, and exits with 0 then, and so does the stub.
    run close_quarantine_sockets
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(grep -c '^ss' "${STUB_LOG}")" -eq 2 ]
}

# --- restore_firewall_rules ---

@test "incorrect input: restore_firewall_rules rejects extra arguments" {
    assert_rejects_extra_arguments restore_firewall_rules
}

@test "internal error: restore_firewall_rules stops, without adding anything, when the old rules cannot be removed" {
    firewall_is_set_up
    make_call_fail iptables "-D INPUT -i eno1 -j BOX_QUARANTINE"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove the remaining firewall rules, so they were not restored" ]]
    assert_call_not_logged "iptables -N BOX_QUARANTINE"
    assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
}

@test "internal error: restore_firewall_rules stops with the error of the call that cannot add a rule" {
    firewall_is_set_up
    make_call_fail ip6tables "-I FORWARD -i eno1 -j DROP"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables could not drop forwarding from eno1" ]]
    assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
}

@test "internal error: restore_firewall_rules stops with the error of a temporary forward drop that cannot be added" {
    firewall_is_set_up
    make_call_fail iptables "-I FORWARD -o eno1 -m comment*"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not drop forwarding to eno1 during the restore" ]]
    assert_call_not_logged "iptables -D INPUT -i eno1 -j BOX_QUARANTINE"
}

@test "internal error: restore_firewall_rules stops with the error of a temporary output drop that cannot be added" {
    local filter_command
    for filter_command in iptables ip6tables; do
        firewall_is_set_up
        make_call_fail "${filter_command}" "-I OUTPUT -o eno1 -m comment*"
        run restore_firewall_rules
        [ "$status" -eq 1 ]
        [[ "$output" == *"error: ${filter_command} could not drop output to eno1 during the restore" ]]
        assert_call_not_logged "${filter_command} -D OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT"
        assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
        unlink "${STUB_STATE}/${filter_command}.fail_pattern"
        run remove_quarantine
        [ "$status" -eq 0 ]
        assert_nothing_left_behind
    done
}

@test "internal error: restore_firewall_rules stops with the error of an output rule that cannot be added" {
    firewall_is_set_up
    make_call_fail ip6tables "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables could not accept new connections of the computer in BOX_QUARANTINE_OUTPUT" ]]
    assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
    # The cover of the output stays, so that nothing leaves for the box until the clean-up.
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
}

@test "internal error: restore_firewall_rules ends with the error of a conntrack that fails, and keeps the cover" {
    firewall_is_set_up
    make_call_fail conntrack "-D --orig-dst*"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: conntrack -D --orig-dst 192.168.77.0/24 failed with status 1: "* ]]
    [[ "$output" == *"error: could not delete the connection-tracking entries of 192.168.77.0/24" ]]
    # Both deletions were tried, and the temporary drops stay until the clean-up removes them.
    assert_call_logged "conntrack -D --orig-src 192.168.77.0/24"
    grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    grep -Fxq "FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
}

@test "internal error: restore_firewall_rules ends with the error of a temporary drop that cannot be removed" {
    firewall_is_set_up
    make_call_fail ip6tables "-D FORWARD -o eno1 -m comment*"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove the temporary drops of eno1" ]]
}

@test "correct behaviour: restore_firewall_rules removes the rules and adds them again, with one copy of each" {
    firewall_is_set_up
    snapshot_firewall_rules
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    {
        expected_add_temporary_drop_calls
        expected_remove_firewall_calls
        expected_add_firewall_calls
        expected_remove_temporary_drop_calls
        expected_add_temporary_drop_calls
        echo "${SOCKET_CLOSE_CALL}"
        echo "${SOCKET_CHECK_CALL}"
        expected_conntrack_calls
        expected_remove_temporary_drop_calls
    } | assert_calls
    assert_firewall_rules_match_snapshot
    assert_exactly_one_copy_of_each_permanent_rule
    assert_no_temporary_drop_left
}

@test "correct behaviour: restore_firewall_rules deletes the tracking entries only when the full rule set is back" {
    firewall_is_set_up
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    local last_rule_line first_delete_line first_cover_removal_line
    last_rule_line="$(first_line_of "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT")"
    first_delete_line="$(first_line_of "conntrack -D --orig-src 192.168.77.0/24")"
    first_cover_removal_line="$(logged_line_numbers "iptables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" | tail -n 1)"
    [ "${last_rule_line}" -lt "${first_delete_line}" ]
    [ "${first_delete_line}" -lt "${first_cover_removal_line}" ]
    # What the first deletion saw: every permanent rule once, and the temporary drops still in place.
    local filter_command
    for filter_command in iptables ip6tables; do
        local rules_at_call
        rules_at_call="$(rules_seen_by_conntrack_call "${first_delete_line}" "${filter_command}")"
        [[ "$(grep -Fxc "FORWARD -i eno1 -j DROP" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "FORWARD -o eno1 -j DROP" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "INPUT -i eno1 -j BOX_QUARANTINE" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" <<< "${rules_at_call}")" -eq 1 ]]
        grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
    done
}

@test "internal error: restore_firewall_rules ends with the error of an ss that fails, and keeps the cover" {
    firewall_is_set_up
    make_call_fail ss "-K*" 2
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ss -K dst 192.168.77.0/24 failed with status 2: "* ]]
    [[ "$output" == *"error: could not close the sockets of 192.168.77.0/24" ]]
    # No tracking entry is deleted before the sockets are closed, and the cover stays until the clean-up removes it.
    assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
    grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    grep -Fxq "FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
}

@test "internal error: restore_firewall_rules does not close sockets when the rules were not restored" {
    firewall_is_set_up
    make_call_fail ip6tables "-I FORWARD -i eno1 -j DROP"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    assert_call_not_logged "${SOCKET_CLOSE_CALL}"
}

# The sockets are closed when the full rule set is back and the cover is still in place, so that nothing of the box
# gets in while they die. The tracking entries are deleted after that, so that no entry that a dying socket made stays.
@test "correct behaviour: restore_firewall_rules closes the sockets after the rules are back and before the deletes" {
    firewall_is_set_up
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    local last_rule_line close_line first_delete_line first_cover_removal_line
    last_rule_line="$(first_line_of "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT")"
    close_line="$(first_line_of "${SOCKET_CLOSE_CALL}")"
    first_delete_line="$(first_line_of "conntrack -D --orig-src 192.168.77.0/24")"
    first_cover_removal_line="$(logged_line_numbers "iptables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" | tail -n 1)"
    [ "${last_rule_line}" -lt "${close_line}" ]
    [ "${close_line}" -lt "${first_delete_line}" ]
    [ "${first_delete_line}" -lt "${first_cover_removal_line}" ]
    [ "$(grep -c '^ss' "${STUB_LOG}")" -eq 2 ]
    local filter_command rules_at_call
    for filter_command in iptables ip6tables; do
        rules_at_call="$(rules_seen_by_ss_call "${close_line}" "${filter_command}")"
        [[ "$(grep -Fxc "FORWARD -i eno1 -j DROP" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "FORWARD -o eno1 -j DROP" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "INPUT -i eno1 -j BOX_QUARANTINE" <<< "${rules_at_call}")" -eq 1 ]]
        [[ "$(grep -Fxc "OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" <<< "${rules_at_call}")" -eq 1 ]]
        grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
    done
}

@test "correct behaviour: restore_firewall_rules restores both chains after a firewall reset deleted them" {
    firewall_is_set_up
    local filter_command
    for filter_command in iptables ip6tables; do
        remove_chain_with_jump "${filter_command}"
        remove_output_chain_with_jump "${filter_command}"
    done
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    assert_exact_rule_set
}

@test "correct behaviour: restore_firewall_rules puts the cover above the permanent jumps while it closes and deletes" {
    firewall_is_set_up
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    local filter_command close_line delete_line rules_at_call
    close_line="$(first_line_of "${SOCKET_CLOSE_CALL}")"
    delete_line="$(first_line_of "conntrack -D --orig-src 192.168.77.0/24")"
    for filter_command in iptables ip6tables; do
        for call_line in "${close_line}" "${delete_line}"; do
            rules_at_call="$(cat "${STUB_STATE}/"*".rules_at_line_${call_line}.${filter_command}")"
            [ "$(grep -Fxc "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}")" -eq 1 ]
            [ "$(grep -Fxc "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}")" -eq 1 ]
            [ "$(grep -n -Fx "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}" | cut -d: -f1)" -lt \
                "$(grep -n -Fx "INPUT -i eno1 -j BOX_QUARANTINE" <<< "${rules_at_call}" | cut -d: -f1)" ]
            [ "$(grep -n -Fx "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}" | cut -d: -f1)" -lt \
                "$(grep -n -Fx "OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT" <<< "${rules_at_call}" | cut -d: -f1)" ]
        done
    done
}

@test "correct behaviour: restore_firewall_rules covers forwarding from and to the interface for the whole restore" {
    firewall_is_set_up
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    local filter_command first_removal_line cover_line
    for filter_command in iptables ip6tables; do
        first_removal_line="$(first_line_of "${filter_command} -C INPUT -i eno1 -j BOX_QUARANTINE")"
        for cover_line in \
            "${filter_command} -I FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" \
            "${filter_command} -I FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"; do
            [ "$(first_line_of "${cover_line}")" -lt "${first_removal_line}" ]
            # The first permanent FORWARD drop goes only after the cover of its own family is in place.
            [ "$(first_line_of "${filter_command} -D FORWARD -i eno1 -j DROP")" -gt "$(first_line_of "${cover_line}")" ]
        done
    done
    # The cover is removed after the permanent FORWARD drops are back.
    [ "$(first_line_of "ip6tables -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}")" \
        -gt "$(first_line_of "ip6tables -I FORWARD -o eno1 -j DROP")" ]
}

@test "correct behaviour: restore_firewall_rules covers output to the interface for the whole restore" {
    firewall_is_set_up
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    local filter_command cover_line
    for filter_command in iptables ip6tables; do
        cover_line="$(first_line_of "${filter_command} -I OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}")"
        # The cover is in place before any permanent rule goes, and goes after the permanent jump is back.
        [ "${cover_line}" -lt "$(first_line_of "${filter_command} -C INPUT -i eno1 -j BOX_QUARANTINE")" ]
        [ "${cover_line}" -lt "$(first_line_of "${filter_command} -D OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT")" ]
        [ "$(first_line_of "${filter_command} -D OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}")" \
            -gt "$(first_line_of "${filter_command} -I OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT")" ]
    done
    # Nothing is left of either, and the permanent jump is the only OUTPUT rule that remains.
    assert_no_temporary_drop_left
    [ "$(grep -c '^OUTPUT ' "${STUB_STATE}/iptables.rules")" -eq 1 ]
    [ "$(grep -c '^OUTPUT ' "${STUB_STATE}/ip6tables.rules")" -eq 1 ]
}

@test "correct behaviour: restore_firewall_rules repeats a tracking delete that lost an entry to a race" {
    firewall_is_set_up
    echo 1 > "${STUB_STATE}/conntrack.vanished_entry_calls"
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    [ "$(grep -c '^conntrack' "${STUB_LOG}")" -eq 3 ]
    assert_no_temporary_drop_left
}

@test "correct behaviour: remove_temporary_drops leaves an input drop without the temporary comment alone" {
    firewall_is_set_up
    iptables -I INPUT -i eno1 -j DROP
    run remove_temporary_drops
    [ "$status" -eq 0 ]
    grep -Fxq "INPUT -i eno1 -j DROP" "${STUB_STATE}/iptables.rules"
}

@test "correct behaviour: restore_firewall_rules accepts no matching tracking entry without a message" {
    firewall_is_set_up
    echo 1 > "${STUB_STATE}/conntrack.no_match_status"
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_exactly_one_copy_of_each_permanent_rule
}

@test "correct behaviour: restore_firewall_rules completes a partial set-up, with the DHCP rule second" {
    firewall_is_set_up
    snapshot_firewall_rules
    remove_chain_with_jump iptables
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    assert_firewall_rules_match_snapshot
    mapfile -t chain_lines < <(iptables -S BOX_QUARANTINE)
    [ "${chain_lines[2]}" = "BOX_QUARANTINE ${INPUT_DHCP_TAIL}" ]
}

@test "correct behaviour: restore_firewall_rules completes a set-up that lost the output chain, with the DHCP rule first" {
    firewall_is_set_up
    remove_output_chain_with_jump iptables
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    assert_exact_rule_set
}

@test "correct behaviour: an interrupted restore leaves temporary drops that remove_quarantine removes" {
    firewall_is_set_up
    make_call_fail iptables "-N BOX_QUARANTINE"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    grep -Fxq "FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/ip6tables.rules"
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    unlink "${STUB_STATE}/iptables.fail_pattern"
    run remove_quarantine
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    assert_no_temporary_drop_left
}

# --- restore_firewall_if_missing ---

@test "incorrect input: restore_firewall_if_missing rejects extra arguments" {
    assert_rejects_extra_arguments restore_firewall_if_missing
}

@test "internal error: restore_firewall_if_missing stops, without changing anything, when a check fails" {
    firewall_is_set_up
    make_call_fail ip6tables "-C FORWARD -i*" 2
    run restore_firewall_if_missing
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables -C FORWARD -i eno1 -j DROP failed with status 2"* ]]
    [[ "$output" == *"error: could not check the firewall rules" ]]
    [[ "$output" != *"${RESTORED_WARNING}"* ]]
    assert_call_not_logged "iptables -N BOX_QUARANTINE"
    assert_call_not_logged "iptables -D INPUT -i eno1 -j BOX_QUARANTINE"
}

@test "internal error: restore_firewall_if_missing ends with the error of a restore that fails and prints no warning" {
    firewall_is_set_up
    iptables -D FORWARD -o eno1 -j DROP
    make_call_fail iptables "-I INPUT -i eno1 -j BOX_QUARANTINE"
    run restore_firewall_if_missing
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not send input from eno1 to BOX_QUARANTINE" ]]
    [[ "$output" != *"warning"* ]]
}

@test "correct behaviour: restore_firewall_if_missing does nothing, silently, when every rule is there" {
    firewall_is_set_up
    snapshot_firewall_rules
    run restore_firewall_if_missing
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_call_not_logged "iptables -N BOX_QUARANTINE"
    assert_call_not_logged "iptables -D INPUT -i eno1 -j BOX_QUARANTINE"
    assert_firewall_rules_match_snapshot
}

@test "correct behaviour: restore_firewall_if_missing restores each kind of rule in each family with one warning" {
    local rule_words
    while read -r -a rule_words; do
        firewall_is_set_up
        snapshot_firewall_rules
        "${rule_words[0]}" -D "${rule_words[@]:1}"
        run restore_firewall_if_missing
        [ "$status" -eq 0 ]
        [ "$output" = "${RESTORED_WARNING}" ]
        assert_firewall_rules_match_snapshot
        assert_exact_rule_set
        assert_exactly_one_copy_of_each_permanent_rule
        run bash -c 'source "$1"; remove_firewall_rules' bash "${SCRIPT_COPY}"
        [ "$status" -eq 0 ]
    done < <(firewall_rule_cases)
}

@test "correct behaviour: restore_firewall_if_missing restores each chain that is gone in either family" {
    local filter_command removal
    for filter_command in iptables ip6tables; do
        for removal in remove_chain_with_jump remove_output_chain_with_jump; do
            firewall_is_set_up
            snapshot_firewall_rules
            "${removal}" "${filter_command}"
            run restore_firewall_if_missing
            [ "$status" -eq 0 ]
            [ "$output" = "${RESTORED_WARNING}" ]
            assert_firewall_rules_match_snapshot
            assert_exact_rule_set
            assert_exactly_one_copy_of_each_permanent_rule
            run bash -c 'source "$1"; remove_firewall_rules' bash "${SCRIPT_COPY}"
        done
    done
}

@test "correct behaviour: restore_firewall_if_missing restores the whole rule set when nothing is left" {
    firewall_is_set_up
    snapshot_firewall_rules
    run bash -c 'source "$1"; remove_firewall_rules' bash "${SCRIPT_COPY}"
    run restore_firewall_if_missing
    [ "$status" -eq 0 ]
    [ "$output" = "${RESTORED_WARNING}" ]
    assert_firewall_rules_match_snapshot
}

# --- remove_temporary_drops ---

@test "incorrect input: remove_temporary_drops rejects extra arguments" {
    assert_rejects_extra_arguments remove_temporary_drops
}

@test "internal error: remove_temporary_drops reports a drop that cannot be deleted, tries all" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail iptables "-D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}"
    run remove_temporary_drops
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL} failed" ]]
    assert_call_logged "ip6tables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}"
    assert_call_logged "iptables -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
    assert_call_logged "ip6tables -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
}

@test "internal error: remove_temporary_drops reports an output drop that cannot be deleted, tries all" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail iptables "-D OUTPUT -o eno1 -m comment*"
    run remove_temporary_drops
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables -D OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL} failed" ]]
    assert_call_logged "ip6tables -D OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}"
    assert_call_logged "iptables -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
}

@test "internal error: remove_temporary_drops reports a forward drop that cannot be deleted, tries all" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail iptables "-D FORWARD -i eno1 -m comment*"
    run remove_temporary_drops
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables -D FORWARD -i eno1 ${TEMPORARY_RULE_TAIL} failed" ]]
    assert_call_logged "ip6tables -D FORWARD -o eno1 ${TEMPORARY_RULE_TAIL}"
}

@test "internal error: remove_temporary_drops reports a check that fails with a status other than 1" {
    firewall_is_set_up
    make_call_fail ip6tables "-C FORWARD -o eno1 -m comment*" 2
    run remove_temporary_drops
    [ "$status" -eq 1 ]
    [[ "$output" == *"failed with status 2" ]]
}

@test "correct behaviour: remove_temporary_drops removes the drops that a restore left, in both families" {
    firewall_is_set_up
    snapshot_firewall_rules
    temporary_drops_are_present
    run remove_temporary_drops
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_remove_temporary_drop_calls | assert_calls
    assert_no_temporary_drop_left
    assert_firewall_rules_match_snapshot
    assert_exactly_one_copy_of_each_permanent_rule
}

@test "correct behaviour: remove_temporary_drops does nothing, silently, when no drop is there" {
    firewall_is_set_up
    run remove_temporary_drops
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    expected_remove_temporary_drop_calls_without_drops | assert_calls
    assert_exactly_one_copy_of_each_permanent_rule
}

@test "internal error: restore_firewall_rules stops before it removes anything when the temporary drop cannot be added" {
    firewall_is_set_up
    make_call_fail ip6tables "-I INPUT -i eno1 ${TEMPORARY_RULE_TAIL}"
    run restore_firewall_rules
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables could not drop input from eno1 during the restore" ]]
    assert_call_not_logged "iptables -D INPUT -i eno1 -j BOX_QUARANTINE"
}

@test "correct behaviour: the firewall functions pass -w to every iptables and ip6tables call" {
    pretend_host_is_ready
    add_firewall_rules
    run firewall_is_intact
    [ "$status" -eq 0 ]
    run restore_firewall_rules
    [ "$status" -eq 0 ]
    run remove_firewall_rules
    [ "$status" -eq 0 ]
    run remove_temporary_drops
    [ "$status" -eq 0 ]
    grep -q " with\$" "${STUB_STATE}/lock_wait.log"
    ! grep -q " without" "${STUB_STATE}/lock_wait.log"
}

# --- remove_profile ---

@test "incorrect input: remove_profile rejects extra arguments" {
    assert_rejects_extra_arguments remove_profile
}

@test "internal error: remove_profile warns about a device that cannot be disconnected and still deletes the profile" {
    profile_is_present
    make_call_fail nmcli "device disconnect*"
    run remove_profile
    [ "$status" -eq 0 ]
    [[ "$output" == *"warning: could not disconnect eno1"* ]]
    assert_call_logged "nmcli connection delete box-quarantine"
}

@test "internal error: remove_profile fails without deleting the profile when autoconnect cannot be switched off" {
    profile_is_present
    make_call_fail nmcli "device set*"
    run remove_profile
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not switch off autoconnect on eno1"* ]]
    assert_call_not_logged "nmcli connection delete box-quarantine"
}

@test "internal error: remove_profile fails when the profile cannot be deleted" {
    profile_is_present
    make_call_fail nmcli "connection delete*"
    run remove_profile
    [ "$status" -eq 1 ]
}

@test "correct behaviour: remove_profile switches off autoconnect although the device is not active" {
    profile_is_present
    make_call_fail nmcli "device disconnect*" 1
    run remove_profile
    [ "$status" -eq 0 ]
    printf '%s\n' "nmcli device disconnect eno1" "nmcli device set eno1 autoconnect no" \
        "nmcli connection delete box-quarantine" | assert_calls
}

@test "correct behaviour: remove_profile accepts a profile that does not exist" {
    run remove_profile
    [ "$status" -eq 0 ]
    assert_call_logged "nmcli connection delete box-quarantine"
}

@test "correct behaviour: remove_profile disconnects the device and blocks autoconnect before it deletes the profile" {
    profile_is_present
    run remove_profile
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    printf '%s\n' "nmcli device disconnect eno1" "nmcli device set eno1 autoconnect no" \
        "nmcli connection delete box-quarantine" | assert_calls
}

# --- process_is_running ---

@test "incorrect input: process_is_running rejects zero arguments, two arguments and a non-numeric id" {
    local arguments
    for arguments in "" "1 2" "abc"; do
        # shellcheck disable=SC2086
        run process_is_running ${arguments}
        [ "$status" -eq 1 ]
        [ "$output" = "error: process_is_running requires a process id" ]
    done
}

@test "internal error: process_is_running is false for a process id that does not exist" {
    run process_is_running 4194303
    [ "$status" -eq 1 ]
    [ -z "$output" ]
}

@test "internal error: process_is_running is false for a process that has ended but is not collected" {
    make_tool_exit_with dnsmasq 0
    run bash -c '
        source "$1"
        set -m
        dnsmasq > /dev/null 2>&1 3>&- &
        ended_process_id=$!
        while kill -0 "${ended_process_id}" 2>/dev/null && [[ "$(ps -o stat= -p "${ended_process_id}")" != Z* ]]; do
            read -r -t 0.1 <> "$2" || true
        done
        process_is_running "${ended_process_id}"
    ' bash "${SCRIPT_COPY}" "${STUB_STATE}/pause.fifo"
    [ "$status" -eq 1 ]
}

@test "correct behaviour: process_is_running is true for a process that runs" {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    run process_is_running "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# --- wait_for_process_to_end ---

@test "incorrect input: wait_for_process_to_end rejects zero arguments, two arguments and a non-numeric id" {
    local arguments
    for arguments in "" "1 2" "abc"; do
        # shellcheck disable=SC2086
        run wait_for_process_to_end ${arguments}
        [ "$status" -eq 1 ]
        [ "$output" = "error: wait_for_process_to_end requires a process id" ]
    done
}

@test "internal error: wait_for_process_to_end returns 1 when the process still runs after the polls" {
    start_held_dnsmasq_with_pid_file
    run wait_for_process_to_end "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [ "$status" -eq 1 ]
    [ -z "$output" ]
}

@test "correct behaviour: wait_for_process_to_end returns 0 at once for a process id that does not exist" {
    run wait_for_process_to_end 4194303
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: wait_for_process_to_end returns 0 for a process that ends during the polls" {
    start_held_dnsmasq_with_pid_file
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    kill -KILL "${held_process_id}"
    run wait_for_process_to_end "${held_process_id}"
    [ "$status" -eq 0 ]
}

# --- stop_process ---

@test "incorrect input: stop_process rejects a wrong number of arguments and empty arguments" {
    local arguments
    for arguments in "" "dnsmasq" "dnsmasq 1 2" " 1"; do
        # shellcheck disable=SC2086
        run stop_process ${arguments}
        [ "$status" -eq 1 ]
        [ "$output" = "error: stop_process requires a process name and a process id" ]
    done
    run stop_process dnsmasq ""
    [ "$status" -eq 1 ]
    [ "$output" = "error: stop_process requires a process name and a process id" ]
}

stop_a_held_process() {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    local held_process_id=$!
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    stop_process dnsmasq "${held_process_id}"
    echo "${held_process_id}"
}

stop_a_process_that_has_ended_with_status_three() {
    make_tool_exit_with dnsmasq 3
    dnsmasq > /dev/null 2>&1 3>&- &
    local ended_process_id=$!
    wait_until process_has_ended "${ended_process_id}"
    stop_process dnsmasq "${ended_process_id}"
}

stop_a_process_that_has_been_collected() {
    dnsmasq > /dev/null 2>&1 3>&- &
    local collected_process_id=$!
    wait "${collected_process_id}"
    stop_process dnsmasq "${collected_process_id}"
}

stop_a_held_process_that_cannot_be_signalled() {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    local held_process_id=$!
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    kill() {
        if [[ "$1" == -0 ]]; then
            builtin kill "$@"
        else
            return 1
        fi
    }
    local status=0
    stop_process dnsmasq "${held_process_id}" || status=$?
    unset -f kill
    kill -KILL "${held_process_id}"
    return "${status}"
}

# The signals are accepted and do nothing, as for a process that nothing can end.
stop_a_held_process_that_survives_every_signal() {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    local held_process_id=$!
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    kill() {
        if [[ "$1" == -0 ]]; then
            builtin kill "$@"
        else
            return 0
        fi
    }
    local status=0
    stop_process dnsmasq "${held_process_id}" || status=$?
    unset -f kill
    kill -KILL "${held_process_id}"
    return "${status}"
}

stop_a_held_process_that_ignores_term() {
    : > "${STUB_STATE}/dnsmasq.ignore_term"
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    local held_process_id=$!
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    stop_process dnsmasq "${held_process_id}"
}

@test "internal error: stop_process warns about a process that could not be signalled" {
    run stop_a_held_process_that_cannot_be_signalled
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not stop dnsmasq"* ]]
}

@test "internal error: stop_process warns about a process that survives TERM and KILL" {
    run stop_a_held_process_that_survives_every_signal
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: dnsmasq ignored TERM, sending KILL"* ]]
    [[ "$output" == *"warning: could not stop dnsmasq" ]]
}

@test "internal error: stop_process reports the exit status of a process that had already ended with an error" {
    run stop_a_process_that_has_ended_with_status_three
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: dnsmasq had stopped with exit status 3"* ]]
}

@test "correct behaviour: stop_process stops a running process with TERM and waits for it" {
    run stop_a_held_process
    [ "$status" -eq 0 ]
    [ "${#lines[@]}" -eq 1 ]
    process_has_ended "${lines[0]}"
}

@test "correct behaviour: stop_process sends KILL to a child that ignores TERM and says so" {
    run stop_a_held_process_that_ignores_term
    [ "$status" -eq 0 ]
    [ "$output" = "warning: dnsmasq ignored TERM, sending KILL" ]
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
}

@test "correct behaviour: stop_process sends KILL to a process that is not a child and ignores TERM" {
    : > "${STUB_STATE}/dnsmasq.ignore_term"
    start_held_dnsmasq_with_pid_file
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    run bash -c 'source "$1"; stop_process dnsmasq "$2"' bash "${SCRIPT_COPY}" "${held_process_id}"
    [ "$status" -eq 0 ]
    [ "$output" = "warning: dnsmasq ignored TERM, sending KILL" ]
    process_has_ended "${held_process_id}"
}

@test "correct behaviour: stop_process does nothing for a process that was stopped and collected already" {
    run stop_a_process_that_has_been_collected
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: stop_process stops a process that is not a child of the shell and waits until it is gone" {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    run bash -c 'source "$1"; stop_process dnsmasq "$2"' bash "${SCRIPT_COPY}" "${held_process_id}"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    process_has_ended "${held_process_id}"
}

# --- stop_dnsmasq ---

@test "incorrect input: stop_dnsmasq rejects extra arguments" {
    assert_rejects_extra_arguments stop_dnsmasq
}

@test "internal error: stop_dnsmasq warns about a pid file that does not hold a process id" {
    echo "not a number" > "${TEST_PID_FILE}"
    run stop_dnsmasq
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: ${TEST_PID_FILE} does not hold a process id, so no dnsmasq was stopped" ]]
}

@test "internal error: stop_dnsmasq warns about a pid file that cannot be read" {
    mkdir "${TEST_PID_FILE}"
    run stop_dnsmasq
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not read ${TEST_PID_FILE}"* ]]
}

@test "correct behaviour: stop_dnsmasq never signals a live process that is not dnsmasq and drops the pid file" {
    # The process id is that of this test, so a signal to it would end the test.
    echo "$$" > "${TEST_PID_FILE}"
    run stop_dnsmasq
    [ "$status" -eq 0 ]
    [[ "$output" == *", not our dnsmasq, not signalled" ]]
    assert_call_logged "rm -f ${TEST_PID_FILE}"
}

@test "internal error: stop_dnsmasq fails when the stale pid file of another process cannot be removed" {
    echo "$$" > "${TEST_PID_FILE}"
    make_call_fail rm "-f *"
    run stop_dnsmasq
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not remove ${TEST_PID_FILE}" ]]
}

@test "correct behaviour: stop_dnsmasq never signals a process called dnsmasq that lacks the pid file option" {
    make_call_hold dnsmasq "*"
    dnsmasq --pid-file="${BATS_TEST_TMPDIR}/other.pid" > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    local other_process_id
    other_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    echo "${other_process_id}" > "${TEST_PID_FILE}"
    run bash -c 'source "$1"; stop_dnsmasq' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    assert_call_logged "rm -f ${TEST_PID_FILE}"
    process_is_still_running "${other_process_id}"
}

@test "internal error: stop_dnsmasq reports a dnsmasq that cannot be stopped" {
    start_held_dnsmasq_with_pid_file
    kill() {
        if [[ "$1" == -0 ]]; then
            builtin kill "$@"
        else
            return 1
        fi
    }
    run stop_dnsmasq
    unset -f kill
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not stop dnsmasq"* ]]
    process_is_still_running "$(<"${STUB_STATE}/dnsmasq.process_id")"
}

@test "correct behaviour: stop_dnsmasq does nothing, without a message, when there is no pid file" {
    run stop_dnsmasq
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_nothing_called
}

@test "correct behaviour: stop_dnsmasq does nothing for a pid file of a process that has gone" {
    echo "4194303" > "${TEST_PID_FILE}"
    run stop_dnsmasq
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: stop_dnsmasq stops the dnsmasq that the pid file names, which is not its child" {
    start_held_dnsmasq_with_pid_file
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    [ "$(<"${TEST_PID_FILE}")" = "${held_process_id}" ]
    run bash -c 'source "$1"; stop_dnsmasq' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    process_has_ended "${held_process_id}"
}

# --- process_uses_pid_file and process_is_child_of_this_shell ---

@test "incorrect input: process_uses_pid_file and process_is_child_of_this_shell reject a missing or bad id" {
    local function_name
    for function_name in process_uses_pid_file process_is_child_of_this_shell; do
        run "${function_name}"
        [ "$status" -eq 1 ]
        [ "$output" = "error: ${function_name} requires a process id" ]
        run "${function_name}" abc
        [ "$status" -eq 1 ]
        [ "$output" = "error: ${function_name} requires a process id" ]
    done
}

@test "correct behaviour: process_uses_pid_file is false for this test and true for a dnsmasq with the pid file" {
    run process_uses_pid_file "$$"
    [ "$status" -eq 1 ]
    start_held_dnsmasq_with_pid_file
    run process_uses_pid_file "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [ "$status" -eq 0 ]
}

@test "correct behaviour: process_is_child_of_this_shell is true for a child, false for this shell and a gone process" {
    make_call_hold dnsmasq "*"
    dnsmasq > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    run process_is_child_of_this_shell "$!"
    [ "$status" -eq 0 ]
    run process_is_child_of_this_shell "$$"
    [ "$status" -eq 1 ]
    run process_is_child_of_this_shell 4194303
    [ "$status" -eq 1 ]
}

# --- stop_unrecorded_dnsmasq ---

@test "incorrect input: stop_unrecorded_dnsmasq rejects extra arguments" {
    assert_rejects_extra_arguments stop_unrecorded_dnsmasq
}

@test "correct behaviour: stop_unrecorded_dnsmasq does nothing when no dnsmasq was started" {
    DNSMASQ_PROCESS_ID=""
    run stop_unrecorded_dnsmasq
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: stop_unrecorded_dnsmasq never signals a process that is not a child and lacks the option" {
    DNSMASQ_PROCESS_ID="$$"
    run stop_unrecorded_dnsmasq
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: stop_dnsmasq stops its own child that has not written the pid file yet" {
    : > "${STUB_STATE}/dnsmasq.delay_pid_file"
    start_dnsmasq
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    [[ ! -e "${TEST_PID_FILE}" ]]
    stop_dnsmasq
    process_has_ended "${DNSMASQ_PROCESS_ID}"
}

# --- remove_stale_state ---

@test "incorrect input: remove_stale_state rejects extra arguments" {
    assert_rejects_extra_arguments remove_stale_state
}

@test "internal error: remove_stale_state stops when a stale dnsmasq cannot be stopped, before it changes anything" {
    mkdir "${TEST_PID_FILE}"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not stop a stale dnsmasq" ]]
    assert_nothing_called
}

@test "internal error: remove_stale_state stops when nmcli cannot tell whether a profile exists" {
    make_call_fail nmcli "connection show*" 1
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not check for a stale profile box-quarantine" ]]
    assert_call_not_logged "iptables -S BOX_QUARANTINE"
}

@test "internal error: remove_stale_state stops when a stale profile cannot be deleted" {
    profile_is_present
    make_call_fail nmcli "connection delete*"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not delete the stale profile box-quarantine" ]]
}

@test "internal error: remove_stale_state stops when iptables cannot tell whether a chain exists" {
    make_call_fail iptables "-S*" 4
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove every stale firewall rule" ]]
}

@test "internal error: remove_stale_state stops when stale rules cannot be removed" {
    firewall_is_set_up
    make_call_fail iptables "-F*"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove every stale firewall rule" ]]
}

@test "internal error: remove_stale_state stops when a stale lease file cannot be removed" {
    make_call_fail rm "-f *"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove a stale ${RUN_DIRECTORY}/box-quarantine.leases or"* ]]
    assert_call_not_logged "nmcli connection show box-quarantine"
}

@test "correct behaviour: remove_stale_state removes the forwarding rules that outlived their chain" {
    firewall_is_set_up
    iptables -F BOX_QUARANTINE
    iptables -D INPUT -i eno1 -j BOX_QUARANTINE
    iptables -X BOX_QUARANTINE
    run remove_stale_state
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
}

@test "correct behaviour: remove_stale_state removes a stale lease file and a stale pid file" {
    echo "4194303" > "${TEST_PID_FILE}"
    echo "0 aa:bb:cc:dd:ee:ff 192.168.77.14 box *" > "${RUN_DIRECTORY}/box-quarantine.leases"
    run remove_stale_state
    [ "$status" -eq 0 ]
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "correct behaviour: remove_stale_state disconnects the device and removes a stale profile and stale rules" {
    profile_is_present
    firewall_is_set_up
    run remove_stale_state
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    {
        echo "${CLEANUP_FILES_CALL}"
        printf '%s\n' "nmcli connection show box-quarantine" "nmcli device disconnect eno1"
        printf '%s\n' "nmcli device set eno1 autoconnect no" "nmcli connection delete box-quarantine"
        expected_remove_firewall_calls
        expected_remove_temporary_drop_calls_without_drops
    } | assert_calls
    assert_nothing_left_behind
}

@test "correct behaviour: remove_stale_state stops a dnsmasq that a killed run left behind, before the rest" {
    start_held_dnsmasq_with_pid_file
    profile_is_present
    firewall_is_set_up
    run bash -c 'source "$1"; remove_stale_state' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [[ ! -s "${STUB_STATE}/violations" ]]
    assert_nothing_left_behind
}

@test "correct behaviour: remove_stale_state does nothing when no quarantine was left" {
    run remove_stale_state
    [ "$status" -eq 0 ]
    {
        printf '%s\n' "${CLEANUP_FILES_CALL}" "nmcli connection show box-quarantine"
        expected_remove_firewall_calls_without_a_chain
        expected_remove_temporary_drop_calls_without_drops
    } | assert_calls
}

# --- remove_quarantine ---

@test "incorrect input: remove_quarantine rejects extra arguments" {
    assert_rejects_extra_arguments remove_quarantine
}

@test "internal error: remove_quarantine keeps the firewall rules when the profile cannot be deleted" {
    profile_is_present
    firewall_is_set_up
    make_call_fail nmcli "connection delete*"
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"could not delete profile box-quarantine, so the firewall rules stay and eno1 stays isolated"* ]]
    [[ "$output" == *'run "nmcli connection delete box-quarantine"'* ]]
    assert_call_not_logged "iptables -D INPUT -i eno1 -j BOX_QUARANTINE"
    assert_call_not_logged "ip6tables -D INPUT -i eno1 -j BOX_QUARANTINE"
    [[ -s "${STUB_STATE}/iptables.rules" ]]
    [[ -s "${STUB_STATE}/ip6tables.rules" ]]
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "internal error: remove_quarantine keeps the firewall rules when NetworkManager does not answer" {
    firewall_is_set_up
    make_call_fail nmcli "device set*" 8
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not switch off autoconnect on eno1"* ]]
    [[ -s "${STUB_STATE}/iptables.rules" ]]
}

@test "internal error: remove_quarantine warns about firewall rules that cannot be removed and carries on" {
    profile_is_present
    firewall_is_set_up
    make_call_fail iptables "-F*"
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: firewall rules can remain, examine them with iptables -S"* ]]
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "internal error: remove_quarantine carries on when the pid file names a process that is not dnsmasq" {
    echo "$$" > "${TEST_PID_FILE}"
    profile_is_present
    firewall_is_set_up
    run remove_quarantine
    [ "$status" -eq 0 ]
    [[ "$output" == *", not our dnsmasq, not signalled"* ]]
    assert_nothing_left_behind
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "internal error: remove_quarantine warns about files that cannot be removed" {
    make_call_fail rm "-f *"
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: could not remove ${RUN_DIRECTORY}/box-quarantine.leases or"* ]]
    [[ "$output" == *"${RUN_DIRECTORY}/box-quarantine.pid"* ]]
}

@test "correct behaviour: remove_quarantine removes forwarding rules that outlived their chain" {
    profile_is_present
    firewall_is_set_up
    iptables -F BOX_QUARANTINE
    iptables -D INPUT -i eno1 -j BOX_QUARANTINE
    iptables -X BOX_QUARANTINE
    run remove_quarantine
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
}

@test "correct behaviour: remove_quarantine deletes a profile although nmcli reported none a moment before" {
    run remove_quarantine
    [ "$status" -eq 0 ]
    assert_call_logged "nmcli connection delete box-quarantine"
}

@test "internal error: remove_quarantine carries on after a failed write to a closed terminal under errexit" {
    profile_is_present
    firewall_is_set_up
    run bash -c 'set -euo pipefail; source "$1"; remove_quarantine >&-' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "correct behaviour: remove_quarantine ignores INT, TERM, HUP and PIPE while it runs" {
    run bash -c '
        source "$1"
        nmcli() { trap -p; }
        remove_profile() { trap -p; }
        remove_quarantine
    ' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"trap -- '' SIGINT"* ]]
    [[ "$output" == *"trap -- '' SIGTERM"* ]]
    [[ "$output" == *"trap -- '' SIGHUP"* ]]
    [[ "$output" == *"trap -- '' SIGPIPE"* ]]
}

@test "correct behaviour: remove_quarantine stops the processes, then removes the profile, the rules and the files" {
    profile_is_present
    firewall_is_set_up
    run remove_quarantine
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = "Restoring eno1." ]
    [ "${lines[1]}" = "${UNPLUG_MESSAGE}" ]
    [ "${#lines[@]}" -eq 2 ]
    {
        printf '%s\n' "nmcli device disconnect eno1" "nmcli device set eno1 autoconnect no"
        echo "nmcli connection delete box-quarantine"
        expected_remove_firewall_calls
        expected_remove_temporary_drop_calls_without_drops
        echo "${CLEANUP_FILES_CALL}"
    } | assert_calls
    assert_nothing_left_behind
}

@test "correct behaviour: remove_quarantine stops the dnsmasq of the pid file before it removes anything" {
    start_held_dnsmasq_with_pid_file
    profile_is_present
    firewall_is_set_up
    run bash -c 'source "$1"; remove_quarantine' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [[ "$output" != *warning* ]]
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    [[ ! -s "${STUB_STATE}/violations" ]]
    assert_nothing_left_behind
}

@test "correct behaviour: remove_quarantine names the interface of the option in the last message" {
    INTERFACE=enp3s0
    run remove_quarantine
    [ "${lines[0]}" = "Restoring enp3s0." ]
    [ "${lines[-1]}" = 'Unplug the box, then run "nmcli device connect enp3s0" to use the port normally again.' ]
    assert_call_not_logged "nmcli device disconnect eno1"
}

@test "correct behaviour: remove_quarantine only removes the files when nothing else is left" {
    run remove_quarantine
    [ "$status" -eq 0 ]
    {
        printf '%s\n' "nmcli device disconnect eno1" "nmcli device set eno1 autoconnect no"
        echo "nmcli connection delete box-quarantine"
        expected_remove_firewall_calls_without_a_chain
        expected_remove_temporary_drop_calls_without_drops
        echo "${CLEANUP_FILES_CALL}"
    } | assert_calls
}

# --- start_dnsmasq ---

@test "incorrect input: start_dnsmasq rejects extra arguments" {
    assert_rejects_extra_arguments start_dnsmasq
}

@test "correct behaviour: start_dnsmasq runs dnsmasq in the background and offers the host as router and DNS server" {
    start_dnsmasq
    wait "${DNSMASQ_PROCESS_ID}"
    echo "${DNSMASQ_CALL}" | assert_calls
}

# --- fail_because_dnsmasq_stopped ---

@test "incorrect input: fail_because_dnsmasq_stopped rejects extra arguments" {
    assert_rejects_extra_arguments fail_because_dnsmasq_stopped
}

@test "internal error: fail_because_dnsmasq_stopped refuses to wait when dnsmasq was not started" {
    run fail_because_dnsmasq_stopped
    [ "$status" -eq 1 ]
    [ "$output" = "error: dnsmasq was not started" ]
}

start_dnsmasq_and_report_its_end() {
    start_dnsmasq
    fail_because_dnsmasq_stopped
}

@test "correct behaviour: fail_because_dnsmasq_stopped reports the exit status of a dnsmasq that stops by itself" {
    make_tool_exit_with dnsmasq 3
    run start_dnsmasq_and_report_its_end
    [ "$status" -eq 1 ]
    [ "$output" = "error: dnsmasq stopped by itself with exit status 3" ]
}

@test "correct behaviour: fail_because_dnsmasq_stopped also reports a dnsmasq that stops by itself with status 0" {
    run start_dnsmasq_and_report_its_end
    [ "$status" -eq 1 ]
    [ "$output" = "error: dnsmasq stopped by itself with exit status 0" ]
}

# --- wait_for_monitor_turn ---

# Runs wait_for_monitor_turn in a shell of its own, with the option as $1 (true or false). The standard input is the
# redirection of the call.
turn_with_option() {
    bash -c '
        source "$1"
        STOP_WHEN_INPUT_CLOSES="$2"
        wait_for_monitor_turn
    ' bash "${SCRIPT_COPY}" "$1"
}

@test "incorrect input: wait_for_monitor_turn rejects extra arguments" {
    assert_rejects_extra_arguments wait_for_monitor_turn
}

@test "internal error: wait_for_monitor_turn stops when standard input cannot be read for another reason" {
    STOP_WHEN_INPUT_CLOSES=true
    read() { return 2; }
    run wait_for_monitor_turn
    unset -f read
    [ "$status" -eq 1 ]
    [ "$output" = "error: could not read standard input, status 2" ]
}

@test "correct behaviour: wait_for_monitor_turn without the option waits one turn and never reads standard input" {
    run bash -c 'source "$1"; wait_for_monitor_turn; echo "turn ended with $?"; cat' bash "${SCRIPT_COPY}" \
        <<< "kept for the next reader"
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = "turn ended with 0" ]
    [ "${lines[1]}" = "kept for the next reader" ]
}

@test "correct behaviour: wait_for_monitor_turn without the option does not notice a closed standard input" {
    run turn_with_option false < /dev/null
    [ "$status" -eq 0 ]
    run turn_with_option false <&-
    [ "$status" -eq 0 ]
}

@test "correct behaviour: wait_for_monitor_turn with the option returns 1 at the end of standard input" {
    run turn_with_option true < /dev/null
    [ "$status" -eq 1 ]
    [ -z "$output" ]
}

@test "correct behaviour: wait_for_monitor_turn with the option treats a time-out as a normal turn" {
    run turn_with_option true <> "${STUB_STATE}/pause.fifo"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "correct behaviour: wait_for_monitor_turn with the option ignores data that arrives" {
    run turn_with_option true <<< "ignored data"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# --- monitor_quarantine ---

# dnsmasq may still run after the monitor ends, and it would hold the pipe of "run" open for ever, so the output goes to a
# file. Sets MONITOR_STATUS and MONITOR_OUTPUT.
run_monitor_with_input() {
    MONITOR_OUTPUT="${BATS_TEST_TMPDIR}/monitor.output"
    MONITOR_STATUS=0
    bash -c '
        source "$1"
        STOP_WHEN_INPUT_CLOSES=true
        start_dnsmasq
        monitor_quarantine
    ' bash "${SCRIPT_COPY}" > "${MONITOR_OUTPUT}" 2>&1 3>&- || MONITOR_STATUS=$?
}

# The standard input is a process that ends after about two seconds, which is the end of file that the loop sees.
run_monitor_for_two_seconds() {
    run_monitor_with_input < <(read -r -t 2 <> "${STUB_STATE}/pause.fifo" 3>&- || true)
}

@test "incorrect input: monitor_quarantine rejects extra arguments" {
    assert_rejects_extra_arguments monitor_quarantine
}

@test "internal error: monitor_quarantine refuses to run when dnsmasq was not started" {
    run monitor_quarantine
    [ "$status" -eq 1 ]
    [ "$output" = "error: dnsmasq was not started" ]
}

@test "internal error: monitor_quarantine reports a dnsmasq that stops by itself" {
    make_tool_exit_with dnsmasq 3
    run bash -c 'source "$1"; start_dnsmasq; monitor_quarantine' bash "${SCRIPT_COPY}"
    [ "$status" -eq 1 ]
    [ "$output" = "error: dnsmasq stopped by itself with exit status 3" ]
}

@test "correct behaviour: monitor_quarantine with the option ends with status 0 at the end of standard input" {
    make_call_hold dnsmasq "*"
    run_monitor_with_input < /dev/null
    [ "${MONITOR_STATUS}" -eq 0 ]
    [ "$(<"${MONITOR_OUTPUT}")" = "Standard input was closed. The quarantine ends." ]
}

@test "correct behaviour: monitor_quarantine restores a missing rule after a few turns, with one warning" {
    firewall_is_set_up
    snapshot_firewall_rules
    iptables -D FORWARD -i eno1 -j DROP
    ip6tables -D BOX_QUARANTINE -j DROP
    make_call_hold dnsmasq "*"
    run_monitor_for_two_seconds
    [ "${MONITOR_STATUS}" -eq 0 ]
    [ "$(grep -c -- "^${RESTORED_WARNING}\$" "${MONITOR_OUTPUT}")" -eq 1 ]
    assert_firewall_rules_match_snapshot
}

@test "correct behaviour: the script checks the firewall every 3 seconds, which is 30 turns of 0.1 seconds" {
    grep -qx 'readonly MONITOR_TURNS_PER_FIREWALL_CHECK=30' "${SCRIPT_PATH}"
}

# --- wait_for_link ---

@test "incorrect input: wait_for_link rejects extra arguments" {
    assert_rejects_extra_arguments wait_for_link
}

@test "internal error: wait_for_link stops when nmcli cannot read the device state" {
    make_call_fail nmcli "-g*"
    run wait_for_link
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not read the state of eno1" ]]
    assert_call_not_logged "sleep 1"
}

@test "correct behaviour: wait_for_link polls until the device is no longer unavailable" {
    printf '%s\n' "20 (unavailable)" "20 (unavailable)" "100 (connected)" > "${STUB_STATE}/device_states"
    run wait_for_link
    [ "$status" -eq 0 ]
    [[ "$output" == "Waiting for a link on eno1. Connect the cable and power on the box." ]]
    printf '%s\n' \
        "nmcli -g GENERAL.STATE device show eno1" \
        "sleep 1" \
        "nmcli -g GENERAL.STATE device show eno1" \
        "sleep 1" \
        "nmcli -g GENERAL.STATE device show eno1" | assert_calls
}

@test "correct behaviour: wait_for_link does not sleep when the link is already up" {
    run wait_for_link
    [ "$status" -eq 0 ]
    echo "nmcli -g GENERAL.STATE device show eno1" | assert_calls
}

# --- wait_one_second and exit_because_standard_input_closed ---

@test "incorrect input: wait_one_second and exit_because_standard_input_closed reject extra arguments" {
    assert_rejects_extra_arguments wait_one_second
    assert_rejects_extra_arguments exit_because_standard_input_closed
}

@test "internal error: wait_one_second stops the script when sleep fails" {
    make_call_fail sleep "1"
    run bash -c 'set -euo pipefail; source "$1"; STOP_WHEN_INPUT_CLOSES=false; wait_one_second; echo continued' \
        bash "${SCRIPT_COPY}"
    [ "$status" -eq 1 ]
    [[ "$output" != *continued* ]]
}

@test "correct behaviour: wait_one_second sleeps one second without the option" {
    STOP_WHEN_INPUT_CLOSES=false
    run wait_one_second
    [ "$status" -eq 0 ]
    echo "sleep 1" | assert_calls
}

@test "correct behaviour: wait_one_second returns after one second with the option while standard input stays open" {
    STOP_WHEN_INPUT_CLOSES=true
    open_main_input
    run wait_one_second <&7
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_call_not_logged "sleep 1"
}

@test "correct behaviour: wait_one_second exits with 0 at the end of standard input with the option" {
    STOP_WHEN_INPUT_CLOSES=true
    run bash -c 'source "$1"; STOP_WHEN_INPUT_CLOSES=true; wait_one_second; echo continued' bash "${SCRIPT_COPY}" < /dev/null
    [ "$status" -eq 0 ]
    [ "$output" = "Standard input was closed. The quarantine ends." ]
}

@test "correct behaviour: exit_because_standard_input_closed exits with 0 even when the message cannot be written" {
    run bash -c 'source "$1"; exit_because_standard_input_closed >&-; echo continued' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
}

# --- tell_watchdog ---

@test "incorrect input: tell_watchdog rejects zero arguments, two arguments and an empty message" {
    run tell_watchdog
    [ "$status" -eq 1 ]
    [ "$output" = "error: tell_watchdog requires exactly one non-empty message" ]
    run tell_watchdog "first" "second"
    [ "$status" -eq 1 ]
    [ "$output" = "error: tell_watchdog requires exactly one non-empty message" ]
    run tell_watchdog ""
    [ "$status" -eq 1 ]
    [ "$output" = "error: tell_watchdog requires exactly one non-empty message" ]
}

@test "internal error: tell_watchdog returns 1 with a message when the pipe cannot be written to" {
    run tell_watchdog "finished"
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not write to the watchdog" ]]
}

@test "correct behaviour: tell_watchdog writes one line to the pipe of the watchdog" {
    run bash -c 'source "$1"; exec 201> "$2"; tell_watchdog "dnsmasq 5"' bash "${SCRIPT_COPY}" "${BATS_TEST_TMPDIR}/pipe"
    [ "$status" -eq 0 ]
    [ "$(<"${BATS_TEST_TMPDIR}/pipe")" = "dnsmasq 5" ]
}

# --- start_watchdog ---

@test "incorrect input: start_watchdog rejects extra arguments" {
    assert_rejects_extra_arguments start_watchdog
}

@test "internal error: start_watchdog stops when the watchdog is not running" {
    local failing_bin="${BATS_TEST_TMPDIR}/failing_bin"
    mkdir -p "${failing_bin}"
    printf '#!/usr/bin/env bash\nexit 1\n' > "${failing_bin}/setsid"
    chmod +x "${failing_bin}/setsid"
    tell_watchdog() { return 1; }
    PATH="${failing_bin}:${PATH}" run start_watchdog
    [ "$status" -eq 1 ]
    [ "$output" = "error: the watchdog is not running" ]
}

@test "correct behaviour: start_watchdog hands the interface to the watchdog, which cleans up with it" {
    INTERFACE=enp3s0
    profile_is_present
    start_watchdog
    wait_until watchdog_is_running
    exec 201>&-
    wait_until watchdog_has_ended
    assert_call_logged "nmcli device disconnect enp3s0"
    assert_call_not_logged "nmcli device disconnect eno1"
}

@test "correct behaviour: start_watchdog starts a watchdog that ends silently after a finished report" {
    start_watchdog
    wait_until watchdog_is_running
    tell_watchdog finished
    wait_until watchdog_has_ended
    assert_nothing_called
}

@test "correct behaviour: the watchdog runs in a session of its own, holds the lock and ignores INT, TERM and HUP" {
    acquire_quarantine_lock
    start_watchdog
    wait_until watchdog_is_running
    local watchdog_id
    watchdog_id="$(watchdog_process_id)"
    [ "$(session_of "${watchdog_id}")" != "$(session_of "$$")" ]
    process_holds_file "${watchdog_id}" "${TEST_LOCK_FILE}"
    kill -INT "${watchdog_id}"
    kill -TERM "${watchdog_id}"
    kill -HUP "${watchdog_id}"
    pause_briefly
    pause_briefly
    watchdog_is_running
    tell_watchdog finished
    wait_until watchdog_has_ended
    assert_nothing_called
}

# --- run_watchdog ---

@test "incorrect input: run_watchdog rejects extra arguments" {
    assert_rejects_extra_arguments run_watchdog
}

@test "incorrect input: run_watchdog refuses an interface name of the wrong shape or none, before it does anything" {
    run bash -c 'source "$1"; INTERFACE="bad name"; printf "%s\n" "finished" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 1 ]
    [ "$output" = "${INVALID_NAME_MESSAGE}" ]
    run bash -c 'unset INTERFACE; source "$1"; printf "%s\n" "finished" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 1 ]
    [ "$output" = "${INVALID_NAME_MESSAGE}" ]
    assert_nothing_called
}

@test "internal error: run_watchdog warns about an unknown report and carries on" {
    run bash -c 'source "$1"; printf "%s\n" "nonsense" "dnsmasq x" "finished" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"warning: the watchdog ignored an unknown report: nonsense"* ]]
    [[ "$output" == *"warning: the watchdog ignored an unusable dnsmasq report: dnsmasq x"* ]]
    assert_nothing_called
}

@test "correct behaviour: run_watchdog changes nothing after a finished report" {
    run bash -c 'source "$1"; printf "%s\n" "started" "finished" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
    assert_nothing_called
}

@test "correct behaviour: run_watchdog cleans up when the pipe ends without a finished report" {
    profile_is_present
    firewall_is_set_up
    run bash -c 'source "$1"; printf "%s\n" "started" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"The quarantine script ended without a clean-up. The watchdog cleans up now."* ]]
    [[ "$output" == *"${UNPLUG_MESSAGE}"* ]]
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: run_watchdog stops a dnsmasq from the pid file although nobody reported it" {
    start_held_dnsmasq_with_pid_file
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    run bash -c 'source "$1"; printf "%s\n" "started" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    process_has_ended "${held_process_id}"
    [[ ! -s "${STUB_STATE}/violations" ]]
}

@test "correct behaviour: run_watchdog stops the dnsmasq that main reported before it wrote its pid file" {
    : > "${STUB_STATE}/dnsmasq.delay_pid_file"
    dnsmasq --pid-file="${TEST_PID_FILE}" > /dev/null 2>&1 3>&- &
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    local held_process_id
    held_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    [[ ! -e "${TEST_PID_FILE}" ]]
    run bash -c 'source "$1"; printf "%s\n" "started" "dnsmasq $2" | run_watchdog' \
        bash "${SCRIPT_COPY}" "${held_process_id}"
    [ "$status" -eq 0 ]
    process_has_ended "${held_process_id}"
    [[ ! -s "${STUB_STATE}/violations" ]]
}

@test "correct behaviour: run_watchdog leaves a dnsmasq alone after a finished report" {
    start_held_dnsmasq_with_pid_file
    run bash -c 'source "$1"; printf "%s\n" "started" "finished" | run_watchdog' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    process_is_still_running "$(<"${STUB_STATE}/dnsmasq.process_id")"
}

@test "correct behaviour: run_watchdog ignores INT, TERM, HUP and PIPE before it cleans up" {
    run bash -c '
        source "$1"
        remove_quarantine() { trap -p; }
        printf "%s\n" "started" | run_watchdog
    ' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    [[ "$output" == *"trap -- '' SIGINT"* ]]
    [[ "$output" == *"trap -- '' SIGTERM"* ]]
    [[ "$output" == *"trap -- '' SIGHUP"* ]]
    [[ "$output" == *"trap -- '' SIGPIPE"* ]]
}

# --- finish_quarantine ---

@test "incorrect input: finish_quarantine rejects extra arguments" {
    assert_rejects_extra_arguments finish_quarantine
}

@test "internal error: finish_quarantine still succeeds when the watchdog cannot be told" {
    run finish_quarantine
    [ "$status" -eq 0 ]
    [[ "$output" == *"error: could not write to the watchdog"* ]]
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "correct behaviour: finish_quarantine cleans up, then tells the watchdog that it has finished" {
    profile_is_present
    firewall_is_set_up
    run bash -c 'source "$1"; exec 201> "$2"; finish_quarantine' bash "${SCRIPT_COPY}" "${BATS_TEST_TMPDIR}/pipe"
    [ "$status" -eq 0 ]
    [ "${lines[0]}" = "Restoring eno1." ]
    [ "$(<"${BATS_TEST_TMPDIR}/pipe")" = "finished" ]
    assert_nothing_left_behind
}

@test "internal error: finish_quarantine exits with 3 after a failed clean-up, but still tells the watchdog" {
    profile_is_present
    firewall_is_set_up
    make_call_fail nmcli "connection delete*"
    run bash -c 'source "$1"; exec 201> "$2"; finish_quarantine' bash "${SCRIPT_COPY}" "${BATS_TEST_TMPDIR}/pipe"
    [ "$status" -eq 3 ]
    [ "$(<"${BATS_TEST_TMPDIR}/pipe")" = "finished" ]
}

# --- main ---

@test "incorrect input: main refuses missing, extra and misspelt arguments before it touches anything" {
    pretend_host_is_ready
    local usage="${USAGE_ERROR}"
    run main
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main --interface
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main --interface eno1 unexpected
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main eno1
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main --stop-when-input-closes --interface eno1
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main --interface eno1 --unknown
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    run main --interface eno1 --stop-when-input-closes --stop-when-input-closes
    [ "$status" -eq 1 ]
    [ "$output" = "${usage}" ]
    assert_nothing_called
    [[ ! -e "${TEST_LOCK_FILE}" ]]
}

@test "incorrect input: main checks the shape of the interface name before the user, the tools or the interface" {
    running_as_root() { return 1; }
    run main --interface "bad name"
    [ "$status" -eq 1 ]
    [ "$output" = "${INVALID_NAME_MESSAGE}" ]
    assert_nothing_called
    [[ ! -e "${TEST_LOCK_FILE}" ]]
}

@test "internal error: main stops before it touches anything when the interface does not exist" {
    running_as_root() { return 0; }
    run main --interface nosuch0
    [ "$status" -eq 1 ]
    [ "$output" = "error: interface nosuch0 does not exist" ]
    assert_nothing_called
    [[ ! -e "${TEST_LOCK_FILE}" ]]
}

@test "internal error: main stops before it touches anything when not root" {
    running_as_root() { return 1; }
    mkdir -p "${TEST_INTERFACE_DIRECTORY}"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [ "$output" = "error: run this script with sudo" ]
    assert_nothing_called
    [[ ! -e "${TEST_LOCK_FILE}" ]]
}

@test "internal error: a second main is refused and leaves the quarantine of the first one alone" {
    pretend_host_is_ready
    profile_is_present
    firewall_is_set_up
    local held_descriptor
    exec {held_descriptor}> "${TEST_LOCK_FILE}"
    flock --exclusive --nonblock "${held_descriptor}"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [ "$output" = "error: a quarantine is already running" ]
    assert_nothing_called
    [[ -e "${STUB_STATE}/profile" ]]
    [[ -s "${STUB_STATE}/iptables.rules" ]]
    [[ -s "${STUB_STATE}/ip6tables.rules" ]]
}

@test "internal error: main stops when a stale profile cannot be deleted" {
    pretend_host_is_ready
    profile_is_present
    make_call_fail nmcli "connection delete*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not delete the stale profile box-quarantine" ]]
    assert_call_not_logged "iptables -N BOX_QUARANTINE"
}

@test "internal error: main removes the partial firewall rules when the set-up stops halfway" {
    pretend_host_is_ready
    make_call_fail ip6tables "-I FORWARD -o*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ip6tables could not drop forwarding to eno1"* ]]
    [[ "$output" != *"warning"* ]]
    assert_call_not_logged "${PROFILE_ADD_CALL}"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "internal error: main removes everything when a new output step of the set-up fails, in each family" {
    local filter_command pattern
    for filter_command in iptables ip6tables; do
        for pattern in "-N BOX_QUARANTINE_OUTPUT" "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}" \
            "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}" "-A BOX_QUARANTINE_OUTPUT -j DROP" \
            "-I OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT"; do
            pretend_host_is_ready
            make_call_fail "${filter_command}" "${pattern}"
            run main --interface eno1
            [ "$status" -eq 1 ]
            [[ "$output" == *"error: ${filter_command} could not"* ]]
            [[ "$output" != *"warning"* ]]
            assert_call_not_logged "${PROFILE_ADD_CALL}"
            assert_call_logged "${CLEANUP_FILES_CALL}"
            assert_nothing_left_behind
            unlink "${STUB_STATE}/${filter_command}.fail_pattern"
            : > "${STUB_LOG}"
        done
    done
}

@test "internal error: main removes everything when the DHCP answer rule of the set-up fails" {
    pretend_host_is_ready
    make_call_fail iptables "-A BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: iptables could not allow DHCP answers in BOX_QUARANTINE_OUTPUT"* ]]
    assert_call_not_logged "${PROFILE_ADD_CALL}"
    assert_nothing_left_behind
}

@test "internal error: main removes the firewall rules when the profile cannot be created" {
    pretend_host_is_ready
    make_call_fail nmcli "connection add*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not create profile box-quarantine"* ]]
    assert_call_logged "iptables -X BOX_QUARANTINE"
    assert_call_logged "iptables -X BOX_QUARANTINE_OUTPUT"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "internal error: main removes the profile and the rules when no link state can be read" {
    pretend_host_is_ready
    make_call_fail nmcli "-g*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not read the state of eno1"* ]]
    assert_call_not_logged "nmcli connection up box-quarantine ifname eno1"
    assert_call_not_logged "${DNSMASQ_CALL}"
    assert_call_logged "nmcli device disconnect eno1"
    assert_nothing_left_behind
}

@test "internal error: main does not leave the port up without rules when the profile cannot be brought up" {
    pretend_host_is_ready
    make_call_fail nmcli "connection up*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not bring up profile box-quarantine"* ]]
    assert_call_not_logged "${DNSMASQ_CALL}"
    local disconnect_line first_rule_removal_line
    disconnect_line="$(first_line_of "nmcli device disconnect eno1")"
    first_rule_removal_line="$(first_line_of "iptables -D INPUT -i eno1 -j BOX_QUARANTINE")"
    [ "${disconnect_line}" -lt "${first_rule_removal_line}" ]
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: main adds the firewall rules before it creates the profile" {
    pretend_host_is_ready
    run main --interface eno1
    local last_rule_line profile_line
    last_rule_line="$(first_line_of "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT")"
    profile_line="$(first_line_of "${PROFILE_ADD_CALL}")"
    [ "${last_rule_line}" -lt "${profile_line}" ]
    # Every rule of the output chains, in both families, exists before the port can get its address.
    local call
    while read -r call; do
        [ "$(first_line_of "${call}")" -lt "${profile_line}" ]
    done < <(expected_add_firewall_calls)
}

@test "correct behaviour: main leaves the exact rule set in both families while the quarantine is active" {
    start_main_in_separate_process
    assert_exact_rule_set
    assert_exactly_one_copy_of_each_permanent_rule
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    assert_nothing_left_behind
}

@test "correct behaviour: main creates a profile that NetworkManager prefers on its own" {
    pretend_host_is_ready
    run main --interface eno1
    local add_line modify_line
    add_line="$(first_line_of "${PROFILE_ADD_CALL}")"
    modify_line="$(first_line_of "${PROFILE_MODIFY_CALL}")"
    [ "${add_line}" -lt "${modify_line}" ]
    [[ "${PROFILE_ADD_CALL}" == *"connection.autoconnect no" ]]
    [[ "${PROFILE_MODIFY_CALL}" == *"connection.autoconnect yes connection.autoconnect-priority 999" ]]
}

@test "internal error: main stops before it sets autoconnect when the profile cannot be created" {
    pretend_host_is_ready
    make_call_fail nmcli "connection add*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    assert_call_not_logged "${PROFILE_MODIFY_CALL}"
}

@test "internal error: main stops when the autoconnect of the profile cannot be set" {
    pretend_host_is_ready
    make_call_fail nmcli "connection modify*"
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not set the autoconnect of profile box-quarantine"* ]]
    assert_nothing_left_behind
}

@test "correct behaviour: main brings the profile up once the link is available, then starts dnsmasq" {
    pretend_host_is_ready
    printf '%s\n' "20 (unavailable)" "100 (connected)" > "${STUB_STATE}/device_states"
    run main --interface eno1
    [[ "$output" == *"Quarantine is active."* ]]
    local polls_done_line profile_up_line dnsmasq_line
    polls_done_line="$(first_line_of "sleep 1")"
    profile_up_line="$(first_line_of "nmcli connection up box-quarantine ifname eno1")"
    dnsmasq_line="$(first_line_of "${DNSMASQ_CALL}")"
    [ "${polls_done_line}" -lt "${profile_up_line}" ]
    [ "${profile_up_line}" -lt "${dnsmasq_line}" ]
}

@test "correct behaviour: main starts dnsmasq with the expected options" {
    pretend_host_is_ready
    run main --interface eno1
    assert_call_logged "${DNSMASQ_CALL}"
}

@test "correct behaviour: main prints the active message and says nothing about a capture" {
    pretend_host_is_ready
    run main --interface eno1
    [[ "$output" == *"${ACTIVE_MESSAGE}"* ]]
    [[ "$output" != *capture* ]]
}

@test "correct behaviour: main uses the interface of the option everywhere and never eno1" {
    TEST_INTERFACE=enp3s0
    pretend_host_is_ready
    run main --interface enp3s0
    [[ "$output" == *"Waiting for a link on enp3s0."* ]]
    [[ "$output" == *'run "nmcli device connect enp3s0" to use'* ]]
    assert_call_logged "iptables -I INPUT -i enp3s0 -j BOX_QUARANTINE"
    assert_call_logged "iptables -I FORWARD -o enp3s0 -j DROP"
    assert_call_logged "ip6tables -I FORWARD -i enp3s0 -j DROP"
    assert_call_logged "iptables -I OUTPUT -o enp3s0 -j BOX_QUARANTINE_OUTPUT"
    assert_call_logged "${PROFILE_ADD_CALL//eno1/enp3s0}"
    assert_call_logged "nmcli connection up box-quarantine ifname enp3s0"
    assert_call_logged "${DNSMASQ_CALL//eno1/enp3s0}"
    assert_call_logged "nmcli device disconnect enp3s0"
    assert_log_does_not_mention eno1
    [[ "$output" != *eno1* ]]
    assert_nothing_left_behind
}

@test "correct behaviour: main reports a dnsmasq that stops by itself, then removes the profile and the rules" {
    pretend_host_is_ready
    make_tool_exit_with dnsmasq 3
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: dnsmasq stopped by itself with exit status 3"* ]]
    [[ "$output" == *"Restoring eno1."* ]]
    local dnsmasq_line cleanup_line
    dnsmasq_line="$(first_line_of "${DNSMASQ_CALL}")"
    cleanup_line="$(first_line_of "nmcli connection delete box-quarantine")"
    [ "${dnsmasq_line}" -lt "${cleanup_line}" ]
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: main removes the profile and the rules on exit when dnsmasq fails" {
    pretend_host_is_ready
    make_call_fail dnsmasq "*" 4
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: dnsmasq stopped by itself with exit status 4"* ]]
    [[ "$output" == *"Restoring eno1."* ]]
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: main clears a stale profile and stale rules left by a killed run first" {
    pretend_host_is_ready
    profile_is_present
    firewall_is_set_up
    run main --interface eno1
    local stale_profile_line stale_rules_line new_chain_line new_profile_line
    stale_profile_line="$(first_line_of "nmcli connection delete box-quarantine")"
    stale_rules_line="$(first_line_of "iptables -X BOX_QUARANTINE")"
    new_chain_line="$(first_line_of "iptables -N BOX_QUARANTINE")"
    new_profile_line="$(first_line_of "${PROFILE_ADD_CALL}")"
    [ "${stale_profile_line}" -lt "${new_profile_line}" ]
    [ "${stale_rules_line}" -lt "${new_chain_line}" ]
    assert_nothing_left_behind
}

@test "correct behaviour: main ignores PIPE before it starts the watchdog, so a dead watchdog gives an error" {
    pretend_host_is_ready
    start_watchdog() { trap -p PIPE; exit 0; }
    run main --interface eno1
    [ "$status" -eq 0 ]
    [ "$output" = "trap -- '' SIGPIPE" ]
}

@test "correct behaviour: main starts the watchdog after it holds the lock and before it changes anything" {
    pretend_host_is_ready
    start_watchdog() {
        echo "start_watchdog" >> "${STUB_LOG}"
        if lock_is_free; then
            echo "the lock was free" >> "${STUB_LOG}"
        else
            echo "the lock was held" >> "${STUB_LOG}"
        fi
    }
    run main --interface eno1
    assert_call_logged "the lock was held"
    local watchdog_line first_call_line
    watchdog_line="$(first_line_of "start_watchdog")"
    first_call_line="$(first_line_of "nmcli connection show box-quarantine")"
    [ "${watchdog_line}" -lt "${first_call_line}" ]
}

@test "correct behaviour: main only tells the watchdog that it has finished, after the clean-up" {
    pretend_host_is_ready
    start_watchdog() { :; }
    tell_watchdog() { echo "told: $1" >> "${STUB_LOG}"; }
    run main --interface eno1
    [ "$(grep -c '^told: finished' "${STUB_LOG}")" -eq 1 ]
    local cleanup_line finished_line
    cleanup_line="$(first_line_of "${CLEANUP_FILES_CALL}")"
    finished_line="$(first_line_of "told: finished")"
    [ "${cleanup_line}" -lt "${finished_line}" ]
}

@test "correct behaviour: a normal end of main makes the watchdog end without a second clean-up" {
    pretend_host_is_ready
    run main --interface eno1
    [ "$status" -eq 1 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
    [[ "$output" != *"The quarantine script ended without a clean-up"* ]]
    assert_nothing_left_behind
}

# --- main with the real shell options and with signals ---

# The files are removed once by the check for stale state at the start and once by the clean-up. A second clean-up would
# make three.

@test "correct behaviour: INT makes main exit with 130 after it stopped dnsmasq and removed everything" {
    start_main_in_separate_process
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: TERM makes main exit with 143 after it stopped dnsmasq and removed everything" {
    start_main_in_separate_process
    kill -TERM "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 143 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: HUP makes main exit with 129 after it stopped dnsmasq and removed everything" {
    start_main_in_separate_process
    kill -HUP "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 129 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: main holds the lock while it runs and frees it when it exits" {
    start_main_in_separate_process
    run flock --exclusive --nonblock "${TEST_LOCK_FILE}" true
    [ "$status" -eq 1 ]
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until lock_is_free
}

@test "correct behaviour: signals during the clean-up do not stop it" {
    start_main_in_separate_process
    make_call_hold nmcli "device disconnect*"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_until file_exists "${STUB_STATE}/nmcli.process_id"
    kill -INT "${MAIN_PROCESS_ID}"
    kill -TERM "${MAIN_PROCESS_ID}"
    kill -HUP "${MAIN_PROCESS_ID}"
    release_held_process
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

# Signals the process group of main only, as Ctrl-C in a terminal does, so the tool that main waits for gets it too.
signal_main_process_group() {
    [ "$(ps -o pgid= -p "${MAIN_PROCESS_ID}" | tr -d ' ')" = "${MAIN_PROCESS_ID}" ]
    kill -"$1" -- "-${MAIN_PROCESS_ID}"
}

assert_group_interrupt_during() {
    make_call_hold "$1" "$2"
    MAIN_LAUNCHER=setsid
    start_main_without_waiting
    wait_until file_exists "${STUB_STATE}/$1.process_id"
    signal_main_process_group INT
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_everything_removed_although_dnsmasq_never_ran
}

@test "correct behaviour: Ctrl-C during the wait for the link removes everything" {
    printf '%s\n' "20 (unavailable)" > "${STUB_STATE}/device_states"
    assert_group_interrupt_during sleep "1"
}

@test "correct behaviour: Ctrl-C while the firewall is set up removes everything" {
    assert_group_interrupt_during iptables "-I INPUT*"
}

@test "correct behaviour: Ctrl-C while the profile is created removes everything" {
    assert_group_interrupt_during nmcli "connection add*"
}

@test "correct behaviour: Ctrl-C while the profile is brought up removes everything" {
    assert_group_interrupt_during nmcli "connection up*"
}

@test "correct behaviour: Ctrl-C at the active stage ends dnsmasq and removes everything" {
    MAIN_LAUNCHER=setsid
    start_main_in_separate_process
    signal_main_process_group INT
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
}

# dnsmasq has no pid file in the time between its start and its first write, which these tests hold open.
start_main_with_dnsmasq_before_its_pid_file() {
    : > "${STUB_STATE}/dnsmasq.delay_pid_file"
    start_main_without_waiting
    wait_until file_exists "${STUB_STATE}/dnsmasq.process_id"
    wait_until file_contains "${MAIN_OUTPUT}" "Quarantine is active."
    [[ ! -e "${TEST_PID_FILE}" ]]
}

@test "correct behaviour: INT before dnsmasq has written its pid file still stops dnsmasq" {
    start_main_with_dnsmasq_before_its_pid_file
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: TERM before dnsmasq has written its pid file still stops dnsmasq" {
    start_main_with_dnsmasq_before_its_pid_file
    kill -TERM "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: HUP before dnsmasq has written its pid file still stops dnsmasq" {
    start_main_with_dnsmasq_before_its_pid_file
    kill -HUP "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: KILL before dnsmasq has written its pid file lets the watchdog stop dnsmasq" {
    start_main_with_dnsmasq_before_its_pid_file
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: KILL of main during its own clean-up lets the watchdog finish the removal" {
    start_main_in_separate_process
    make_call_hold nmcli "device set*"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_until file_exists "${STUB_STATE}/nmcli.process_id"
    unlink "${STUB_STATE}/nmcli.hold_pattern"
    kill -KILL "${MAIN_PROCESS_ID}"
    release_held_process
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: KILL of main in the middle of a restore lets the watchdog remove the temporary drops" {
    start_main_in_separate_process
    make_call_hold iptables "-I FORWARD -o eno1 -m comment*"
    iptables -D FORWARD -i eno1 -j DROP
    wait_until file_exists "${STUB_STATE}/iptables.process_id"
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    unlink "${STUB_STATE}/iptables.hold_pattern"
    : > "${STUB_STATE}/violations"
    kill -KILL "${MAIN_PROCESS_ID}"
    release_held_process
    release_held_process
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
    assert_no_temporary_drop_left
}

# --- the watchdog ---

assert_signal_ended_main_without_a_second_clean_up() {
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
    ! file_contains "${MAIN_OUTPUT}" "The quarantine script ended without a clean-up"
}

@test "correct behaviour: after INT the watchdog ends without a second clean-up" {
    start_main_in_separate_process
    kill -INT "${MAIN_PROCESS_ID}"
    assert_signal_ended_main_without_a_second_clean_up
}

@test "correct behaviour: after TERM the watchdog ends without a second clean-up" {
    start_main_in_separate_process
    kill -TERM "${MAIN_PROCESS_ID}"
    assert_signal_ended_main_without_a_second_clean_up
}

@test "correct behaviour: after HUP the watchdog ends without a second clean-up" {
    start_main_in_separate_process
    kill -HUP "${MAIN_PROCESS_ID}"
    assert_signal_ended_main_without_a_second_clean_up
}

@test "correct behaviour: KILL of main at the active stage leaves no tool, profile, rule or file and frees the lock" {
    start_main_in_separate_process
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 137 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
}

@test "correct behaviour: KILL of main during the wait for the link does the same before dnsmasq exists" {
    make_call_hold sleep "1"
    printf '%s\n' "20 (unavailable)" > "${STUB_STATE}/device_states"
    start_main_without_waiting
    wait_until file_exists "${STUB_STATE}/sleep.process_id"
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 137 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_everything_removed_although_dnsmasq_never_ran
}

@test "correct behaviour: a second run is refused while the watchdog still cleans up" {
    start_main_in_separate_process
    make_call_hold nmcli "device disconnect*"
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until file_exists "${STUB_STATE}/nmcli.process_id"
    run run_second_main
    [ "$status" -eq 1 ]
    [ "$output" = "error: a quarantine is already running" ]
    release_held_process
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: dnsmasq holds neither the lock nor the pipe to the watchdog" {
    start_main_in_separate_process
    local pipe_target tool tool_process_id
    pipe_target="$(readlink "/proc/${MAIN_PROCESS_ID}/fd/201")"
    [[ "${pipe_target}" == pipe:* ]]
    process_holds_file "${MAIN_PROCESS_ID}" "${TEST_LOCK_FILE}"
    wait_until watchdog_is_running
    process_holds_file "$(watchdog_process_id)" "${TEST_LOCK_FILE}"
    for tool in dnsmasq; do
        tool_process_id="$(<"${STUB_STATE}/${tool}.process_id")"
        process_does_not_hold_file "${tool_process_id}" "${TEST_LOCK_FILE}"
        process_does_not_hold_file "${tool_process_id}" "${pipe_target}"
    done
}

@test "correct behaviour: the watchdog survives INT, TERM and HUP sent to it and still cleans up after KILL of main" {
    start_main_in_separate_process
    wait_until watchdog_is_running
    local watchdog_id
    watchdog_id="$(watchdog_process_id)"
    [ "$(session_of "${watchdog_id}")" != "$(session_of "${MAIN_PROCESS_ID}")" ]
    kill -INT "${watchdog_id}"
    kill -TERM "${watchdog_id}"
    kill -HUP "${watchdog_id}"
    pause_briefly
    pause_briefly
    watchdog_is_running
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: the watchdog names the interface of the option when it cleans up after KILL of main" {
    TEST_INTERFACE=enp3s0
    start_main_in_separate_process
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
    assert_log_does_not_mention eno1
}

@test "correct behaviour: the next run stops a dnsmasq that a kill of both main and the watchdog left behind" {
    start_main_in_separate_process
    wait_until watchdog_is_running
    kill -KILL "$(watchdog_process_id)"
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    wait_until lock_is_free
    local stale_process_id
    stale_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    process_is_still_running "${stale_process_id}"
    [ "$(<"${TEST_PID_FILE}")" = "${stale_process_id}" ]
    run bash -c 'source "$1"; remove_stale_state' bash "${SCRIPT_COPY}"
    [ "$status" -eq 0 ]
    process_has_ended "${stale_process_id}"
    [[ ! -s "${STUB_STATE}/violations" ]]
    assert_nothing_left_behind
}

# --- main with --stop-when-input-closes ---

@test "correct behaviour: end of standard input makes main exit with 0 after the full clean-up" {
    open_main_input
    start_main_in_separate_process
    process_is_still_running "${MAIN_PROCESS_ID}"
    close_main_input
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 0 ]
    assert_dnsmasq_stopped_and_everything_removed
    file_contains "${MAIN_OUTPUT}" "Standard input was closed. The quarantine ends."
    assert_no_second_clean_up_by_the_watchdog
}

@test "correct behaviour: end of standard input tells the watchdog that main has finished, after the clean-up" {
    open_main_input
    start_main_in_separate_process
    close_main_input
    wait_for_main_to_end
    wait_until watchdog_has_ended
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
    ! file_contains "${MAIN_OUTPUT}" "The quarantine script ended without a clean-up"
}

@test "correct behaviour: data on standard input does not end main with the option" {
    open_main_input
    start_main_in_separate_process
    echo "some data" >&7
    local turn
    for turn in 1 2 3 4 5; do
        pause_briefly
    done
    process_is_still_running "${MAIN_PROCESS_ID}"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: INT ends main with the option at once with 130 and the full clean-up" {
    open_main_input
    start_main_in_separate_process
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: without the option a closed standard input does not end main" {
    start_main_in_separate_process
    local turn
    for turn in 1 2 3 4 5 6; do
        pause_briefly
    done
    process_is_still_running "${MAIN_PROCESS_ID}"
    run ! file_contains "${MAIN_OUTPUT}" "Standard input was closed"
    kill -TERM "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 143 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: without the option main never reads standard input" {
    open_main_input
    MAIN_EXTRA_ARGUMENTS=()
    echo "kept for the next reader" >&7
    start_main_in_separate_process
    local turn
    for turn in 1 2 3 4 5 6; do
        pause_briefly
    done
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    local remaining_line=""
    read -r -t 2 -u 7 remaining_line
    [ "${remaining_line}" = "kept for the next reader" ]
}

@test "correct behaviour: dnsmasq does not hold standard input of main, which would keep the pipe open" {
    open_main_input
    start_main_in_separate_process
    local dnsmasq_process_id
    dnsmasq_process_id="$(<"${STUB_STATE}/dnsmasq.process_id")"
    process_holds_file "${MAIN_PROCESS_ID}" "${MAIN_STANDARD_INPUT}"
    process_does_not_hold_file "${dnsmasq_process_id}" "${MAIN_STANDARD_INPUT}"
}

@test "correct behaviour: KILL of main while the monitor loop runs with the option is cleaned up by the watchdog" {
    open_main_input
    start_main_in_separate_process
    kill -KILL "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 137 ]
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_dnsmasq_stopped_and_everything_removed
    [ "$(count_logged_calls "${CLEANUP_FILES_CALL}")" -eq 2 ]
}

# --- main watches its firewall and its dnsmasq ---

assert_main_restores_removed_rule() {
    start_main_in_separate_process
    snapshot_firewall_rules
    "$1" -D "${@:2}"
    wait_until file_contains "${MAIN_OUTPUT}" "${RESTORED_WARNING}"
    wait_until firewall_rules_match_snapshot
    local turn
    for turn in $(seq 1 8); do
        pause_briefly
    done
    [ "$(count_restored_warnings)" -eq 1 ]
    process_is_still_running "${MAIN_PROCESS_ID}"
    # The restore removes rules while dnsmasq runs on purpose, so only the clean-up is checked from here.
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: main restores a jump from INPUT that was removed from the IPv6 firewall, with one warning" {
    assert_main_restores_removed_rule ip6tables INPUT -i eno1 -j BOX_QUARANTINE
}

@test "correct behaviour: main restores a FORWARD drop that was removed from the IPv4 firewall, with one warning" {
    assert_main_restores_removed_rule iptables FORWARD -o eno1 -j DROP
}

@test "correct behaviour: main restores the DHCP rule in its place, with one warning" {
    assert_main_restores_removed_rule iptables BOX_QUARANTINE ${INPUT_DHCP_TAIL}
}

@test "correct behaviour: main restores a rule of the chain that was removed from the IPv6 firewall, with one warning" {
    assert_main_restores_removed_rule ip6tables BOX_QUARANTINE ${INPUT_ESTABLISHED_TAIL}
}

@test "correct behaviour: main restores the jump from OUTPUT that was removed from the IPv4 firewall" {
    assert_main_restores_removed_rule iptables OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT
}

@test "correct behaviour: main restores the jump from OUTPUT that was removed from the IPv6 firewall" {
    assert_main_restores_removed_rule ip6tables OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT
}

@test "correct behaviour: main restores the rule for new connections of the computer that was removed from IPv4" {
    assert_main_restores_removed_rule iptables BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}
}

@test "correct behaviour: main restores the rule for new connections of the computer that was removed from IPv6" {
    assert_main_restores_removed_rule ip6tables BOX_QUARANTINE_OUTPUT ${OUTPUT_NEW_TAIL}
}

@test "correct behaviour: main restores the rule for established connections of the computer, in IPv4" {
    assert_main_restores_removed_rule iptables BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}
}

@test "correct behaviour: main restores the rule for established connections of the computer, in IPv6" {
    assert_main_restores_removed_rule ip6tables BOX_QUARANTINE_OUTPUT ${OUTPUT_ESTABLISHED_TAIL}
}

@test "correct behaviour: main restores the final drop of the output chain that was removed, in IPv4" {
    assert_main_restores_removed_rule iptables BOX_QUARANTINE_OUTPUT -j DROP
}

@test "correct behaviour: main restores the final drop of the output chain that was removed, in IPv6" {
    assert_main_restores_removed_rule ip6tables BOX_QUARANTINE_OUTPUT -j DROP
}

@test "correct behaviour: main restores the DHCP answer rule of the output chain that was removed" {
    assert_main_restores_removed_rule iptables BOX_QUARANTINE_OUTPUT ${OUTPUT_DHCP_TAIL}
}

@test "internal error: main ends with 1 and the full clean-up when the missing rules cannot be restored" {
    start_main_in_separate_process
    make_call_fail iptables "-I INPUT -i eno1 -j BOX_QUARANTINE"
    iptables -D FORWARD -i eno1 -j DROP
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 1 ]
    file_contains "${MAIN_OUTPUT}" "error: iptables could not send input from eno1 to BOX_QUARANTINE"
    run ! file_contains "${MAIN_OUTPUT}" "warning: firewall rules were missing"
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    assert_nothing_left_behind
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    file_contains "${MAIN_OUTPUT}" "$(expected_unplug_message)"
    assert_no_second_clean_up_by_the_watchdog
}

@test "internal error: main ends with 1 and the full clean-up when the firewall cannot be checked" {
    start_main_in_separate_process
    # The clean-up never checks a rule of the chain, so it is not hindered by this failure.
    make_call_fail ip6tables "-C BOX_QUARANTINE -j DROP" 2
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 1 ]
    file_contains "${MAIN_OUTPUT}" "error: could not check the firewall rules"
    assert_nothing_left_behind
    assert_call_logged "${CLEANUP_FILES_CALL}"
}

@test "correct behaviour: main notices a dnsmasq that stops by itself while the monitor loop runs" {
    start_main_in_separate_process
    release_held_process
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 1 ]
    file_contains "${MAIN_OUTPUT}" "error: dnsmasq stopped by itself with exit status 0"
    assert_dnsmasq_stopped_and_everything_removed
    assert_no_second_clean_up_by_the_watchdog
}

# --- main with --stop-when-input-closes before the quarantine is active ---

@test "correct behaviour: end of standard input during the wait for the link ends main with 0 and removes everything" {
    printf '%s\n' "20 (unavailable)" > "${STUB_STATE}/device_states"
    open_main_input
    start_main_without_waiting
    wait_until file_contains "${MAIN_OUTPUT}" "Waiting for a link on eno1."
    process_is_still_running "${MAIN_PROCESS_ID}"
    close_main_input
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 0 ]
    file_contains "${MAIN_OUTPUT}" "Standard input was closed. The quarantine ends."
    run ! file_contains "${MAIN_OUTPUT}" "${ACTIVE_MESSAGE}"
    wait_until lock_is_free
    wait_until watchdog_has_ended
    assert_everything_removed_although_dnsmasq_never_ran
    assert_no_second_clean_up_by_the_watchdog
}

@test "internal error: main exits with 3 when its clean-up fails after the end of standard input" {
    open_main_input
    start_main_in_separate_process
    make_call_fail nmcli "connection delete*"
    close_main_input
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 3 ]
    file_contains "${MAIN_OUTPUT}" "warning: could not delete profile box-quarantine"
    assert_no_second_clean_up_by_the_watchdog
}

@test "correct behaviour: main restores rules removed during the wait for the link before it brings the port up" {
    printf '%s\n' "20 (unavailable)" "100 (connected)" > "${STUB_STATE}/device_states"
    make_call_hold sleep "1"
    make_call_hold dnsmasq "*"
    start_main_without_waiting
    wait_until file_exists "${STUB_STATE}/sleep.process_id"
    iptables -D FORWARD -o eno1 -j DROP
    release_held_process
    wait_until file_contains "${MAIN_OUTPUT}" "${ACTIVE_MESSAGE}"
    local warning_line active_line
    warning_line="$(grep -n -- "^${RESTORED_WARNING}\$" "${MAIN_OUTPUT}" | head -n 1 | cut -d: -f1)"
    active_line="$(grep -n -- "^Quarantine is active" "${MAIN_OUTPUT}" | head -n 1 | cut -d: -f1)"
    [ -n "${warning_line}" ]
    [ "${warning_line}" -lt "${active_line}" ]
    [ "$(first_line_of "nmcli connection up box-quarantine ifname eno1")" -gt 0 ]
    iptables -C FORWARD -o eno1 -j DROP
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

# --- temporary drops in the stale-state removal and the clean-up ---

@test "internal error: remove_stale_state stops when a temporary forward drop cannot be removed" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail iptables "-D FORWARD -o eno1 -m comment*"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove a stale temporary firewall rule" ]]
}

@test "internal error: remove_stale_state stops when a temporary output drop cannot be removed" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail ip6tables "-D OUTPUT -o eno1 -m comment*"
    run remove_stale_state
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: could not remove a stale temporary firewall rule" ]]
}

@test "correct behaviour: remove_stale_state removes the output rules and chains that a killed run left" {
    firewall_is_set_up
    run remove_stale_state
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    ! grep -F "OUTPUT" "${STUB_STATE}/iptables.rules" "${STUB_STATE}/ip6tables.rules"
}

@test "correct behaviour: remove_stale_state removes the output chain that outlived its jump or lost it first" {
    firewall_is_set_up
    iptables -D OUTPUT -o eno1 -j BOX_QUARANTINE_OUTPUT
    run remove_stale_state
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
}

@test "correct behaviour: remove_stale_state removes temporary forward and input drops that an interrupted restore left" {
    firewall_is_set_up
    temporary_drops_are_present
    run remove_stale_state
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    assert_no_temporary_drop_left
}

@test "internal error: remove_quarantine warns about a temporary forward drop that cannot be removed" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail ip6tables "-D FORWARD -i eno1 -m comment*"
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: a temporary firewall rule can remain, examine the rules with iptables -S"* ]]
}

@test "internal error: remove_quarantine warns about a temporary output drop that cannot be removed" {
    firewall_is_set_up
    temporary_drops_are_present
    make_call_fail iptables "-D OUTPUT -o eno1 -m comment*"
    run remove_quarantine
    [ "$status" -eq 1 ]
    [[ "$output" == *"warning: a temporary firewall rule can remain, examine the rules with iptables -S"* ]]
}

@test "correct behaviour: remove_quarantine leaves no rule and no chain in OUTPUT, with or without the cover" {
    profile_is_present
    firewall_is_set_up
    temporary_drops_are_present
    run remove_quarantine
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    ! grep -F "OUTPUT" "${STUB_STATE}/iptables.rules" "${STUB_STATE}/ip6tables.rules"
}

@test "correct behaviour: remove_quarantine removes temporary forward and input drops that an interrupted restore left" {
    profile_is_present
    firewall_is_set_up
    temporary_drops_are_present
    run remove_quarantine
    [ "$status" -eq 0 ]
    assert_nothing_left_behind
    assert_no_temporary_drop_left
}

@test "correct behaviour: remove_quarantine does not delete tracking entries, which the next set-up deletes" {
    profile_is_present
    firewall_is_set_up
    run remove_quarantine
    [ "$status" -eq 0 ]
    [[ "$(grep -c '^conntrack' "${STUB_LOG}")" -eq 0 ]]
}

# --- tracking entries through main ---

@test "correct behaviour: main deletes the tracking entries once the rules are in place, before the profile exists" {
    pretend_host_is_ready
    run main --interface eno1
    local last_rule_line profile_line
    last_rule_line="$(first_line_of "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT")"
    profile_line="$(first_line_of "${PROFILE_ADD_CALL}")"
    [ "$(first_line_of "conntrack -D --orig-src 192.168.77.0/24")" -gt "${last_rule_line}" ]
    [ "$(first_line_of "conntrack -D --orig-dst 192.168.77.0/24")" -lt "${profile_line}" ]
    [ "$(grep -c '^conntrack' "${STUB_LOG}")" -eq 2 ]
}

@test "internal error: main ends with 1 and the clean-up when the set-up cannot delete the tracking entries" {
    pretend_host_is_ready
    make_call_fail conntrack "-D --orig-src*" 2
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: conntrack -D --orig-src 192.168.77.0/24 failed with status 2: "* ]]
    [[ "$output" == *"error: could not delete the connection-tracking entries of 192.168.77.0/24"* ]]
    assert_call_not_logged "${PROFILE_ADD_CALL}"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: main accepts no matching tracking entry at the set-up without a message" {
    pretend_host_is_ready
    echo 1 > "${STUB_STATE}/conntrack.no_match_status"
    run main --interface eno1
    assert_call_logged "${PROFILE_ADD_CALL}"
    [[ "$output" != *conntrack* ]]
    [[ "$output" != *"could not delete"* ]]
}

@test "correct behaviour: main deletes the tracking entries after a restore, when the full rule set is back" {
    start_main_in_separate_process
    snapshot_firewall_rules
    iptables -D FORWARD -o eno1 -j DROP
    wait_until file_contains "${MAIN_OUTPUT}" "${RESTORED_WARNING}"
    wait_until firewall_rules_match_snapshot
    [ "$(grep -c '^conntrack' "${STUB_LOG}")" -eq 4 ]
    local last_rule_line restore_delete_line last_cover_removal_line
    last_rule_line="$(logged_line_numbers "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT" | tail -n 1)"
    restore_delete_line="$(logged_line_numbers "conntrack -D --orig-src 192.168.77.0/24" | tail -n 1)"
    last_cover_removal_line="$(logged_line_numbers "iptables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" | tail -n 1)"
    [ "${restore_delete_line}" -gt "${last_rule_line}" ]
    [ "${restore_delete_line}" -lt "${last_cover_removal_line}" ]
    assert_exactly_one_copy_of_each_permanent_rule
    assert_no_temporary_drop_left
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: main accepts no matching tracking entry after a restore and warns once, about the rules only" {
    echo 1 > "${STUB_STATE}/conntrack.no_match_status"
    start_main_in_separate_process
    snapshot_firewall_rules
    iptables -D FORWARD -i eno1 -j DROP
    wait_until file_contains "${MAIN_OUTPUT}" "${RESTORED_WARNING}"
    wait_until firewall_rules_match_snapshot
    local turn
    for turn in $(seq 1 8); do
        pause_briefly
    done
    [ "$(count_restored_warnings)" -eq 1 ]
    run ! file_contains "${MAIN_OUTPUT}" "conntrack"
    process_is_still_running "${MAIN_PROCESS_ID}"
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
}

@test "internal error: main ends with 1, no profile and no rules when a restore cannot delete the tracking entries" {
    start_main_in_separate_process
    make_call_fail conntrack "-D --orig-dst*"
    iptables -D FORWARD -i eno1 -j DROP
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 1 ]
    file_contains "${MAIN_OUTPUT}" "error: conntrack -D --orig-dst 192.168.77.0/24 failed with status 1: "
    file_contains "${MAIN_OUTPUT}" "error: could not delete the connection-tracking entries of 192.168.77.0/24"
    run ! file_contains "${MAIN_OUTPUT}" "warning: firewall rules were missing"
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    assert_nothing_left_behind
    assert_no_temporary_drop_left
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    file_contains "${MAIN_OUTPUT}" "$(expected_unplug_message)"
    assert_no_second_clean_up_by_the_watchdog
}

@test "correct behaviour: main closes the sockets once the rules are in place, before the deletes and the profile" {
    pretend_host_is_ready
    run main --interface eno1
    local last_rule_line close_line profile_line
    last_rule_line="$(first_line_of "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT")"
    close_line="$(first_line_of "${SOCKET_CLOSE_CALL}")"
    profile_line="$(first_line_of "${PROFILE_ADD_CALL}")"
    [ "${last_rule_line}" -lt "${close_line}" ]
    [ "${close_line}" -lt "$(first_line_of "conntrack -D --orig-src 192.168.77.0/24")" ]
    [ "${close_line}" -lt "${profile_line}" ]
    [ "$(grep -c '^ss' "${STUB_LOG}")" -eq 2 ]
}

@test "internal error: main ends with 1 and the clean-up when the set-up cannot close the sockets" {
    pretend_host_is_ready
    make_call_fail ss "-K*" 2
    run main --interface eno1
    [ "$status" -eq 1 ]
    [[ "$output" == *"error: ss -K dst 192.168.77.0/24 failed with status 2: "* ]]
    [[ "$output" == *"error: could not close the sockets of 192.168.77.0/24"* ]]
    assert_call_not_logged "${PROFILE_ADD_CALL}"
    assert_call_not_logged "conntrack -D --orig-src 192.168.77.0/24"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    assert_nothing_left_behind
}

@test "correct behaviour: main closes the sockets after a restore, between the rules and the deletes, and keeps dnsmasq" {
    start_main_in_separate_process
    snapshot_firewall_rules
    iptables -D FORWARD -o eno1 -j DROP
    wait_until file_contains "${MAIN_OUTPUT}" "${RESTORED_WARNING}"
    wait_until firewall_rules_match_snapshot
    # One close at the set-up and one for the restore.
    [ "$(grep -c '^ss' "${STUB_LOG}")" -eq 4 ]
    local last_rule_line restore_close_line restore_delete_line last_cover_removal_line
    last_rule_line="$(logged_line_numbers "iptables -I BOX_QUARANTINE 2 -p udp --dport 67 -j ACCEPT" | tail -n 1)"
    restore_close_line="$(logged_line_numbers "${SOCKET_CLOSE_CALL}" | tail -n 1)"
    restore_delete_line="$(logged_line_numbers "conntrack -D --orig-src 192.168.77.0/24" | tail -n 1)"
    last_cover_removal_line="$(logged_line_numbers "iptables -D INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" | tail -n 1)"
    [ "${restore_close_line}" -gt "${last_rule_line}" ]
    [ "${restore_close_line}" -lt "${restore_delete_line}" ]
    [ "${restore_delete_line}" -lt "${last_cover_removal_line}" ]
    local filter_command rules_at_call
    for filter_command in iptables ip6tables; do
        rules_at_call="$(rules_seen_by_ss_call "${restore_close_line}" "${filter_command}")"
        grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" <<< "${rules_at_call}"
        grep -Fxq "INPUT -i eno1 -j BOX_QUARANTINE" <<< "${rules_at_call}"
    done
    # The restore must not touch the DHCP service: dnsmasq runs on, and the quarantine stays active.
    process_is_still_running "$(<"${STUB_STATE}/dnsmasq.process_id")"
    process_is_still_running "${MAIN_PROCESS_ID}"
    assert_exactly_one_copy_of_each_permanent_rule
    assert_no_temporary_drop_left
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
}

@test "correct behaviour: main accepts no matching socket after a restore and warns once, about the rules only" {
    start_main_in_separate_process
    snapshot_firewall_rules
    iptables -D FORWARD -i eno1 -j DROP
    wait_until file_contains "${MAIN_OUTPUT}" "${RESTORED_WARNING}"
    wait_until firewall_rules_match_snapshot
    local turn
    for turn in $(seq 1 8); do
        pause_briefly
    done
    [ "$(count_restored_warnings)" -eq 1 ]
    run ! file_contains "${MAIN_OUTPUT}" "ss -K"
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
}

@test "internal error: main ends with 1, no profile and no rules when a restore cannot close the sockets" {
    start_main_in_separate_process
    make_call_fail ss "-K*"
    iptables -D FORWARD -i eno1 -j DROP
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 1 ]
    file_contains "${MAIN_OUTPUT}" "error: ss -K dst 192.168.77.0/24 failed with status 1: "
    file_contains "${MAIN_OUTPUT}" "error: could not close the sockets of 192.168.77.0/24"
    run ! file_contains "${MAIN_OUTPUT}" "warning: firewall rules were missing"
    process_has_ended "$(<"${STUB_STATE}/dnsmasq.process_id")"
    assert_nothing_left_behind
    assert_no_temporary_drop_left
    assert_call_logged "nmcli connection delete box-quarantine"
    assert_call_logged "${CLEANUP_FILES_CALL}"
    file_contains "${MAIN_OUTPUT}" "$(expected_unplug_message)"
    assert_no_second_clean_up_by_the_watchdog
}

@test "correct behaviour: INT in the middle of a restore leaves no temporary drop after the clean-up" {
    start_main_in_separate_process
    make_call_hold iptables "-I FORWARD -o eno1 -m comment*"
    iptables -D FORWARD -i eno1 -j DROP
    wait_until file_exists "${STUB_STATE}/iptables.process_id"
    # The restore is under way: the cover for input and for forwarding from the interface is in place.
    grep -Fxq "INPUT -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    grep -Fxq "OUTPUT -o eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    grep -Fxq "FORWARD -i eno1 ${TEMPORARY_RULE_TAIL}" "${STUB_STATE}/iptables.rules"
    unlink "${STUB_STATE}/iptables.hold_pattern"
    : > "${STUB_STATE}/violations"
    kill -INT "${MAIN_PROCESS_ID}"
    # Two readers wait on the fifo, the held dnsmasq and the held iptables, and each write frees one of them.
    release_held_process
    release_held_process
    wait_for_main_to_end
    [ "${MAIN_STATUS}" -eq 130 ]
    assert_dnsmasq_stopped_and_everything_removed
    assert_no_temporary_drop_left
    assert_no_second_clean_up_by_the_watchdog
}
