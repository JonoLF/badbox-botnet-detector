#!/usr/bin/env bash
# Turns an Ethernet port into a dead-end network for a suspect TV box: the box gets an address, the computer as its
# router and DNS server, but no service answers, and the firewall refuses everything the box initiates. The script only
# isolates: the traffic is captured by a separate program. Ctrl-C, TERM, HUP and even SIGKILL of this script remove
# everything that it made.
#
# Usage: quarantine_network.sh --interface NAME [--stop-when-input-closes]
# (as root; "uv run videostrong-botnet-detector" is the normal way to start it). With the option, the end of standard
# input ends the quarantine with the normal clean-up and the exit status 0. Without it, standard input is never read.
# While the quarantine is active, the script checks its firewall rules and restores them when they are missing.

# Every function reads "$#" only to reject arguments, which shellcheck takes for optional arguments.
# shellcheck disable=SC2119,SC2120

# The interface is chosen with "--interface NAME" and set by parse_arguments. There is no default on purpose.
readonly PROFILE_NAME="box-quarantine"
readonly FIREWALL_CHAIN="BOX_QUARANTINE"
readonly OUTPUT_FIREWALL_CHAIN="BOX_QUARANTINE_OUTPUT"
# The only TCP connection that the computer starts to the box: adb.
readonly ADB_PORT=5555
# The rules of the two chains. The firewall decides by the direction of the connection in the tracking table, which
# the computer or the box started, and never by an address. RELATED is not accepted: an ICMP error from the box is not
# needed, and RELATED would also match what belongs to a connection that the box started.
# From the box: the reply of a connection that the computer started, and the DHCP request (IPv4 only).
readonly INPUT_ESTABLISHED_RULE=(-p tcp --sport "${ADB_PORT}" -m conntrack --ctstate ESTABLISHED --ctdir REPLY
    -j ACCEPT)
readonly INPUT_DHCP_RULE=(-p udp --dport 67 -j ACCEPT)
# To the box: the DHCP answers of dnsmasq (IPv4 only), the SYN that starts a new connection, which cannot be a
# mid-stream pick-up, and the packets that follow in the direction of a connection that the computer started.
readonly OUTPUT_DHCP_RULE=(-p udp --sport 67 --dport 68 -j ACCEPT)
readonly OUTPUT_NEW_RULE=(-p tcp --dport "${ADB_PORT}" --syn -m conntrack --ctstate NEW -j ACCEPT)
readonly OUTPUT_ESTABLISHED_RULE=(-p tcp --dport "${ADB_PORT}" -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL
    -j ACCEPT)
readonly HOST_ADDRESS="192.168.77.1/24"
readonly QUARANTINE_NETWORK="192.168.77.0/24"
# Marks the temporary INPUT, OUTPUT and FORWARD drops of a restore, so that they differ from the permanent ones and from
# rules of the operator, and cannot be mistaken for them when the temporary rules are removed.
readonly TEMPORARY_RULE_COMMENT="box-quarantine-temporary"
# A delete that loses an entry to a race is repeated up to this many times in all.
readonly CONNTRACK_DELETE_ATTEMPTS=3
readonly SOCKET_CLOSE_ATTEMPTS=3
readonly DHCP_RANGE="192.168.77.10,192.168.77.20,1h"
readonly LEASE_FILE="/run/box-quarantine.leases"
readonly PID_FILE="/run/box-quarantine.pid"
readonly LOCK_FILE="/run/box-quarantine.lock"
readonly STOP_OPTION="--stop-when-input-closes"
readonly USAGE_MESSAGE="usage: quarantine_network.sh --interface NAME [${STOP_OPTION}]"
# One turn of the monitor loop lasts 0.1 seconds, so the firewall is checked every 3 seconds.
readonly MONITOR_TURNS_PER_FIREWALL_CHECK=30
# iptables-legacy exits with status 4 at once when another program holds the xtables lock, unless it is told to wait.
readonly XTABLES_LOCK_WAIT_SECONDS=5
# The status of the script when its clean-up could not remove everything.
readonly CLEANUP_FAILED_STATUS=3
# Set by parse_arguments.
STOP_WHEN_INPUT_CLOSES=false
# A stop that ignores TERM gets KILL after this many polls of 0.1 seconds.
readonly STOP_WAIT_POLLS=30

# File descriptor 200 holds the lock and 201 is the write end of the pipe to the watchdog. Redirections need literal
# numbers, so the background tools close them with "200>&- 201>&-": a tool that keeps either open outlives the script
# and blocks the lock, or hides the end of the script from the watchdog.

fail() {
    if [[ "$#" -ne 1 || -z "$1" ]]; then
        echo "error: fail requires exactly one non-empty message" >&2
        exit 1
    fi
    echo "error: $1" >&2
    exit 1
}

# A failed write, for example to a closed terminal, must not stop a clean-up that runs under errexit.
warn() {
    if [[ "$#" -ne 1 || -z "$1" ]]; then
        fail "warn requires exactly one non-empty message"
    fi
    echo "warning: $1" >&2 || true
}

running_as_root() {
    [[ "$#" -eq 0 ]] || fail "running_as_root takes no arguments"
    [[ "${EUID}" -eq 0 ]]
}

# Letters, digits, "_", "." and "-", 1 to 15 characters, the first a letter or a digit. This is checked before the name
# reaches any command, and the C locale keeps the character ranges strict.
validate_interface_name() {
    [[ "$#" -eq 1 ]] || fail "validate_interface_name requires exactly one interface name"

    local LC_ALL=C
    if [[ ! "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$ ]]; then
        fail "invalid interface name, use 1 to 15 letters, digits, _, . or - and start with a letter or digit"
    fi
}

# The only forms are "--interface NAME" and "--interface NAME --stop-when-input-closes".
parse_arguments() {
    if [[ "$#" -lt 2 || "$#" -gt 3 || "$1" != --interface ]]; then
        fail "${USAGE_MESSAGE}"
    fi
    if [[ "$#" -eq 3 && "$3" != "${STOP_OPTION}" ]]; then
        fail "${USAGE_MESSAGE}"
    fi

    validate_interface_name "$2"
    INTERFACE="$2"
    STOP_WHEN_INPUT_CLOSES=false
    if [[ "$#" -eq 3 ]]; then
        STOP_WHEN_INPUT_CLOSES=true
    fi
}

interface_exists() {
    [[ "$#" -eq 0 ]] || fail "interface_exists takes no arguments"
    [[ -d "/sys/class/net/${INTERFACE}" ]]
}

require_host_prerequisites() {
    [[ "$#" -eq 0 ]] || fail "require_host_prerequisites takes no arguments"

    running_as_root || fail "run this script with sudo"

    local command_name
    for command_name in nmcli iptables ip6tables conntrack ss dnsmasq flock setsid; do
        command -v "${command_name}" >/dev/null || fail "${command_name} is not installed"
    done

    interface_exists || fail "interface ${INTERFACE} does not exist"
}

# The lock stays with the open file description, so every process that inherits descriptor 200 holds it.
acquire_quarantine_lock() {
    [[ "$#" -eq 0 ]] || fail "acquire_quarantine_lock takes no arguments"

    exec 200>"${LOCK_FILE}" || fail "could not open the lock file ${LOCK_FILE}"
    local lock_status=0
    flock --exclusive --nonblock 200 || lock_status=$?
    case "${lock_status}" in
        0) ;;
        1) fail "a quarantine is already running" ;;
        *) fail "flock failed with status ${lock_status} on the lock file ${LOCK_FILE}" ;;
    esac
}

# Status 0: the profile exists. 1: it does not. 2: nmcli failed, so nothing is known.
profile_exists() {
    [[ "$#" -eq 0 ]] || fail "profile_exists takes no arguments"

    local nmcli_output nmcli_status=0
    nmcli_output="$(nmcli connection show "${PROFILE_NAME}" 2>&1)" || nmcli_status=$?
    case "${nmcli_status}" in
        0) return 0 ;;
        10) return 1 ;;
        *)
            echo "error: nmcli connection show ${PROFILE_NAME} failed with status ${nmcli_status}: ${nmcli_output}" >&2
            return 2
            ;;
    esac
}

# Status 0: the chain exists. 1: it does not. 2: the command failed, so nothing is known.
chain_exists() {
    if [[ "$#" -ne 2 || ( "$1" != iptables && "$1" != ip6tables ) || ( "$2" != "${FIREWALL_CHAIN}" \
        && "$2" != "${OUTPUT_FIREWALL_CHAIN}" ) ]]; then
        fail "chain_exists requires iptables or ip6tables and one of the two chains"
    fi

    local filter_command="$1" chain="$2" filter_output filter_status=0
    filter_output="$("${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -S "${chain}" 2>&1)" \
        || filter_status=$?
    case "${filter_status}" in
        0) return 0 ;;
        1) return 1 ;;
        *)
            echo "error: ${filter_command} -S ${chain} failed with status ${filter_status}: ${filter_output}" >&2
            return 2
            ;;
    esac
}

# The chains are filled before anything jumps to them. The jumps are inserted at the top of INPUT, OUTPUT and FORWARD so
# that an allow rule of another firewall cannot let the box in or out.
add_firewall_rules() {
    [[ "$#" -eq 0 ]] || fail "add_firewall_rules takes no arguments"

    local filter_command
    for filter_command in iptables ip6tables; do
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -N "${FIREWALL_CHAIN}" \
            || fail "${filter_command} could not create chain ${FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${FIREWALL_CHAIN}" "${INPUT_ESTABLISHED_RULE[@]}" \
            || fail "${filter_command} could not accept replies to the computer in ${FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${FIREWALL_CHAIN}" -j DROP \
            || fail "${filter_command} could not drop other traffic in ${FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -N "${OUTPUT_FIREWALL_CHAIN}" \
            || fail "${filter_command} could not create chain ${OUTPUT_FIREWALL_CHAIN}"
        if [[ "${filter_command}" == iptables ]]; then
            iptables -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${OUTPUT_FIREWALL_CHAIN}" "${OUTPUT_DHCP_RULE[@]}" \
                || fail "iptables could not allow DHCP answers in ${OUTPUT_FIREWALL_CHAIN}"
        fi
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${OUTPUT_FIREWALL_CHAIN}" "${OUTPUT_NEW_RULE[@]}" \
            || fail "${filter_command} could not accept new connections of the computer in ${OUTPUT_FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${OUTPUT_FIREWALL_CHAIN}" \
            "${OUTPUT_ESTABLISHED_RULE[@]}" \
            || fail "${filter_command} could not accept connections of the computer in ${OUTPUT_FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -A "${OUTPUT_FIREWALL_CHAIN}" -j DROP \
            || fail "${filter_command} could not drop other traffic in ${OUTPUT_FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I INPUT -i "${INTERFACE}" -j "${FIREWALL_CHAIN}" \
            || fail "${filter_command} could not send input from ${INTERFACE} to ${FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I OUTPUT -o "${INTERFACE}" \
            -j "${OUTPUT_FIREWALL_CHAIN}" \
            || fail "${filter_command} could not send output to ${INTERFACE} to ${OUTPUT_FIREWALL_CHAIN}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I FORWARD -i "${INTERFACE}" -j DROP \
            || fail "${filter_command} could not drop forwarding from ${INTERFACE}"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I FORWARD -o "${INTERFACE}" -j DROP \
            || fail "${filter_command} could not drop forwarding to ${INTERFACE}"
    done
    # The only traffic from the box that is not a reply: a DHCP request.
    iptables -w "${XTABLES_LOCK_WAIT_SECONDS}" -I "${FIREWALL_CHAIN}" 2 "${INPUT_DHCP_RULE[@]}" \
        || fail "iptables could not allow DHCP requests"
}

# Status 0: the rule is present. 1: it is absent. 2: the check failed, so nothing is known.
rule_is_present() {
    if [[ "$#" -lt 3 || ( "$1" != iptables && "$1" != ip6tables ) ]]; then
        fail "rule_is_present requires iptables or ip6tables, a chain and a rule"
    fi

    local filter_command="$1" chain="$2"
    shift 2
    local check_status=0
    "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -C "${chain}" "$@" >/dev/null 2>&1 || check_status=$?
    case "${check_status}" in
        0) return 0 ;;
        1) return 1 ;;
        *)
            echo "error: ${filter_command} -C ${chain} $* failed with status ${check_status}" >&2
            return 2
            ;;
    esac
}

# Status 0: both chains and all their rules, the jumps from INPUT and OUTPUT and both FORWARD drops are there. 1:
# something is missing. 2: a check failed. The DHCP rules exist in the IPv4 chains only.
family_firewall_is_intact() {
    if [[ "$#" -ne 1 || ( "$1" != iptables && "$1" != ip6tables ) ]]; then
        fail "family_firewall_is_intact requires iptables or ip6tables"
    fi

    local filter_command="$1" chain chain_status
    for chain in "${FIREWALL_CHAIN}" "${OUTPUT_FIREWALL_CHAIN}"; do
        chain_status=0
        chain_exists "${filter_command}" "${chain}" || chain_status=$?
        case "${chain_status}" in
            0) ;;
            1) return 1 ;;
            *) return 2 ;;
        esac
    done

    local expected_rules=(
        "INPUT -i ${INTERFACE} -j ${FIREWALL_CHAIN}"
        "OUTPUT -o ${INTERFACE} -j ${OUTPUT_FIREWALL_CHAIN}"
        "FORWARD -i ${INTERFACE} -j DROP"
        "FORWARD -o ${INTERFACE} -j DROP"
        "${FIREWALL_CHAIN} ${INPUT_ESTABLISHED_RULE[*]}"
        "${FIREWALL_CHAIN} -j DROP"
        "${OUTPUT_FIREWALL_CHAIN} ${OUTPUT_NEW_RULE[*]}"
        "${OUTPUT_FIREWALL_CHAIN} ${OUTPUT_ESTABLISHED_RULE[*]}"
        "${OUTPUT_FIREWALL_CHAIN} -j DROP"
    )
    if [[ "${filter_command}" == iptables ]]; then
        expected_rules+=("${FIREWALL_CHAIN} ${INPUT_DHCP_RULE[*]}" "${OUTPUT_FIREWALL_CHAIN} ${OUTPUT_DHCP_RULE[*]}")
    fi

    local expected_rule rule_words rule_status all_present=true
    for expected_rule in "${expected_rules[@]}"; do
        read -r -a rule_words <<< "${expected_rule}"
        rule_status=0
        rule_is_present "${filter_command}" "${rule_words[@]}" || rule_status=$?
        case "${rule_status}" in
            0) ;;
            1) all_present=false ;;
            *) return 2 ;;
        esac
    done
    [[ "${all_present}" == true ]]
}

# Status 0: both address families are intact. 1: something is missing. 2: a check failed.
firewall_is_intact() {
    [[ "$#" -eq 0 ]] || fail "firewall_is_intact takes no arguments"

    local filter_command family_status all_intact=true
    for filter_command in iptables ip6tables; do
        family_status=0
        family_firewall_is_intact "${filter_command}" || family_status=$?
        case "${family_status}" in
            0) ;;
            1) all_intact=false ;;
            *) return 2 ;;
        esac
    done
    [[ "${all_intact}" == true ]]
}

# Status 0: the rule is gone, or never was. 1: the check or the deletion failed.
delete_rule_if_present() {
    if [[ "$#" -lt 3 || ( "$1" != iptables && "$1" != ip6tables ) ]]; then
        fail "delete_rule_if_present requires iptables or ip6tables, a chain and a rule"
    fi

    local filter_command="$1" chain="$2"
    shift 2
    local check_status=0
    "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -C "${chain}" "$@" >/dev/null 2>&1 || check_status=$?
    case "${check_status}" in
        0) ;;
        1) return 0 ;;
        *)
            echo "error: ${filter_command} -C ${chain} $* failed with status ${check_status}" >&2
            return 1
            ;;
    esac
    "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -D "${chain}" "$@" || {
        echo "error: ${filter_command} -D ${chain} $* failed" >&2
        return 1
    }
}

# Status 0: the chain is gone, or never was. 1: the check, the flush or the deletion failed.
delete_chain_if_present() {
    if [[ "$#" -ne 2 || ( "$1" != iptables && "$1" != ip6tables ) || ( "$2" != "${FIREWALL_CHAIN}" \
        && "$2" != "${OUTPUT_FIREWALL_CHAIN}" ) ]]; then
        fail "delete_chain_if_present requires iptables or ip6tables and one of the two chains"
    fi

    local filter_command="$1" chain="$2" chain_status=0
    chain_exists "${filter_command}" "${chain}" || chain_status=$?
    case "${chain_status}" in
        0) ;;
        1) return 0 ;;
        *) return 1 ;;
    esac
    "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -F "${chain}" || {
        echo "error: ${filter_command} -F ${chain} failed" >&2
        return 1
    }
    "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -X "${chain}" || {
        echo "error: ${filter_command} -X ${chain} failed" >&2
        return 1
    }
}

# Every step is tried even after a failure, so that as little as possible of a partial set-up remains. A jump is checked
# only when its chain exists: the real tools exit with status 2, not 1, for a check of a jump to a missing chain, and a
# jump cannot exist without its chain.
remove_firewall_rules() {
    [[ "$#" -eq 0 ]] || fail "remove_firewall_rules takes no arguments"

    local removal_failed=false
    local filter_command jump_specification hook direction chain chain_status
    for filter_command in iptables ip6tables; do
        for jump_specification in "INPUT -i ${FIREWALL_CHAIN}" "OUTPUT -o ${OUTPUT_FIREWALL_CHAIN}"; do
            read -r hook direction chain <<< "${jump_specification}"
            chain_status=0
            chain_exists "${filter_command}" "${chain}" || chain_status=$?
            case "${chain_status}" in
                0) delete_rule_if_present "${filter_command}" "${hook}" "${direction}" "${INTERFACE}" -j "${chain}" \
                    || removal_failed=true ;;
                1) ;;
                *) removal_failed=true ;;
            esac
        done
        delete_rule_if_present "${filter_command}" FORWARD -i "${INTERFACE}" -j DROP || removal_failed=true
        delete_rule_if_present "${filter_command}" FORWARD -o "${INTERFACE}" -j DROP || removal_failed=true
        delete_chain_if_present "${filter_command}" "${FIREWALL_CHAIN}" || removal_failed=true
        delete_chain_if_present "${filter_command}" "${OUTPUT_FIREWALL_CHAIN}" || removal_failed=true
    done
    [[ "${removal_failed}" == false ]]
}

# The temporary rules that restore_firewall_rules inserts are left behind when the script ends in the middle of a
# restore: a drop of input from the interface, a drop of output to it, and drops of forwarding from and to it, in both
# families.
remove_temporary_drops() {
    [[ "$#" -eq 0 ]] || fail "remove_temporary_drops takes no arguments"

    local removal_failed=false
    local filter_command
    for filter_command in iptables ip6tables; do
        delete_rule_if_present "${filter_command}" INPUT -i "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP || removal_failed=true
        delete_rule_if_present "${filter_command}" OUTPUT -o "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP || removal_failed=true
        delete_rule_if_present "${filter_command}" FORWARD -i "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP || removal_failed=true
        delete_rule_if_present "${filter_command}" FORWARD -o "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP || removal_failed=true
    done
    [[ "${removal_failed}" == false ]]
}

# The cover of a restore: while the permanent rules are out, nothing from the interface enters the computer or is
# forwarded, and nothing is sent or forwarded to the interface. A failure ends the script through fail.
add_temporary_drops() {
    [[ "$#" -eq 0 ]] || fail "add_temporary_drops takes no arguments"

    local filter_command
    for filter_command in iptables ip6tables; do
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I INPUT -i "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP \
            || fail "${filter_command} could not drop input from ${INTERFACE} during the restore"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I OUTPUT -o "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP \
            || fail "${filter_command} could not drop output to ${INTERFACE} during the restore"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I FORWARD -i "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP \
            || fail "${filter_command} could not drop forwarding from ${INTERFACE} during the restore"
        "${filter_command}" -w "${XTABLES_LOCK_WAIT_SECONDS}" -I FORWARD -o "${INTERFACE}" \
            -m comment --comment "${TEMPORARY_RULE_COMMENT}" -j DROP \
            || fail "${filter_command} could not drop forwarding to ${INTERFACE} during the restore"
    done
}

# Status 0: the entries are gone, or none matched. 1: conntrack failed. A delete that matches nothing says so on
# standard error ("0 flow entries have been deleted") and may exit with status 1 for it, which is not a failure.
# A delete also exits with status 1 when an entry ends between the dump and its destroy ("such conntrack doesn't
# exist"), and then stops with the remaining entries in place, so the same delete is run again.
delete_tracking_entries_matching() {
    if [[ "$#" -ne 1 || ( "$1" != --orig-src && "$1" != --orig-dst ) ]]; then
        fail "delete_tracking_entries_matching requires --orig-src or --orig-dst"
    fi

    local conntrack_output conntrack_status attempt
    for ((attempt = 1; attempt <= CONNTRACK_DELETE_ATTEMPTS; attempt++)); do
        conntrack_status=0
        # The C locale keeps the messages that are compared below in English.
        conntrack_output="$(LC_ALL=C conntrack -D "$1" "${QUARANTINE_NETWORK}" 2>&1)" || conntrack_status=$?
        if [[ "${conntrack_status}" -eq 0 ]]; then
            return 0
        fi
        if [[ "${conntrack_status}" -eq 1 && "${conntrack_output}" == *"0 flow entries have been deleted"* ]]; then
            return 0
        fi
        if [[ "${conntrack_status}" -ne 1 || "${conntrack_output}" != *"such conntrack doesn't exist"* ]]; then
            break
        fi
    done
    echo "error: conntrack -D $1 ${QUARANTINE_NETWORK} failed with status ${conntrack_status}: ${conntrack_output}" >&2
    return 1
}

# A connection that the box opened while rules were missing is ESTABLISHED for the chain, so it would pass for ever.
# Deleting every entry of the quarantine network lets only the connections of the computer become ESTABLISHED again.
# The filter also matches the computer's own address in the network, so open adb connections lose their tracking too
# and can stall or break: the capture must reconnect after the restore warning. The delete removes tracking state, not
# sockets: close_quarantine_sockets closes those, and runs before this delete.
# Both deletions are tried. Status 0: no entry of the network remains. 1: a deletion failed.
delete_quarantine_tracking_entries() {
    [[ "$#" -eq 0 ]] || fail "delete_quarantine_tracking_entries takes no arguments"

    local deletion_failed=false
    local match_option
    for match_option in --orig-src --orig-dst; do
        delete_tracking_entries_matching "${match_option}" || deletion_failed=true
    done
    [[ "${deletion_failed}" == false ]]
}

# Closes every connected socket between the computer and the quarantine network, whoever started it: the filter "dst"
# matches the peer, which is always the box. Without -a or -l, ss skips listening sockets and unconnected ones, so the
# services of the computer and the DHCP socket of dnsmasq stay. The computer's own adb connections close too, which the
# owner accepts. Without this, with nf_conntrack_tcp_loose=1 a packet that the computer sends on a socket that the box
# opened creates a tracking entry again, and the firewall accepts the connection.
# A UDP flow that the box started to an unconnected socket of the computer is not closed, but the OUTPUT chain drops
# what the computer sends to the box for it, so the flow cannot be accepted again.
# The exit status of ss -K proves nothing: ss exits with 0 also when a socket stays open, for example on a kernel
# without CONFIG_INET_DIAG_DESTROY. A listing after the kill is the proof. It has -H (no header) and -t -u (no
# unrelated RTNETLINK message), and leaves out SYN-SENT, SYN-RECV and TIME-WAIT, which are not sockets to close.
# A computer-started connection can finish between the kill and the listing, so the pair is tried more than once.
# Status 0: nothing is left to close (also when none matched). 1: ss failed, or a socket is still open.
close_quarantine_sockets() {
    [[ "$#" -eq 0 ]] || fail "close_quarantine_sockets takes no arguments"

    local kill_command=(ss -K dst "${QUARANTINE_NETWORK}")
    local listing_command=(ss -H -n -t -u state connected exclude syn-sent exclude syn-recv exclude time-wait
        dst "${QUARANTINE_NETWORK}")
    local attempt command_output command_status remaining_sockets=""
    for ((attempt = 1; attempt <= SOCKET_CLOSE_ATTEMPTS; attempt++)); do
        command_status=0
        command_output="$(LC_ALL=C "${kill_command[@]}" 2>&1)" || command_status=$?
        if [[ "${command_status}" -ne 0 ]]; then
            echo "error: ${kill_command[*]} failed with status ${command_status}: ${command_output}" >&2
            return 1
        fi
        remaining_sockets="$(LC_ALL=C "${listing_command[@]}" 2>&1)" || command_status=$?
        if [[ "${command_status}" -ne 0 ]]; then
            echo "error: ${listing_command[*]} failed with status ${command_status}: ${remaining_sockets}" >&2
            return 1
        fi
        if [[ -z "${remaining_sockets}" ]]; then
            return 0
        fi
    done
    echo "error: sockets of ${QUARANTINE_NETWORK} are still open after ${SOCKET_CLOSE_ATTEMPTS} attempts:" \
        "${remaining_sockets}" >&2
    return 1
}

# The rules go and come back as a whole, so that exactly one copy of each rule exists and the DHCP rule is in its place.
# Temporary drops cover the port while the rules are out: input, output and forwarding from and to the port, in both
# families. Once the full rule set is back, the cover goes and comes again, now above the permanent jumps, so that during
# the close and the delete nothing in either direction can create a tracking entry that the delete then removes, which
# would let a reconnecting adb connection stall. The sockets are closed first and the tracking entries deleted after,
# because a dying socket can send a packet that creates an entry, and nothing may create one after the delete. A failure
# ends the script through fail, and the clean-up then takes the port down and the drops with it.
restore_firewall_rules() {
    [[ "$#" -eq 0 ]] || fail "restore_firewall_rules takes no arguments"

    add_temporary_drops
    remove_firewall_rules || fail "could not remove the remaining firewall rules, so they were not restored"
    add_firewall_rules
    remove_temporary_drops || fail "could not remove the temporary drops of ${INTERFACE}"
    add_temporary_drops
    close_quarantine_sockets || fail "could not close the sockets of ${QUARANTINE_NETWORK}"
    delete_quarantine_tracking_entries \
        || fail "could not delete the connection-tracking entries of ${QUARANTINE_NETWORK}"
    remove_temporary_drops || fail "could not remove the temporary drops of ${INTERFACE}"
}

restore_firewall_if_missing() {
    [[ "$#" -eq 0 ]] || fail "restore_firewall_if_missing takes no arguments"

    local intact_status=0
    firewall_is_intact || intact_status=$?
    case "${intact_status}" in
        0) ;;
        1)
            restore_firewall_rules
            warn "firewall rules were missing and were restored"
            ;;
        *) fail "could not check the firewall rules" ;;
    esac
}

# The device is disconnected first, and its autoconnect is switched off explicitly, because the disconnect does nothing
# on a device that is not active. Without both, NetworkManager can start another profile on the cable once this one is
# gone. A profile that does not exist is not an error: an interrupted "connection add" may or may not have created it.
remove_profile() {
    [[ "$#" -eq 0 ]] || fail "remove_profile takes no arguments"

    nmcli device disconnect "${INTERFACE}" || warn "could not disconnect ${INTERFACE}"
    nmcli device set "${INTERFACE}" autoconnect no || {
        warn "could not switch off autoconnect on ${INTERFACE}"
        return 1
    }
    local delete_status=0
    nmcli connection delete "${PROFILE_NAME}" || delete_status=$?
    [[ "${delete_status}" -eq 0 || "${delete_status}" -eq 10 ]]
}

# True when the process runs and is not a zombie, which a process that nobody collects stays for a while.
process_is_running() {
    if [[ "$#" -ne 1 || ! "$1" =~ ^[0-9]+$ ]]; then
        fail "process_is_running requires a process id"
    fi

    kill -0 "$1" 2>/dev/null || return 1
    local stat_line
    { stat_line="$(<"/proc/$1/stat")"; } 2>/dev/null || return 1
    # The state letter follows the last closing parenthesis, which ends the command name.
    local after_command_name="${stat_line##*) }"
    [[ "${after_command_name:0:1}" != Z ]]
}

# Status 0: the process has ended within the wait. 1: it still runs after STOP_WAIT_POLLS polls.
wait_for_process_to_end() {
    if [[ "$#" -ne 1 || ! "$1" =~ ^[0-9]+$ ]]; then
        fail "wait_for_process_to_end requires a process id"
    fi

    local poll
    for ((poll = 0; poll < STOP_WAIT_POLLS; poll++)); do
        if ! process_is_running "$1"; then
            return 0
        fi
        sleep 0.1
    done
    ! process_is_running "$1"
}

# TERM first, KILL when the process is still there after the wait, so that a tool that ignores TERM cannot block the
# clean-up. Works for a child of this shell, which it collects (bash keeps the status of an ended child for wait), and
# for any other process, for which the poll is the only wait.
stop_process() {
    if [[ "$#" -ne 2 || -z "$1" || ! "$2" =~ ^[0-9]+$ ]]; then
        fail "stop_process requires a process name and a process id"
    fi

    local process_name="$1" process_id="$2" killed=false
    if ! kill -TERM "${process_id}" 2>/dev/null && process_is_running "${process_id}"; then
        warn "could not stop ${process_name}"
        return 1
    fi

    if ! wait_for_process_to_end "${process_id}"; then
        warn "${process_name} ignored TERM, sending KILL"
        killed=true
        if ! kill -KILL "${process_id}" 2>/dev/null && process_is_running "${process_id}"; then
            warn "could not stop ${process_name}"
            return 1
        fi
        if ! wait_for_process_to_end "${process_id}"; then
            warn "could not stop ${process_name}"
            return 1
        fi
    fi

    local wait_status=0
    wait "${process_id}" 2>/dev/null || wait_status=$?
    if [[ "${wait_status}" -eq 137 && "${killed}" == true ]]; then
        return 0
    fi
    case "${wait_status}" in
        0 | 143 | 127) ;;
        *)
            warn "${process_name} had stopped with exit status ${wait_status}"
            return 1
            ;;
    esac
}

# True when the process was started with the pid file of this script, which no other program uses.
process_uses_pid_file() {
    if [[ "$#" -ne 1 || ! "$1" =~ ^[0-9]+$ ]]; then
        fail "process_uses_pid_file requires a process id"
    fi

    grep -qaF -- "--pid-file=${PID_FILE}" "/proc/$1/cmdline" 2>/dev/null
}

# True when the process is a child of this shell, which cannot have a reused process id while it is not collected.
process_is_child_of_this_shell() {
    if [[ "$#" -ne 1 || ! "$1" =~ ^[0-9]+$ ]]; then
        fail "process_is_child_of_this_shell requires a process id"
    fi

    local stat_line
    { stat_line="$(<"/proc/$1/stat")"; } 2>/dev/null || return 1
    # The state letter and the parent process id follow the last closing parenthesis.
    local after_command_name="${stat_line##*) }"
    local from_parent_process_id="${after_command_name#* }"
    [[ "${from_parent_process_id%% *}" == "$$" ]]
}

# dnsmasq writes its pid file some time after it starts. In that time only the process id that the shell got when it
# started dnsmasq (or that the main process reported to the watchdog) names it. That id is used when it is a child of
# this shell, or when the process has the pid file option.
stop_unrecorded_dnsmasq() {
    [[ "$#" -eq 0 ]] || fail "stop_unrecorded_dnsmasq takes no arguments"

    local started_process_id="${DNSMASQ_PROCESS_ID:-}"
    if [[ -z "${started_process_id}" ]] || ! process_is_running "${started_process_id}"; then
        return 0
    fi
    if process_is_child_of_this_shell "${started_process_id}" || process_uses_pid_file "${started_process_id}"; then
        stop_process dnsmasq "${started_process_id}"
    fi
}

# dnsmasq writes its own pid file, so this works for a dnsmasq that the watchdog never saw and for a dnsmasq that an
# earlier run left behind. Nothing is signalled unless the process id in the file belongs to a process that is called
# dnsmasq and has the pid file option, because the id of a dnsmasq that died can belong to any process by now. A file
# that names another process is stale, and is removed so that it cannot block every later start.
# Status 0: no dnsmasq runs now. 1: the file is unusable or the process did not stop.
stop_dnsmasq() {
    [[ "$#" -eq 0 ]] || fail "stop_dnsmasq takes no arguments"

    if [[ ! -e "${PID_FILE}" ]]; then
        # An explicit status: a bare "return" in a trap takes the status from before the trap.
        stop_unrecorded_dnsmasq || return 1
        return 0
    fi
    local recorded_process_id
    recorded_process_id="$(<"${PID_FILE}")" || {
        warn "could not read ${PID_FILE}"
        return 1
    }
    if [[ ! "${recorded_process_id}" =~ ^[0-9]+$ ]]; then
        warn "${PID_FILE} does not hold a process id, so no dnsmasq was stopped"
        return 1
    fi

    local process_name
    { process_name="$(<"/proc/${recorded_process_id}/comm")"; } 2>/dev/null || return 0
    if [[ "${process_name}" != dnsmasq ]] || ! process_uses_pid_file "${recorded_process_id}"; then
        warn "process ${recorded_process_id} from ${PID_FILE} is ${process_name}, not our dnsmasq, not signalled"
        rm -f "${PID_FILE}" || {
            warn "could not remove ${PID_FILE}"
            return 1
        }
        return 0
    fi
    stop_process dnsmasq "${recorded_process_id}"
}

# A previous run that nothing could clean up (the script and its watchdog were both killed) leaves its dnsmasq, profile,
# firewall rules and lease file behind. The lock proves that no other run owns them. The lease file goes too, because a
# stale lease would show the run command an address that belongs to no box yet.
remove_stale_state() {
    [[ "$#" -eq 0 ]] || fail "remove_stale_state takes no arguments"

    stop_dnsmasq || fail "could not stop a stale dnsmasq"
    rm -f "${LEASE_FILE}" "${PID_FILE}" || fail "could not remove a stale ${LEASE_FILE} or ${PID_FILE}"

    local profile_status=0
    profile_exists || profile_status=$?
    case "${profile_status}" in
        0) remove_profile || fail "could not delete the stale profile ${PROFILE_NAME}" ;;
        1) ;;
        *) fail "could not check for a stale profile ${PROFILE_NAME}" ;;
    esac

    remove_firewall_rules || fail "could not remove every stale firewall rule"
    remove_temporary_drops || fail "could not remove a stale temporary firewall rule"
}

# Runs from a trap and from the watchdog, so it ignores signals and does nothing twice that harms. Every step runs even
# after a failure; status 1 means that a step failed. The firewall comes down last, and only when the profile is gone:
# a port that still has its address must keep its rules.
remove_quarantine() {
    [[ "$#" -eq 0 ]] || fail "remove_quarantine takes no arguments"

    trap '' INT TERM HUP PIPE
    local cleanup_failed=false
    echo "Restoring ${INTERFACE}." || true
    stop_dnsmasq || cleanup_failed=true

    if remove_profile; then
        remove_firewall_rules || {
            warn "firewall rules can remain, examine them with iptables -S"
            cleanup_failed=true
        }
        remove_temporary_drops || {
            warn "a temporary firewall rule can remain, examine the rules with iptables -S"
            cleanup_failed=true
        }
    else
        cleanup_failed=true
        warn "could not delete profile ${PROFILE_NAME}, so the firewall rules stay and ${INTERFACE} stays isolated"
        warn "when NetworkManager works, run \"nmcli connection delete ${PROFILE_NAME}\", then remove ${FIREWALL_CHAIN}"
    fi

    rm -f "${LEASE_FILE}" "${PID_FILE}" || {
        warn "could not remove ${LEASE_FILE} or ${PID_FILE}"
        cleanup_failed=true
    }
    echo "Unplug the box, then run \"nmcli device connect ${INTERFACE}\" to use the port normally again." || true
    [[ "${cleanup_failed}" == false ]]
}

# Options 3 (router) and 6 (DNS server) name the computer. Port 0 disables the DNS service of dnsmasq, so nothing
# answers the box, and the firewall drops what it sends.
start_dnsmasq() {
    [[ "$#" -eq 0 ]] || fail "start_dnsmasq takes no arguments"

    dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --log-facility=- --log-dhcp \
        --interface="${INTERFACE}" --bind-interfaces \
        --dhcp-range="${DHCP_RANGE}" \
        --dhcp-option=3,"${HOST_ADDRESS%/*}" --dhcp-option=6,"${HOST_ADDRESS%/*}" \
        --dhcp-leasefile="${LEASE_FILE}" --pid-file="${PID_FILE}" </dev/null 200>&- 201>&- &
    DNSMASQ_PROCESS_ID=$!
}

# dnsmasq is meant to run until the script ends, so any end of it is an error.
fail_because_dnsmasq_stopped() {
    [[ "$#" -eq 0 ]] || fail "fail_because_dnsmasq_stopped takes no arguments"
    [[ -n "${DNSMASQ_PROCESS_ID:-}" ]] || fail "dnsmasq was not started"

    local dnsmasq_status=0
    wait "${DNSMASQ_PROCESS_ID}" || dnsmasq_status=$?
    # The id is free for another process now, so the clean-up must not signal it.
    DNSMASQ_PROCESS_ID=""
    fail "dnsmasq stopped by itself with exit status ${dnsmasq_status}"
}

# Status 0: one turn of 0.1 seconds has passed. 1: the option is set and standard input reached end of file. Only with
# the option is standard input read; what arrives is ignored. A read that ends by a time-out is a normal turn.
wait_for_monitor_turn() {
    [[ "$#" -eq 0 ]] || fail "wait_for_monitor_turn takes no arguments"

    if [[ "${STOP_WHEN_INPUT_CLOSES}" != true ]]; then
        sleep 0.1 200>&- 201>&-
        return 0
    fi

    local read_status=0
    read -r -t 0.1 || read_status=$?
    if [[ "${read_status}" -eq 1 ]]; then
        return 1
    fi
    if [[ "${read_status}" -eq 0 ]]; then
        # A writer that never stops must not make the loop spin.
        sleep 0.1 200>&- 201>&-
    elif [[ "${read_status}" -le 128 ]]; then
        fail "could not read standard input, status ${read_status}"
    fi
}

exit_because_standard_input_closed() {
    [[ "$#" -eq 0 ]] || fail "exit_because_standard_input_closed takes no arguments"

    echo "Standard input was closed. The quarantine ends." || true
    exit 0
}

# Runs until a signal, an error or, with the option, the end of standard input. A signal interrupts every turn at once.
monitor_quarantine() {
    [[ "$#" -eq 0 ]] || fail "monitor_quarantine takes no arguments"
    [[ -n "${DNSMASQ_PROCESS_ID:-}" ]] || fail "dnsmasq was not started"

    local turns_since_firewall_check=0
    while true; do
        if ! wait_for_monitor_turn; then
            exit_because_standard_input_closed
        fi
        if ! process_is_running "${DNSMASQ_PROCESS_ID}"; then
            fail_because_dnsmasq_stopped
        fi
        turns_since_firewall_check=$((turns_since_firewall_check + 1))
        if [[ "${turns_since_firewall_check}" -ge "${MONITOR_TURNS_PER_FIREWALL_CHECK}" ]]; then
            turns_since_firewall_check=0
            restore_firewall_if_missing
        fi
    done
}

# One second. With the option the wait is ten monitor turns, so that the end of standard input is noticed here too.
wait_one_second() {
    [[ "$#" -eq 0 ]] || fail "wait_one_second takes no arguments"

    if [[ "${STOP_WHEN_INPUT_CLOSES}" != true ]]; then
        sleep 1 200>&- 201>&-
        return 0
    fi
    local turn
    for ((turn = 0; turn < 10; turn++)); do
        wait_for_monitor_turn || exit_because_standard_input_closed
    done
}

wait_for_link() {
    [[ "$#" -eq 0 ]] || fail "wait_for_link takes no arguments"

    echo "Waiting for a link on ${INTERFACE}. Connect the cable and power on the box."
    local device_state
    while true; do
        device_state="$(nmcli -g GENERAL.STATE device show "${INTERFACE}")" \
            || fail "could not read the state of ${INTERFACE}"
        if [[ "${device_state}" != *unavailable* ]]; then
            return 0
        fi
        wait_one_second
    done
}

# Status 1 when the watchdog cannot be written to, which means that it has ended.
tell_watchdog() {
    if [[ "$#" -ne 1 || -z "$1" ]]; then
        fail "tell_watchdog requires exactly one non-empty message"
    fi

    echo "$1" >&201 || {
        echo "error: could not write to the watchdog" >&2
        return 1
    }
}

# The watchdog is a copy of this script in a session of its own, so that a signal to the terminal or the process group
# does not reach it. It reads the write end of a pipe that only this process holds open, so the end of the pipe means
# that this process has ended, whatever the cause, SIGKILL included.
start_watchdog() {
    [[ "$#" -eq 0 ]] || fail "start_watchdog takes no arguments"

    exec 201> >(
        trap '' INT TERM HUP PIPE
        # shellcheck disable=SC2016
        exec setsid bash -c 'source "$1" && INTERFACE="$2" && run_watchdog' bash "${BASH_SOURCE[0]}" "${INTERFACE}"
    ) || fail "could not start the watchdog"
    tell_watchdog started || fail "the watchdog is not running"
}

# Reads what the main process reports. A "finished" line means that the main process has cleaned up and the watchdog
# changes nothing. The end of the pipe without it means that the main process died: clean up. dnsmasq is found through
# its pid file, and through the process id that the main process reports for the time before dnsmasq writes the file.
run_watchdog() {
    [[ "$#" -eq 0 ]] || fail "run_watchdog takes no arguments"

    validate_interface_name "${INTERFACE:-}"
    trap '' INT TERM HUP PIPE
    local report
    while read -r report; do
        case "${report}" in
            started) ;;
            finished) return 0 ;;
            dnsmasq\ *)
                if [[ "${report#dnsmasq }" =~ ^[0-9]+$ ]]; then
                    DNSMASQ_PROCESS_ID="${report#dnsmasq }"
                else
                    warn "the watchdog ignored an unusable dnsmasq report: ${report}"
                fi
                ;;
            *) warn "the watchdog ignored an unknown report: ${report}" ;;
        esac
    done
    echo "The quarantine script ended without a clean-up. The watchdog cleans up now." || true
    remove_quarantine
}

finish_quarantine() {
    [[ "$#" -eq 0 ]] || fail "finish_quarantine takes no arguments"

    local cleanup_status=0
    remove_quarantine || cleanup_status=$?
    # The watchdog must hear "finished" even after a failed clean-up, or it would run the clean-up a second time.
    tell_watchdog finished || true
    if [[ "${cleanup_status}" -ne 0 ]]; then
        exit "${CLEANUP_FAILED_STATUS}"
    fi
}

main() {
    parse_arguments "$@"
    require_host_prerequisites
    acquire_quarantine_lock
    # A write to a watchdog that has ended must fail with a message, not end this shell with SIGPIPE.
    trap '' PIPE
    start_watchdog

    # The watchdog covers every cause of death that these traps cannot, so they only need to exit.
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    trap 'tell_watchdog finished || true' EXIT
    remove_stale_state
    trap finish_quarantine EXIT

    # The firewall goes first: the box must find it in place the moment the link comes up. The profile starts without
    # autoconnect, so that a profile that NetworkManager commits after an interrupted add stays inert.
    add_firewall_rules
    # Entries that a run before this one left would make traffic of the box ESTABLISHED, and so accepted. So would a
    # socket that survived it, which can make an entry again once the address is back, so sockets go first.
    close_quarantine_sockets || fail "could not close the sockets of ${QUARANTINE_NETWORK}"
    delete_quarantine_tracking_entries \
        || fail "could not delete the connection-tracking entries of ${QUARANTINE_NETWORK}"
    nmcli connection add type ethernet ifname "${INTERFACE}" con-name "${PROFILE_NAME}" \
        ipv4.method manual ipv4.addresses "${HOST_ADDRESS}" ipv4.never-default yes \
        ipv6.method disabled connection.autoconnect no \
        || fail "could not create profile ${PROFILE_NAME}"
    nmcli connection modify "${PROFILE_NAME}" connection.autoconnect yes connection.autoconnect-priority 999 \
        || fail "could not set the autoconnect of profile ${PROFILE_NAME}"

    wait_for_link
    # The rules can have been removed during the wait, and the address must not reach an open port.
    restore_firewall_if_missing
    nmcli connection up "${PROFILE_NAME}" ifname "${INTERFACE}" </dev/null 200>&- 201>&- \
        || fail "could not bring up profile ${PROFILE_NAME}"

    start_dnsmasq
    tell_watchdog "dnsmasq ${DNSMASQ_PROCESS_ID}" || fail "the watchdog is not running"

    echo "Quarantine is active. The address of the box is in the DHCPACK line. Press Ctrl-C to stop."
    monitor_quarantine
}

# Sourcing the file, as the tests do, defines the functions without running them or changing the shell options.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    set -euo pipefail
    main "$@"
fi
