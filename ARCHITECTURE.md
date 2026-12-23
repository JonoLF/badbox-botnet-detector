# Detector architecture

A full scan isolates one Ethernet port and runs two checks in parallel. One records traffic from the box. The other examines the box through `adb`. Both use the same [Synthient indicators](https://github.com/synthient/public-research/blob/main/2026/11/Videostrong/README.md).

## Scan sequence

1. `run.py` loads the indicators that `make indicators` downloaded and verified. If the file is missing or invalid, the scan stops before it changes the network.
2. The [quarantine script](scripts/quarantine_network.sh) installs the firewall rules before the program asks you to connect the box.
3. `capture.py` starts the capture. The timer includes the time before you connect the box.
4. When the box gets a DHCP lease, `run.py` checks the address and starts the device checks on TCP port 5555.
5. At the end of the capture, the program waits for any device check in progress. It writes the report and closes the pipe to the quarantine script. This starts clean-up.

## Quarantine

The script blocks IPv4 and IPv6 forwarding on the selected port. It permits DHCP for IPv4 and lets the computer start an `adb` connection to the box. It blocks other traffic on the port.

The script checks for missing rules about every three seconds. It cannot detect another firewall manager placing a rule ahead of its rules. Restoring missing rules can interrupt an active device check.

During clean-up, the script disconnects the port and disables automatic connection. It removes the temporary network profile before it removes the firewall rules. A separate watchdog starts clean-up if the script stops unexpectedly.

**Unplug the box before you reconnect the port to another network.**

## What the report covers

| Check | Evidence | Limits |
| --- | --- | --- |
| Network | `network.py` compares DNS queries, destination addresses and ports with the indicators. | The capture covers IPv4 UDP traffic and TCP connection attempts. It cannot confirm URL paths or server TLS fingerprints. |
| Device | `scan.py` uses `adb.py` and `apk.py` to check package names, file hashes, SDK identifiers and certificates. | Private application data can be inaccessible. A package name match alone does not confirm infection. |

The report lists findings and incomplete checks separately. A failed check does not erase other results. A quiet box can still be infected.

## Capture start limitation

The connection prompt can appear before `tcpdump` is ready. If the capture fails, keep the box disconnected or unplug it immediately.

## Host requirements

A full scan requires Linux, NetworkManager and the [tools listed in the README](README.md#installation). The kernel must support the `conntrack`, `tcp` and `comment` matches, `--ctdir` and socket destruction (`CONFIG_INET_DIAG_DESTROY`).

Partial checks skip quarantine and live capture. Only the device check needs `adb`. Use an isolated connection for that check.
