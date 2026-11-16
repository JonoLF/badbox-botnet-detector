# badbox-botnet-detector

This program checks one Android TV box for the BADBOX botnet. Synthient names this part of the botnet Videostrong (XCPE). One command isolates the box on an Ethernet port, records the network traffic of the box, examines the box through `adb`, and prints one report. The report compares the box and its traffic with the indicators that Synthient published. The indicator source is a verbatim copy of the Synthient README, in `src/badbox_botnet_detector/data/synthient_readme.md`. The research is the work of Synthient. See "Credits".

WARNING: The box is hostile. Do not connect it to a network that you trust. The program isolates the box on a port of its own, and it treats every byte and every string from the box as untrusted input. The program changes the network settings and the firewall of your computer while it runs, and it needs root for this. Read "How the program works" before you run the full check, and do not use the computer for other network work on the same port.

## Installation

### Prerequisites

You must have [uv](https://docs.astral.sh/uv/) and GNU Make on your computer. The program uses Python 3.14 or later. The command `uv sync` installs it. The Python packages that the program needs at run time are `tqdm` and `typer`. The development tools are `pytest`, `ruff`, `ty` and `types-tqdm`.

The full check needs these host tools. The package names are the names on Debian and Ubuntu. Other distributions use other names.

| Tool | Package | Who runs it |
| --- | --- | --- |
| `sudo` | `sudo` | The run command (`sudo -v`), the script and the capture. |
| `nmcli` | `network-manager` | The script. |
| `iptables`, `ip6tables` | `iptables` | The script. |
| `conntrack` | `conntrack` | The script. |
| `ss` | `iproute2` | The script. |
| `dnsmasq` | `dnsmasq-base` or `dnsmasq` | The script. |
| `flock`, `setsid` | `util-linux` | The script. |
| `timeout` | `coreutils` | The capture. |
| `tcpdump` | `tcpdump` | The capture. |
| `adb` | `adb` | The device checks. |

The script checks for `nmcli`, `iptables`, `ip6tables`, `conntrack`, `ss`, `dnsmasq`, `flock` and `setsid` before it changes anything. It does not check for `sudo`, `timeout`, `tcpdump` or `adb`. A missing tool of that group causes an error when the program first uses it.

The Linux kernel must also provide these functions:

- The iptables extension modules `conntrack` (with the option `--ctdir`), `tcp` and `comment`.
- Socket destruction for `ss -K`. This is the kernel option `CONFIG_INET_DIAG_DESTROY`.

A partial run (`--only-device-checks` or `--only-network-check`) needs `adb` only for `--only-device-checks`, and needs none of the other tools. For development you also need [shellcheck](https://www.shellcheck.net/) and [bats](https://bats-core.readthedocs.io/). The `make check` target uses shellcheck, and the `make test` target uses bats with GNU `parallel`. On Debian and Ubuntu, run `sudo apt install shellcheck bats parallel`.

### Steps

1. Clone this repository.
2. Go to the root directory of the repository.
3. Run `uv sync` to install Python and the development tools.

## Usage

There is one command: `uv run badbox-botnet-detector`. You can also start it with `uv run python -m badbox_botnet_detector`. Run it as your normal user. Do not use `sudo`. The program asks for `sudo` itself when it needs root.

```sh
uv run badbox-botnet-detector [--interface NAME] [--hours N]
uv run badbox-botnet-detector [--only-device-checks HOST:PORT] [--only-network-check PATH]
uv run badbox-botnet-detector --report-from PATH
uv run badbox-botnet-detector --help
uv run badbox-botnet-detector --version
```

### The options

| Option | Meaning |
| --- | --- |
| `--interface NAME` | The Ethernet port for the box. Full check only. Without it, the program lists the wired Ethernet ports and asks. |
| `--hours N` | The length of the capture, as a whole number of hours. Full check only. The default is 2. The minimum is 2. |
| `--only-device-checks HOST:PORT` | Run the device checks only, on a box that you can already reach. The port must be from 1 to 65535. |
| `--only-network-check PATH` | Run the network check only, on a saved capture file. |
| `--report-from PATH` | Print the report again from a `scan-data` file of an earlier full check. Nothing else runs. |
| `--help`, `-h`, `--version` | Show the help or the version and stop. |

`--interface` or `--hours` together with `--only-device-checks` or `--only-network-check` is a usage error. The program stops with status 2 before it does anything.

`--report-from` together with any other option is also a usage error. `--report-from` reads the file, prints the report and exits with the status of that report. It does not read the capture file again, it does not connect to the box, and it writes no file. A file that the program cannot read, or a file with a different set of fields (for example from another version of the program), is an error with status 2.

### What runs

Without `--only-device-checks` and without `--only-network-check`, the command does the full timed check. With one or both of them, the command does a partial run. A partial run starts no quarantine, records no capture and never calls `sudo`.

| Options | Quarantine and capture | Device checks | Network check | Item that was not checked |
| --- | --- | --- | --- | --- |
| none | yes | yes | yes, on the new capture | none |
| `--only-device-checks` | no | yes | no | `network indicators`: no capture was supplied |
| `--only-network-check` | no | no | yes | `device checks`: no device address was given |
| `--only-device-checks` and `--only-network-check` | no | yes | yes | none |

A partial run prints the report and does not write a report file. The device checks show their progress bar. Example:

```sh
uv run badbox-botnet-detector --only-device-checks 192.168.77.14:5555 --only-network-check captures/capture-2026-11-15T18-41-00.log
```

For `--only-device-checks`, accept the debugging prompt on the television when it appears. If the device checks fail, the program prints the error at once and still checks the capture file, if you gave one. If the capture file does not exist or the program cannot read it, the report shows the network indicators as not checked.

### The full check, step by step

The full check is timed and ends by itself. You do not press Ctrl-C to end it. This is what you see and do:

1. You run the command. If there is more than one wired Ethernet port and you gave no `--interface`, the program prints a numbered list and asks `Number of the port for the box: `. If there is only one port, the program uses it. If the input is not a terminal, the program stops and tells you to use `--interface`.
2. The program asks for your `sudo` password one time. Do this before you connect anything.
3. The program starts the quarantine script and the capture. Two progress bars appear: `Traffic capture` and `Device checks`. The program prints this message when the firewall is in place and the capture runs: "The firewall is in place and the capture has started. The capture period of N hours has started, and it includes the time before the box connects. Connect the box to the port and power it on. The script log is PATH." Do not connect the box before this message. If `tcpdump` fails at once, the message does not appear.
4. You connect the box to the port with a cable and you power it on. The box must offer `adb` on TCP port 5555.
5. When the box has an address, the program prints "The box has the address A. Starting the device checks." Accept the debugging prompt on the television when it appears. Until you accept it, the program tries the connection again every 10 seconds, for 10 minutes. If the connection fails for a different reason, or the 10 minutes end, the program prints the error at once, and the capture continues.
6. The capture runs for the full period. The device checks run at the same time.
7. When the period ends, the program waits for a device check that is already running. A box that never took an address becomes an item that was not checked.
8. The program prints the report and writes it to `captures/report-<start time>.md`. It prints each line of the script log that starts with `warning: firewall rules were missing`.
9. The program closes its pipe to the script, prints "Ending the quarantine: the input of the script is closed. Waiting for its clean-up.", waits for the script to clean up, and exits.
10. You unplug the box. To use the port normally again, you run `nmcli device connect NAME`. See "The state of the port afterwards".

If a part of the check fails, the report still shows the other part. If the program has an error of its own, it says so, ends the quarantine and exits with status 2. If the program stops for any other reason, for example when you close the terminal, the pipe closes and the quarantine ends. This is intended.

If the script does not end within 180 seconds after the pipe is closed, the program prints that the quarantine did not end and that the box may still be connected to an open port. The program keeps waiting, so that Ctrl-C in the same terminal still reaches the script. You can also run `sudo kill PID` in another terminal. The program prints the process number.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | No finding, and every check ran. |
| 1 | The check found at least one finding. This is so also when an item was not checked. |
| 2 | An error occurred, or a check did not run, and there is no finding. |

Status 2 is also the status for a usage error, for a script that ended before the run ended, for a script whose clean-up failed, for a capture that failed (also when the report has a finding), and for a run that stopped before a report existed. The program catches every error, prints a clear message to standard error, and exits with status 2. A partial run with only one of the two options always has an item that was not checked, so its status is 2, or 1 when it has a finding.

### The files in captures/

The full check writes these files to the directory `captures/` in the root directory of the repository. `<start time>` is the time when the run started, in the form `2026-11-15T18-41-00`. The capture file is an exception: its time is the time when the capture started, which is some seconds later, so its name can differ from the names of the other two files. The directory is not in git. The program never overwrites a file. If a file exists, the program stops.

- `capture-<capture start time>.log` is the capture, as `tcpdump` wrote it.
- `quarantine-<start time>.log` is the output of the quarantine script (standard output and standard error).
- `report-<start time>.md` is the report, in Markdown.
- `scan-data-<start time>.json` is the full result as JSON: each finding, each item that was not checked, the counts, the network results and the indicator set. It holds all the data of the report. The option `--report-from` makes the report again from this file.
- `unreadable-paths-<start time>.txt` is the list of the paths that the partition sweep could not read without root. The program writes it only when there is such a path.

### Ctrl-C

Ctrl-C is the early abort of the full check. The terminal sends the signal to the program and to the script. The program aborts the device checks, closes the pipe, waits for the script to clean up, and exits with status 2 (if the report already exists, the status is the status of the report). If no report exists yet, the capture stays in `captures/`, and the program prints `uv run badbox-botnet-detector --only-network-check PATH [--only-device-checks HOST:PORT]` so that you can check the capture later. In a partial run, Ctrl-C stops the program with status 2.

## How the program works

The full check uses three parts. The quarantine script (`scripts/quarantine_network.sh`) runs as root and isolates the port. The capture (`capture.py`) records what the box sends. The device checks (`scan.py`) examine the box through `adb`. The run command (`run.py`) starts the three parts in the right order, ends them, and makes the report. The sections below follow the order of a run.

### The run command (run.py)

**Choice of the port.** The program reads `/sys/class/net`. It keeps an entry only when the entry has a `device` directory (a physical port), has no `wireless` and no `phy80211` entry, and has the type `1` (Ethernet). It sorts the names. A name that you give with `--interface` must have the shape that the script accepts (1 to 15 letters, digits, `_`, `.` or `-`, and it starts with a letter or a digit), and it must be in the list. If the list is empty, the program stops with the error "No wired Ethernet port was found on this computer."

**Indicators and `sudo`.** The program loads the indicators first. An error in the indicator data stops the run before `sudo` runs. Then the program runs `sudo -v`. The password question comes before any progress bar. The program assumes that the `sudo` credentials are still valid when the script and the capture start a few seconds later.

**The adb port.** The program uses the fixed `adb` port 5555. The address of the box comes from the lease file. The adb serial is the address with `:5555`.

**Start of the script.** The program creates `captures/quarantine-<start time>.log` and starts `sudo scripts/quarantine_network.sh --interface NAME --stop-when-input-closes`. The standard output and the standard error of the script go to the log file. The standard input of the script is a pipe. The program keeps the writing end open and never writes to it. When the program closes the pipe, or when the program dies, the script sees the end of its input and ends the quarantine. The script runs in the process group of the program, so Ctrl-C in the terminal reaches it.

**The log lines that the program waits for.** The program waits until the script writes `Waiting for a link on`. The firewall is in place, the sockets and tracking entries are cleared and the network profile exists before the script writes this line. Only then does the program start the device thread and the capture. The second line is `Quarantine is active`. The script writes it after the link is up and dnsmasq runs. The program polls the log each 0.5 seconds. If the script ends before the line appears, the program stops with an error. The error shows the last 20 lines of the log.

**The two threads.** The main thread runs the capture. A second thread (a daemon thread) runs the device checks. The second thread works in this order:

1. It waits until the capture runs. If the capture never starts, the thread stops. The cause in the report is the capture failure.
2. It prints the message that tells you to connect the box.
3. It waits for the line `Quarantine is active`.
4. It waits until the lease file `/run/box-quarantine.leases` has a lease. It polls each 2 seconds.
5. It prints the address and starts the device checks on `ADDRESS:5555`.

The waits in steps 3 and 4 check the script. If the script has ended, the thread stops with an error. The wait in step 1 does not check the script. Each wait also checks a stop flag. The main thread sets this flag when the capture period ends. A thread that still waits for the box then gives up, and the report shows `device checks` with the cause "the box did not take an address before the capture period ended". A scan that is already running when the period ends continues to its end. The thread keeps every exception in a shared outcome object. It prints an error at once, through `tqdm.write`, so that the progress bars stay whole. It does not print an error for a stopped wait or for an abort that you asked for.

**The lease file and the address check.** The program reads the first line of the lease file that is not empty. A dnsmasq lease line has the fields `expiry MAC address name client-id`. The program takes the third field. The address must be an IPv4 address in `192.168.77.0/24`, and it must not be `192.168.77.1` (the computer) or `192.168.77.255` (the broadcast address). If the line has fewer than 3 fields or the address is not valid, the program raises an error and the device checks do not run. A missing lease file means that there is no lease yet. The program is careful here because the box is hostile and the address comes from the box.

**The progress bars.** The capture bar is at position 0. It counts seconds. It shows the number of captured lines. The device bar is at position 1. One step is one APK file (base file or split file), plus one step for the OTA certificates and one for the partition sweep. The device bar shows the package name that is in work.

**The abort signal.** The program has one abort signal (a `threading.Event`) for the device checks. The program sets it when the capture fails, when the run has an error of its own, and on Ctrl-C. The scan looks at the signal before it starts any `adb` work, before each APK file, before the OTA check and before the partition sweep. It does not stop an `adb` command that is already running. After it sets the signal, the program waits at most 10 seconds for the thread. If the thread does not stop, the program says so and continues. The device checks that were aborted keep the findings that they made before. The report lists the device checks as not checked.

**How the report and the status come about.** When the capture ends, the main thread sets the stop flag. If the capture did not fail, it waits for the device thread without a time limit. Then it checks whether the script is still alive. If the script has ended, the program prints the end of the script log, and it marks the capture as not complete. The program builds the device result from the thread outcome. If the scan gave a result, the program uses it. If the scan failed or was aborted, the program makes a device result that has the item that was not checked. Then the program adds the network check (see "The report"), writes `captures/report-<start time>.md`, prints the report, and prints the lines of the script log that start with `warning: firewall rules were missing`. After the script ends, the program reads the log again and prints the warning lines that came later.

The exit status is the status of the report (0, 1 or 2), with these exceptions. The status is 2 when no report exists, when the run stopped with an error, when the capture failed, when the script ended before the end of the run, and when the script ended with a status other than 0 (and you did not press Ctrl-C).

**Every early end.**

- A usage error ends the program with status 2 before anything starts.
- No port, an unknown port, or several ports without a terminal end the run before `sudo` runs.
- A failed `sudo -v` ends the run. The same is true if the log file cannot be created (it must not exist) or the script cannot start.
- A script that ends before it writes `Waiting for a link on` ends the run. The program shows the end of the log and ends the quarantine.
- A failed capture (`tcpdump` missing, exit status other than 0 or 124, or a file that cannot be written) aborts the device checks. The report still appears, with the item `network capture` that was not checked. The status is 2.
- A script that ends during the run does not stop the capture. The device thread notices it at its next wait and stops with an error. The program finds it when the capture ends, prints the end of the log, and marks the network check as partial. The report is made and the status is 2.
- Ctrl-C aborts the device checks and ends the quarantine. No report is made unless it was already built. If no report exists, the status is 2. If the report exists, the status is the status of the report (but 2 after a failed capture or a script that ended early).
- An error of the program itself prints the device findings found so far and the state of the device checks, ends the quarantine, and gives status 2.
- After the pipe is closed, the program waits for the script without a limit. Ctrl-C during this wait only means: keep waiting, because the script got the signal too.

### The quarantine (scripts/quarantine_network.sh)

The script makes a dead-end network for the box. The box gets an address and the computer as its router, but no service answers, and the firewall refuses everything that the box starts. The script only isolates. It does not record traffic and it has no timer. The normal way to start it is the run command. You can also start it by hand: `sudo scripts/quarantine_network.sh --interface NAME [--stop-when-input-closes]`.

**The options.** `--interface NAME` is mandatory. `--stop-when-input-closes` is optional and is only allowed after the name. The script accepts only these two forms. With a missing, an extra, a repeated, an unknown or a misplaced argument, the script prints `error: usage: quarantine_network.sh --interface NAME [--stop-when-input-closes]` and exits with status 1. The script examines the name before it does anything else. Then it checks that it runs as root (`error: run this script with sudo`), that the eight tools exist (`error: TOOL is not installed`) and that `/sys/class/net/NAME` exists.

**The lock.** The script opens `/run/box-quarantine.lock` on file descriptor 200 and takes an exclusive, non-blocking `flock`. A second run stops with `error: a quarantine is already running` and changes nothing. Every process that inherits descriptor 200 holds the lock. The background tools that the script starts close descriptors 200 and 201 so that they cannot hold the lock after the script ends.

**The watchdog.** The script starts a watchdog before it changes anything. The watchdog is a second copy of the script, started with `setsid`. It has its own session, so a signal to the terminal or to the process group does not reach it. It ignores INT, TERM, HUP and PIPE. It holds the lock. The script holds the writing end of a pipe to the watchdog (descriptor 201). The script sends these lines through the pipe: `started`, `dnsmasq PID` (when dnsmasq has started) and `finished` (when the clean-up is done). When the pipe closes without `finished`, the script has died, SIGKILL included, and the watchdog runs the same clean-up. When `finished` arrives, the watchdog ends and changes nothing. The watchdog stops dnsmasq through the pid file, or through the process number that the script reported, so it also works for a dnsmasq that did not yet write its pid file. A new run stops with `a quarantine is already running` until the watchdog has finished.

**The traps.** INT, TERM and HUP end the script with the status 130, 143 and 129. The traps only call `exit`. The clean-up runs from the EXIT trap. The clean-up ignores INT, TERM, HUP and PIPE.

**The stale state.** After the script takes the lock, it removes what a dead earlier run can have left behind: a dnsmasq that is still there (found through the pid file), the lease file and the pid file, the profile `box-quarantine`, the firewall rules and the temporary drops. Any step that fails stops the script with an error.

**The order of the set-up.**

1. Examine the arguments and the host (name, root, tools, port).
2. Take the lock and start the watchdog.
3. Remove the stale state.
4. Add the firewall rules. The firewall goes first, so that it is in place when the link comes up.
5. Close the sockets between the computer and `192.168.77.0/24` and delete the tracking entries of that network. Entries from an earlier run would make traffic of the box look like part of an accepted connection.
6. Create the NetworkManager profile and set its autoconnect (see below).
7. Print `Waiting for a link on NAME. Connect the cable and power on the box.` and wait until NetworkManager no longer says that the device is `unavailable`. The script polls each second.
8. Check the firewall again (the rules can have been removed during the wait) and restore them if they are missing.
9. Bring the profile up.
10. Start dnsmasq and tell the watchdog its process number.
11. Print `Quarantine is active. The address of the box is in the DHCPACK line. Press Ctrl-C to stop.` and start the monitor loop.

**The NetworkManager profile.** The script runs `nmcli connection add type ethernet ifname NAME con-name box-quarantine ipv4.method manual ipv4.addresses 192.168.77.1/24 ipv4.never-default yes ipv6.method disabled connection.autoconnect no`. The address of the computer on the port is `192.168.77.1/24`. The profile has no default route and IPv6 is off. The profile starts with autoconnect off. After the profile exists, the script sets `connection.autoconnect yes` and `connection.autoconnect-priority 999`. NetworkManager then prefers this profile to a profile such as `Wired connection 1`. A profile that NetworkManager commits late, for example after an interrupted set-up, stays inert because autoconnect was off when it was created.

**DHCP with dnsmasq.** The script starts dnsmasq with `--keep-in-foreground` as a background job of the script, with these options: `--keep-in-foreground --conf-file=/dev/null --port=0 --log-facility=- --log-dhcp --interface=NAME --bind-interfaces --dhcp-range=192.168.77.10,192.168.77.20,1h --dhcp-option=3,192.168.77.1 --dhcp-option=6,192.168.77.1 --dhcp-leasefile=/run/box-quarantine.leases --pid-file=/run/box-quarantine.pid`. The meaning:

- `--conf-file=/dev/null` ignores the configuration of the system.
- `--port=0` switches off the DNS service of dnsmasq, so nothing answers a DNS query.
- `--log-facility=- --log-dhcp` writes the DHCP messages to standard error, which is the log of the script. The address of the box is in the DHCPACK line.
- `--interface` with `--bind-interfaces` limits dnsmasq to the port.
- The range has 11 addresses (192.168.77.10 to 192.168.77.20) and a lease time of 1 hour.
- Option 3 (router) and option 6 (DNS server) name the computer, `192.168.77.1`.

The box therefore sends its traffic to the computer. Its first packet to each destination, for example a DNS query to the computer or a TCP SYN to a fixed address, arrives at the port, and `tcpdump` records it. `tcpdump` sees the packet before the firewall drops it. Nothing answers. A name lookup never succeeds, so a connection attempt appears in the capture only for an address that is fixed in the firmware. dnsmasq writes the leases to `/run/box-quarantine.leases`. The script does not set the file mode, and the run command reads the file as the normal user (see "Items that are not verified").

**The firewall.** The firewall decides by the interface and by the direction of the connection in the tracking table. Never by an address. All calls carry `-w 5`, so that a call waits up to 5 seconds when another program holds the xtables lock. There are two chains in each address family. The chains are filled before any jump to them exists. The jumps go to the top of the built-in chains, so that an allow rule of another firewall cannot let the box in or out. RELATED is not accepted: an ICMP error from the box is not needed, and RELATED would also match what belongs to a connection that the box started.

Chain `BOX_QUARANTINE` decides what the box sends to the computer (INPUT):

| Position | Rule | IPv4 | IPv6 | Purpose |
| --- | --- | --- | --- | --- |
| 1 | `-p tcp --sport 5555 -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT` | yes | yes | The reply of the box in an `adb` connection that the computer started. |
| 2 | `-p udp --dport 67 -j ACCEPT` | yes | no | The DHCP request that dnsmasq needs. |
| last | `-j DROP` | yes | yes | Everything else that the box sends: a new connection, DNS, ICMP, any other UDP. |

Chain `BOX_QUARANTINE_OUTPUT` decides what the computer sends to the box (OUTPUT):

| Position | Rule | IPv4 | IPv6 | Purpose |
| --- | --- | --- | --- | --- |
| 1 | `-p udp --sport 67 --dport 68 -j ACCEPT` | yes | no | The DHCP answers of dnsmasq. |
| next | `-p tcp --dport 5555 --syn -m conntrack --ctstate NEW -j ACCEPT` | yes | yes | A new `adb` connection that the computer starts. It must be a SYN, so a packet from the middle of a stream cannot create a tracking entry. |
| next | `-p tcp --dport 5555 -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j ACCEPT` | yes | yes | The packets that follow, in the direction of a connection that the computer started. |
| last | `-j DROP` | yes | yes | Everything else that the computer sends to the box: ICMP, other UDP, and any answer to a flow that the box started. |

The jumps, in order of creation: `INPUT -i NAME -j BOX_QUARANTINE`, `OUTPUT -o NAME -j BOX_QUARANTINE_OUTPUT`, `FORWARD -i NAME -j DROP` and `FORWARD -o NAME -j DROP`. The DHCP rule of the INPUT chain is inserted at position 2 after the other rules exist. The two FORWARD drops stop the computer from acting as a router for the box. ARP is not filtered by iptables, so it works. Only `adb` (TCP to port 5555, started by the computer) and the DHCP exchange work. If the run command ever uses another `adb` port, the rules must change.

**The firewall watch.** In the monitor loop, one turn lasts 0.1 seconds. Every 30 turns (about every 3 seconds), the script examines its firewall in IPv4 and in IPv6. It checks that both chains exist, and that each jump, each FORWARD drop and each chain rule is present (`iptables -C`). A rule is present or absent according to the exit status of the check (0 or 1). Any other status is an error, and the script stops with `error: could not check the firewall rules`. The check does not look at the position of a rule. When a rule is missing, the script restores the whole rule set and prints `warning: firewall rules were missing and were restored`. The run command shows this line in its output. A reload of another firewall manager (for example `firewall-cmd --reload`) can remove the rules. Until the next check the port is open. Do not reload a firewall manager during a quarantine. The same loop notices a dnsmasq that stopped by itself. The script then prints `error: dnsmasq stopped by itself with exit status N`, cleans up, and exits with status 1.

**The restore.** A restore uses a temporary cover: four rules with the comment `box-quarantine-temporary` that drop traffic. The rules are `INPUT -i NAME`, `OUTPUT -o NAME`, `FORWARD -i NAME` and `FORWARD -o NAME`, in both families, inserted at the top. The restore runs in this order:

1. Add the temporary drops.
2. Remove the remaining permanent rules.
3. Add the full permanent rule set again. The permanent jumps are inserted above the cover, so the chains decide once the rule set is back.
4. Remove the temporary drops.
5. Add the temporary drops again, now above the permanent jumps.
6. Close the sockets.
7. Delete the tracking entries.
8. Remove the temporary drops.

A short gap remains between step 4 and step 5. In the gap only the permanent chains decide. During a restore the temporary OUTPUT drop also blocks DHCP answers, so the box retries. Any failure stops the script through `fail`, and the clean-up takes the port down and removes the drops with it.

**The socket close and the tracking delete.** A connection that the box opened while the rules were missing is ESTABLISHED in the tracking table, so the chains would accept it for ever. The close and the delete stop this.

- The close runs `ss -K dst 192.168.77.0/24`. It closes every connected socket between the computer and the box network, whoever started it. It does not close listening sockets or unconnected sockets, so the services of the computer and the DHCP socket of dnsmasq stay. It also closes the `adb` connections of the computer. A device check in progress then fails, and the report shows the related item as not checked. The owner accepts this. The close runs first because, with `nf_conntrack_tcp_loose=1`, a packet that the computer sends on a socket that the box opened would create a tracking entry again.
- The exit status of `ss -K` proves nothing: it exits with 0 also when a socket stays open. The script therefore lists the sockets after each close (`ss -H -n -t -u state connected exclude syn-sent exclude syn-recv exclude time-wait dst 192.168.77.0/24`). It tries up to 3 times. If a socket is still open, the script stops with an error and removes the quarantine. If no socket matched, that is not an error.
- The delete runs `conntrack -D --orig-src 192.168.77.0/24` and `conntrack -D --orig-dst 192.168.77.0/24`. A delete that matches nothing (message `0 flow entries have been deleted`) is not a failure. A delete that fails because an entry ended in the meantime (`such conntrack doesn't exist`) is repeated, up to 3 times. Any other failure stops the script.
- A UDP flow that the box started to an unconnected socket of the computer is not closed. The OUTPUT chain drops what the computer sends to the box for it, so the flow cannot be accepted again.

**`--stop-when-input-closes`.** With this option, the script reads its standard input in the monitor loop (`read -t 0.1`) and while it waits for the link. Data that arrives is ignored. The end of the input prints `Standard input was closed. The quarantine ends.`, runs the normal clean-up, and exits with status 0. Without the option, the script never reads its standard input. The input is not read during the first set-up steps, so an end of input is noticed at the wait for the link.

**The clean-up.** The clean-up runs at every end of the script. It is also what the watchdog runs. It does these steps in this order, and it tries every step even after a failure:

1. Print `Restoring NAME.`
2. Stop dnsmasq. Before the script sends a signal, it checks that the process from the pid file is called `dnsmasq` and has the option `--pid-file=/run/box-quarantine.pid`. If not, the file is stale: the script sends no signal, prints a warning and removes the file. The script sends TERM. If dnsmasq is still there after 3 seconds, it sends KILL. For a short time after the start, dnsmasq has not written its pid file, so the script uses the process number that it got when it started dnsmasq.
3. Disconnect the port, switch off autoconnect on the port, and delete the profile. A profile that does not exist is not an error. Autoconnect is switched off explicitly because the disconnect does nothing on a port that is not active.
4. If the profile is gone, remove the firewall rules of both families (the jumps, the two FORWARD drops and both chains) and remove the temporary drops. If autoconnect could not be switched off or the profile could not be deleted, for example because NetworkManager does not run, the script keeps the firewall rules on purpose, prints a warning and the port stays isolated.
5. Remove the lease file and the pid file.
6. Print `Unplug the box, then run "nmcli device connect NAME" to use the port normally again.`

After the clean-up, the script tells the watchdog `finished`, also when the clean-up failed, so that the clean-up does not run twice. The lock is free after the script ends.

**The exit statuses of the script.**

| Status | Cause |
| --- | --- |
| 0 | The end of standard input (with the option). |
| 130, 143, 129 | INT, TERM, HUP. |
| 1 | An error: bad arguments, a missing tool, the lock, a failed step, a failed firewall check, a socket that could not be closed, a tracking delete that failed, or a dnsmasq that stopped. |
| 3 | The clean-up could not do a step. This status replaces the status of the cause. The script prints a warning that names the step. |

**The state of the port afterwards.** The script leaves the port disconnected on purpose, with autoconnect off. NetworkManager does not start another profile on the cable until you run `nmcli device connect NAME`. This prevents an open profile on the cable of a hostile box. If the profile could not be deleted, run `nmcli connection delete box-quarantine` when NetworkManager works, and then start the script again. The next start removes the remaining rules. Until then, the next start stops with an error at its check of stale state. If the script and its watchdog are both killed, the quarantine stays until the next start.

### The capture (capture.py)

The capture records what the box sends. The command line is exactly:

```
sudo timeout --foreground --signal=INT SECONDS tcpdump -i NAME -n -l -tttt -Q in 'ip and (udp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn))'
```

`SECONDS` is the number of hours times 3600. Do not change the `tcpdump` options, because `network.py` depends on the output format.

| Part | Meaning |
| --- | --- |
| `sudo` | `tcpdump` needs root. The program uses the credentials from `sudo -v`. |
| `timeout --foreground --signal=INT SECONDS` | Ends `tcpdump` with INT at the end of the period. `--foreground` keeps `timeout` in the process group of the terminal, so that Ctrl-C reaches `tcpdump`. `timeout` exits with status 124 when it ended the command at the end of the period. This is the success case. |
| `-i NAME` | Capture on the port of the box. |
| `-n` | Do not resolve names. The capture holds numeric addresses. |
| `-l` | Line buffering, so each line reaches the file as it arrives. |
| `-tttt` | Print the date and the time on each line. |
| `-Q in` | Capture only packets that arrive at the computer, which are the packets that the box sends. |
| `ip` | IPv4 only. |
| `udp` | Every UDP packet. This includes DNS queries. |
| `tcp[tcpflags] & (tcp-syn\|tcp-ack) == tcp-syn` | A TCP packet with SYN set and ACK not set. This is a connection attempt. Replies and other segments are not recorded. |

The period is a whole number of hours, at least 2 (`MINIMUM_PERIOD_HOURS`), default 2. The period counts from the moment that `tcpdump` starts. It includes the time before you connect the box. The file is `captures/capture-<capture start time>.log`, with the time when `tcpdump` started. The program opens it for exclusive creation and refuses to overwrite a file. A reader thread copies each line from `tcpdump` to the file and flushes it, and counts the lines. The bar `Traffic capture` follows the clock, not only the lines, and shows the line count. The program reads the standard error of `tcpdump` after the output ends.

The result of the capture:

- Exit status 124: the full period completed.
- Exit status 0: `tcpdump` ended before the period, for example after a signal that only `tcpdump` got. A Ctrl-C in the terminal also reaches the program, which then stops the capture with an interrupt and makes no capture result. The capture is not complete, and the report shows the item "the capture ended before its full period, so the network check covers only part of it".
- Any other status, a `tcpdump` that cannot start, a file that cannot be created or written: a `CaptureError`. The lines that were captured stay in the file.

On every path, the program waits for `tcpdump` to end, closes the file and the bar, and keeps the file. After the first Ctrl-C, the program still waits for the root process to end. A second Ctrl-C during this wait stops the wait.

What the capture can show: each UDP packet that the box sends (DNS queries and others) and each TCP connection attempt, with the address and port of the destination. What it cannot show: IPv6 traffic, ICMP, TCP replies, packet contents, and anything that the box sends over another link. Because the box gets no DNS answers, a TCP connection attempt appears only for an address that is fixed in the firmware. The capture of a quiet period proves nothing about the box.

### The capture parser and the network check (network.py)

The parser reads the capture file as text (bytes that are not valid UTF-8 are replaced). It splits the text on newlines only. A line is classified when it has this form: a timestamp with date and time and 6 to 9 digits of fraction, then `IP`, a source address with an optional port, ` > `, a destination address with an optional port, a colon and the payload. Both addresses must be valid IPv4 addresses and the ports must not be above 65535. A packet without a port (a later fragment or an ICMP packet) is read with port 0.

Each classified line gives observations of one of four kinds:

- `dns_query`: the payload is a DNS query (an ID and flags, then one or more questions with a type, an optional class and a name, and the length in brackets). One observation is made for each question. The name is made lower case.
- `udp_packet`: the payload is `UDP, length N`.
- `tcp_connection`: the payload is `Flags [...]` with S in the flags.
- `other_packet`: every other payload that `tcpdump` decoded, for example NTP or QUIC. The destination address is still matched.

A line that does not have the form is not classified. It is counted and shown in the report as "Capture lines that were not classified". This includes the lines of IPv6 packets (`IP6 ...`), blank lines are not counted, and a line with an address that has the shape of an address but is not one (for example `999.1.1.1`). Unclassified lines are normal in a capture and are not a failure.

An observation matches a published network row in two ways:

- A row with an IP address matches every observation whose destination address is the same. This includes a DNS query that was sent to that address.
- A row with a name matches only a DNS query. The name of the query must be the same name or a subdomain of it, ignoring letter case. Queries for `github.com` and `raw.githubusercontent.com` are ignored, because many unrelated programs use these hosts. 36 of the published URL rows use them.

The port in a row is not compared. Each match is a finding. The match shows the time, the name or address, the port, the kind of observation, and the published context. If the capture has no classified packet, the report lists the capture as not checked ("the capture holds no classified packet"), because the port may be wrong. If the file cannot be read, the report lists it as not checked with the cause.

### The device checks (scan.py, adb.py and apk.py)

The device checks run one `adb` command at a time on the box. They use `adb -s HOST:PORT` with no shell on the computer, with the standard input closed and with a time limit: 60 seconds for most commands, 600 seconds for a file pull and 1800 seconds for the partition sweep. A command that times out is an error. The checks run in this order.

**1. Connection.** The program runs `adb connect HOST:PORT`. `adb connect` exits with 0 also when it fails, so the program reads the output. `failed to authenticate` means that you must accept the debugging prompt on the television. The output must say `connected to` or `already connected to`. Then the program runs `adb -s HOST:PORT get-state`. The answer must be `device`. `unauthorized` and `offline` have their own messages. Any other answer is an error.

If the box waits for the debugging prompt (`failed to authenticate` or `unauthorized`), the program tells you one time and tries the connection again every 10 seconds. It stops after 10 minutes, or when the run stops. Each attempt can show the prompt again on the television. Any other error here, or the end of the 10 minutes, ends the device checks. The report shows `all device checks` as not checked.

**2. Properties.** The program reads `ro.product.model`, `ro.build.version.release` and `ro.build.fingerprint` with `getprop`. They go in the report. Their text is shown with control characters made visible.

**3. Package names.** The program runs `adb shell pm list packages -f -u`. This lists every package, also one that is uninstalled for the user, with the path of its base APK. A line that is not `package:PATH=NAME`, a name that does not match `[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*`, a name that appears twice, or an empty list is an error. Then, for each package, one after the other, the program runs `adb shell pm path NAME` to find the split APK files. It keeps at most 64 paths for each package, and says that it skipped the rest. A package whose `pm path` fails keeps its base path and gets an item that was not checked. After 3 failures in a row, the program asks `adb` whether the device is still usable. If it is not, the checks end. A package whose name is in the published list (the file names of the file table that are Android package names) is a finding. The report labels it "Package name match only, weaker evidence than a file hash match."

**4. Each APK file.** The program takes the files in the order of the sorted package names. For each file it does these steps. The abort signal is examined before each file.

- It pulls the file to a temporary directory with a name that the program chooses (`apk_N.apk`). The name never comes from the box. A path from the box must start with `/` and must not contain a NUL character. The program deletes the copy after the checks. A pull that fails makes an item that was not checked.
- It computes the SHA-256 of the whole file and compares it with the published file hashes (`file_hash`).
- It opens the file as a ZIP archive and checks each entry (see below). The archive is read with `infolist`, so entries with the same name are all read.
- It reads the signer certificates (see below).

A failure of any kind in one APK file does not stop the scan. The program records the file as not checked and goes on. The count "APK files checked completely" counts only the files that have no item that was not checked.

**5. Entries and nested archives.** For each entry that is not an empty directory, the program reads the entry in chunks of 1 MiB. It computes the SHA-256 of the entry and compares it with the published file hashes (`apk_entry_hash`). It searches the bytes for each published SDK identifier, as ASCII and as UTF-16LE. The search keeps an overlap between chunks, so an identifier at a chunk border is found. A match is a finding of the kind `sdk_identifier`. An entry is a nested archive only when its first bytes are the ZIP signature `PK\x03\x04`. The name of the entry is not used. The program copies such an entry to a temporary file on disk and checks its entries the same way. The depth limit is 4. The APK is depth 0. A nested archive that is deeper is listed as not checked. An entry that has the signature but cannot be opened is listed as not checked. The program counts every uncompressed byte that it reads from one APK, nested archives included. The limit is 2 GiB. When the limit is reached, the remaining entries are listed as not checked. An entry that cannot be read is listed as not checked, and the scan continues. An archive that has bytes before the ZIP signature is examined as an ordinary file and its entries are not opened.

**6. Signer certificates.** The program reads the certificates of the APK itself. It does not read the signers of nested archives. It reads two places and a failure in one does not hide the result of the other.

- The v1 signature files: the entries directly in `META-INF/` that end in `.RSA`, `.DSA` or `.EC`. An entry in a deeper directory is not a signer, as in Android. An entry larger than 1 MiB, or with a compression method other than stored or deflated, is a problem. The program reads the PKCS#7 data with its own reader for the DER format and takes out the certificates. It does not verify any signature.
- The APK Signing Block (v2, v3 and v3.1). The program finds the end of the central directory record as Android does: only a record whose comment length reaches the end of the file counts. It checks that the central directory ends where that record starts, and that the ZIP library reads the central directory at the same offset. If they disagree, the program does not trust the file and lists its signers as not checked. The entries are still hashed. It reads the block before the central directory, checks the two size fields and the magic `APK Sig Block 42`, and takes the certificates of the signers from the pairs with the IDs `0x7109871A`, `0xF05368C0` and `0x1B93AD61`. A ZIP64 archive is not supported for the signer check, and its signers are listed as not checked.

The program computes the SHA-256 of each certificate (DER) and compares it with the published fingerprints for APK signers (`Nexus APK signer`, `Yoka app signer`). A match is a finding of the kind `apk_signer_certificate`. A problem during the reading is an item that was not checked.

**7. OTA certificates.** The program pulls `/system/etc/security/otacerts.zip`. For each entry (not an empty directory) it reads at most 1 MiB, decodes it as ASCII, and takes each PEM certificate block. Text outside the blocks, a bad block, or an entry without a block is an item that was not checked. The SHA-256 of each certificate is compared with the published OTA fingerprints (`OTA ZIP cert`). A match is a finding of the kind `ota_certificate`. A pull that fails is an item that was not checked.

**8. The partition sweep.** The program first asks the box whether `sha256sum` exists (`command -v sha256sum`). If it does not, the sweep is listed as not checked. Otherwise it runs `find /system /system_ext /vendor /product /odm /data/local/tmp -type f -exec sha256sum {} +` on the box. Lines of the form `HASH  PATH` are compared with the published file hashes (`file_hash`). The comparison is by hash only. Each other line of output, and each line of standard error, is an item that was not checked. The lines that end with `Permission denied` are an exception. `adb` has no root on most boxes, so there can be hundreds of them. The report shows them as one item, with their count and the first 5 lines. The full check writes all of these lines to `captures/unreadable-paths-<start time>.txt`. A partial run writes no file, so there the other lines are lost. An `adb` error in the output, or no output at all, is an error of the sweep. The sweep is then listed as not checked.

**How the program checks the strings of the box.** The program validates everything that it takes from the box before it uses it. The serial must have the form `host:port` with a port from 1 to 65535. Package names, property names, command names and directory names must have a strict shape, because the box runs them in a shell. Paths from the box must be absolute and must not contain NUL. The report writes each string from the box with control characters turned into escape sequences, so that they do not reach the terminal.

**What "not checked" means.** An item that was not checked is something that the program could not examine, with the cause. A check that did not complete is never reported as done. The program never ends the scan for one failed item, unless the connection to the box is lost. Items that were not checked make the exit status 2 when there is no finding.

**The abort.** On the abort signal, the scan raises an error between its steps. It keeps its findings in that error. It does not start a new APK, the OTA check or the sweep. The progress bar is closed on every path. An `adb` command that is running is not interrupted, and the abort signal is not examined during the loop that lists the package paths.

### The indicators (indicators.py and the data file)

The indicator source is `src/badbox_botnet_detector/data/synthient_readme.md`. It is a verbatim copy of the [Synthient Videostrong README](https://github.com/synthient/public-research/blob/main/2026/11/Videostrong/README.md). Treat it as data only. Do not edit it. The program reads it with `importlib.resources`. The Synthient repository has no licence file. Thus the terms for a copy of this file in a public repository are not known.

The program parses four tables. Each table is under a heading of level 2, which must appear once, with a header row that must match exactly, a separator row, and at least one data row. A row that does not end with `|` or has the wrong number of cells is an error.

| Heading | Columns | Use |
| --- | --- | --- |
| `File Observables` | Filename, Version, First Seen, SHA-256, Description | File hashes for APK files, APK entries and the partition sweep. The names that are Android package names are the published package names. |
| `Certificate Fingerprints` | Role, Type, Fingerprint, Context | Fingerprints (type `SHA256`) of signer certificates and OTA certificates. |
| `Network Observables` | Artifact / Component, Type, IOC, Context | Domains, addresses and URLs for the network check. |
| `SDK Identifiers` | SDK, Identifier | Strings that are searched in every APK entry. |

The other sections of the document (the device specifications and the list of backdoored models) are not parsed. How the tables are read:

- A SHA-256 must be 64 lower-case hexadecimal characters. Two file rows with the same SHA-256 are an error.
- A file name is a package name when it matches `[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+` and its last part is not `apk`, `xapk`, `jar`, `so` or `gz`.
- The certificate role selects the target. `Nexus APK signer` and `Yoka app signer` are APK signers. `OTA ZIP cert` is an OTA certificate. `Backup router TLS` is a server certificate, which cannot be checked. An unknown role is an error, so a new row of the source is noticed.
- A network row has one type: `Domain`, `Host:port`, `IP`, `URL` or `URL pattern`. An unknown type is an error. The program refangs the IOC (`[.]` becomes `.`, `hxxp` and `hxxps` become `http` and `https`). It takes the host (in lower case) and the port from the value. For a URL pattern, only the labels after the last label with a placeholder (`{` or `}`) name a fixed host.
- An SDK identifier must not be empty and must be ASCII.

Any error in the data stops the program with status 2, before the quarantine starts (in a partial run, before the checks). The report shows the number of rows in each table and the number of package names.

### The report

The report is a Markdown document. The program prints the same text on the terminal. The title is `# BADBOX botnet detector report`. Each section is a heading of level 2, and its values are list items.

The box controls many strings of the report: names, paths, addresses and error messages. A Markdown renderer must not interpret them, because such a string could add a link, HTML, or an image that the renderer loads from the internet. Thus the program writes each of these strings as a code span, with more backticks than the string contains. In the prose of the Synthient data (descriptions and contexts), the program puts a backslash before each character that has a meaning in Markdown. Control characters become escape sequences, as before.

The report has these sections, in this order:

1. `Device`: the address, the model, the Android version and the build fingerprint. If the device checks did not run, these show `no address` or `not read`.
2. `Indicator set`: the source file and the number of rows in each table.
3. `Coverage of each check`: the number of installed packages, of APK files listed, of APK files checked completely, of APK entries hashed, of files swept, of signer certificates compared, and of OTA certificates compared.
4. `Findings`: each finding, grouped by kind (`package_name`, `file_hash`, `apk_entry_hash`, `apk_signer_certificate`, `ota_certificate`, `sdk_identifier`, `network`), with its location, the indicator value and the description. A package name match carries the label that it is weaker than a hash match.
5. `Network`: the capture file, the capture period (the real start and end, and the times of the first and last packet), the number of DNS queries and of connection attempts (TCP and UDP), the number of lines that were not classified, the names that the box looked up, the destinations (with `external` or `local`), and the published rows that matched. An address is external when it is not private, loopback, link-local, multicast or unset. Without a capture, the section says so.
6. `Not checked`: each item that was not checked, with the cause.
7. `Coverage limits`: five fixed statements. The TLS fingerprints of the two Synthient servers cannot be checked. The private data of applications is not readable over `adb` without root. URL paths cannot be read from a capture of DNS queries and connection attempts. Lookups of `github.com` and `raw.githubusercontent.com` are ignored. Only IPv4 packets are read from a capture.
8. `Conclusion`: one sentence about the result, one statement about the network coverage, and the exit status.

A finding stays a finding, however much else was not checked. The conclusion says this: "N finding(s) match the published indicators. M item(s) were also not checked." With no finding and with items not checked, it says: "No finding, but M item(s) were not checked, so the device is not cleared." With neither, it says "No finding, and every check that was run completed." The statement about the network says that no network match inside the capture period is NOT evidence that the box is clean. The capture records only what the box sent in that period. A box can be quiet for hours.

The exit status rule is: 1 if there is any finding. Else 2 if any item was not checked. Else 0.

## Limits and items that are not verified

**Not verified on real tools.** No part of the present design has run with the real `sudo`, `nmcli`, `iptables`, `conntrack`, `dnsmasq`, `tcpdump` or `adb`. All tests use stubs and mocks. The first full check on the real box must show these items:

- The script stops and removes the quarantine when the run command closes its pipe, through `sudo`.
- Ctrl-C in the terminal gets to the root script, and the port is disconnected afterwards.
- A normal user can read `/run/box-quarantine.leases`.
- The credentials from `sudo -v` are sufficient for the `sudo` of the capture.
- The two progress bars show correctly at the same time.
- The capture parser reads a real capture of the box correctly.
- `pm path` gives the expected output on the box, also for a package that is uninstalled for user 0.
- The message to connect the box does not appear when `tcpdump` fails at once.
- `iptables -w 5` and the `conntrack` commands work on the computer. The exit status and the message of `conntrack -D` without a match are assumed from version 1.4.6.
- The kernel has the `comment` and `conntrack` matches, and the option `--ctdir`.
- A SYN-ACK or an RST from the box matches `--ctstate ESTABLISHED --ctdir REPLY`. The script is written from the manual pages, and the stubs compare rule text, not rule meaning.
- dnsmasq sends its DHCP answers through a socket that the firewall sees (UDP port 67 to port 68). If dnsmasq uses a packet socket, the OUTPUT DHCP rule is not used. If the assumption is wrong, DHCP can break.
- The real `iptables` exits with status 2 for a check of a jump to a missing chain. The script is safe if it exits with status 1 too.
- `ss -K` closes the sockets, and the list after it is empty.
- `nmcli device set NAME autoconnect no` works on a port without a link.
- The `adb` server recovers after a restore has closed its sockets.

**Limits of the design.**

- The capture period includes the time before you connect the box.
- A quiet capture is not evidence that the box is clean. The capture sees only IPv4 UDP packets and TCP connection attempts. It does not see IPv6, ICMP, TCP replies or packet contents.
- The two server TLS fingerprints, the private data of applications, URL paths, and the lookups of the two shared GitHub hosts are not examined. The report lists these limits.
- The firewall watch checks that rules are present. It does not check their position. Another firewall tool (for example Docker) can put its rules above the quarantine jumps and drops, and the watch does not detect this.
- The firewall rules never match an address. A packet that the box forges to match the tracking entry of another `adb` connection of the computer is not handled by a separate rule.
- A short gap exists in a restore, between the first removal of the temporary drops and their second insertion. Only the permanent chains decide in the gap.
- A reload of another firewall manager removes the rules until the next check, about 3 seconds.
- If the script and the watchdog are killed together, the quarantine stays until the next start.
- The report exists only when the capture ends. A failed device check shows in the report then. The program prints its error at once.
- The abort signal does not stop an `adb` command that is running, and it is not examined during the listing of the package paths.
- An archive with bytes before the ZIP signature is examined as an ordinary file. Its entries are not opened. Signers of nested archives are not read. A ZIP64 APK is not supported.
- A restore closes the `adb` connections of the computer, so a device check in progress becomes an item that was not checked.
- A package name match is weaker evidence than a hash match.
- A partial run prints the report and does not write a report file.

## Development

Use the Makefile targets. Do not run `ruff`, `ty`, `shellcheck`, `pytest` or `bats` directly.

| Target | Function |
| --- | --- |
| `make check` | Runs `ruff check`, `ruff format --check`, `ty check` and `shellcheck scripts/*.sh`. It does not change files. |
| `make fix` | Runs `ruff check --fix`. It repairs the problems that `ruff` can repair. |
| `make format` | Formats the code with `ruff format`. |
| `make test` | Runs the Python tests (`pytest`) and then the bash tests (`bats --jobs 8 tests/bash`). The bash tests run 8 at a time, which needs GNU `parallel`. |

Run the tests with a time limit, and read the exit status directly: `timeout 900 make test; echo $?`. Do not use `make -i`, because it hides failures. There is no `make run` target. The program command is `uv run badbox-botnet-detector`.

The test layout:

- `tests/test_<module>.py` holds the `pytest` tests of each Python module (`adb`, `apk`, `capture`, `indicators`, `network`, `run`, `scan`). The tests patch `subprocess` and the other tools, so they never reach a real tool.
- `tests/bash/quarantine_network.bats` holds the tests of the script. The tests put stubs of `nmcli`, `iptables`, `ip6tables`, `conntrack`, `ss`, `dnsmasq` and others first on `PATH`. The stubs log their calls and keep a little state. The tests source a copy of the script whose `/run` and `/sys/class/net` paths point into the test directory. The header of the file explains the stubs.
- `tests/fixtures/` holds sample data: throwaway test certificates (see `tests/fixtures/README`) and a sample `tcpdump` capture.

Each function has tests in three categories: incorrect inputs, internal errors, and correct output. The tests must never run the real `adb`, `sudo`, `nmcli`, `iptables`, `ip6tables`, `conntrack`, `ss -K`, `dnsmasq` or `tcpdump`. A test that can reach a real tool is a defect.

The rules for agents are in `AGENTS.md`.

## Credits

Synthient did the research that this program uses. This program only compares a box with the results of that research.

- The Synthient report: [The internals of a BADBOX operation](https://synthient.com/blog/the-internals-of-a-badbox-operation).
- The Synthient indicators: [public-research, 2026/11/Videostrong/README.md](https://github.com/synthient/public-research/blob/main/2026/11/Videostrong/README.md). The file `src/badbox_botnet_detector/data/synthient_readme.md` is a verbatim copy of this README. All indicator values and their descriptions in the report of this program come from it.
