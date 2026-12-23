# badbox-botnet-detector

Check an Android TV box for signs of the Videostrong (XCPE) part of the BADBOX botnet. The program isolates the box on a dedicated Ethernet port, records its traffic and examines it through `adb`.

**Warning** — Treat the box as hostile. Keep it off trusted networks, including Wi-Fi. The full check needs root access to change the firewall and network settings. Read the [quarantine procedure](ARCHITECTURE.md#quarantine) before you connect the box.

## Credits

Synthient published the research and the indicators that this program uses. See [The internals of a BADBOX operation](https://synthient.com/blog/the-internals-of-a-badbox-operation) and the [Videostrong indicators](https://github.com/synthient/public-research/blob/main/2026/11/Videostrong/README.md).

## AI disclaimer

AI agents were used to write this code. The code can contain errors. The tests use simulated tools. Review the code and read the [limits of each check](ARCHITECTURE.md#what-the-report-covers) before you run a full check. A report with no findings does not prove that the box is safe.

## Installation

Use the repository or the extracted source archive on Linux. The wheel alone lacks the quarantine script and the indicator file. Install [uv](https://docs.astral.sh/uv/). On Debian or Ubuntu, install the tools for a full check with this command.

```sh
sudo apt install make curl coreutils sudo network-manager iptables conntrack iproute2 dnsmasq-base util-linux tcpdump adb
```

From the project directory, run these commands as your normal user.

```sh
uv sync
make indicators
```

`uv` installs Python 3.14 or later and the project dependencies. `make indicators` downloads the file from Synthient and checks its SHA-256 digest. You can then scan offline. See [host requirements](ARCHITECTURE.md#host-requirements) for kernel features and partial checks.

## Full check

1. Leave the box disconnected. Choose a dedicated Ethernet port. Do not use a port that carries other traffic.
2. Run `uv run badbox-botnet-detector` as your normal user. Select the port if prompted and enter your `sudo` password.
3. Wait for the prompt to connect the box. The prompt can appear [before the capture is ready](ARCHITECTURE.md#capture-start-limitation). If the program reports a capture error, keep the box disconnected or unplug it immediately. Otherwise, connect the box and switch it on.
4. Accept the debugging prompt on the television. The box must offer `adb` on TCP port 5555.
5. Wait for the report and quarantine clean-up. Unplug the box before you run `nmcli device connect NAME` to use the port again. Replace `NAME` with the port name.

The capture lasts two hours by default. This period includes the time before the box connects. Use `--hours N` for a longer capture or `--interface NAME` to select the port in advance. Ctrl-C stops the check early. If clean-up fails, disconnect the box immediately.

## Partial checks and saved reports

Partial checks do not isolate the box. Use an existing isolated connection for device checks. You can combine the two `--only-` options. Use `--report-from` on its own to print a saved result.

```sh
uv run badbox-botnet-detector --only-device-checks HOST:PORT
uv run badbox-botnet-detector --only-network-check PATH
uv run badbox-botnet-detector --report-from PATH
uv run badbox-botnet-detector --help
```

## Results

A full check saves the Markdown report, scan data, capture and quarantine log in `captures/`. If the file sweep records permission errors, the program saves them in an `unreadable-paths-*.txt` file. Use the `scan-data-*.json` file with `--report-from`. Partial checks only print the report.

| Exit status | Meaning |
| --- | --- |
| 0 | All checks completed without a finding. |
| 1 | At least one indicator matched. Other items can still be unchecked. |
| 2 | An error occurred, or some items were not checked and there was no finding. |

A capture or clean-up error can give status 2 even if the report contains a finding. A package name match alone does not confirm an infection. Check the report for gaps in coverage.

## Development

Install ShellCheck, Bats and GNU Parallel. After setup, run `make check` and `timeout 900 make test`. See [ARCHITECTURE.md](ARCHITECTURE.md) for the scan sequence, quarantine rules and limits of each check.

## Licence

The [MIT licence](LICENSE) covers the project code and documentation. It does not cover the indicator file that you download from Synthient.
