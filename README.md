# badbox-botnet-detector

Check an Android TV box for signs of the Videostrong (XCPE) part of the BADBOX botnet. The program isolates the box on a dedicated Ethernet port, records its traffic and examines it through `adb`.

**Warning** — Keep the box disconnected from trusted networks, including Wi-Fi. Treat the box as hostile. A full scan needs root access to change the firewall and network settings. Read the [quarantine procedure](ARCHITECTURE.md#quarantine) before you connect the box.

## Credits

Synthient published the research and the indicators that this program uses. See [The internals of a BADBOX operation](https://synthient.com/blog/the-internals-of-a-badbox-operation) and the [Videostrong indicators](https://github.com/synthient/public-research/blob/main/2026/11/Videostrong/README.md).

## Before you start

The development system runs **Pop!_OS 22.04 LTS** on x86_64 with Linux kernel `6.17.9-76061709-generic`. The detector should also work on Ubuntu, but Ubuntu compatibility is unverified.

For a [full scan](#full-scan), you need the following items.

- A dedicated Ethernet port on the computer. Do not use the port that connects the computer to your network.
- NetworkManager and the [required kernel features](ARCHITECTURE.md#host-requirements).
- A user account with `sudo` access.
- A TV box with Android Debug Bridge (`adb`) on TCP port 5555 and a television to see the debugging prompt.

Allow at least two hours for a full scan. If you already have a capture or scan data, you can [use the saved files](#use-saved-files) without the box.

### Enable debugging on the box

Keep the Ethernet cable unplugged and Wi-Fi off while you change these settings.

1. Open **Settings** and select **About**. Look under **Device Preferences** or **System** if necessary.
2. Highlight **Build**, **Build number** or **Android TV OS build**. Press **OK** seven times to show **Developer options**.
3. Open **Developer options** and enable **USB debugging**. If the box has an **ADB over network** option, enable it. If the box lets you select a port, select `5555`.

The full scan uses ADB over Ethernet on TCP port 5555. See the [Android TV setup instructions](https://developer.android.com/training/tv/get-started/create#run_on_a_physical_device) for the developer settings.

## Installation

Keep the box disconnected during installation.

### 1. Install the system tools

On Pop!_OS or Ubuntu, open a terminal and run these commands.

```sh
sudo apt update
sudo apt install git make curl coreutils network-manager iptables conntrack iproute2 dnsmasq-base util-linux tcpdump adb
```

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) if you do not already have it. Check that your terminal can find it.

```sh
uv --version
```

### 2. Get the source code

Clone the repository and enter the project directory.

```sh
git clone https://github.com/JonoLF/badbox-botnet-detector.git
cd badbox-botnet-detector
```

If you downloaded a source archive, extract it and enter the extracted directory instead. The Python wheel alone lacks the quarantine script and the indicator file.

### 3. Install the dependencies and download the indicators

Run these commands from the project directory as your normal user.

```sh
uv sync
make indicators
```

`uv sync` installs the project dependencies and Python 3.14 or later if necessary. `make indicators` downloads the Synthient indicators and checks the SHA-256 digest. After this step, you can scan offline.

### 4. Check the installation

```sh
uv run badbox-botnet-detector --help
```

The command lists the available options. It does not start a scan or change the network settings.

## Full scan

### Start the scan

Leave the box disconnected. From the project directory, run this command as your normal user.

```sh
uv run badbox-botnet-detector
```

Select the dedicated Ethernet port if the program asks. Enter your `sudo` password when prompted.

By default, the capture lasts two hours. The timer includes the time before you connect the box. To select the port in advance and capture for four hours, use this command instead. Replace `enp3s0` with the name of your dedicated port.

```sh
uv run badbox-botnet-detector --interface enp3s0 --hours 4
```

### Connect the box

**Warning** — If the program reports a capture error, keep the box disconnected or unplug it immediately. The [connection prompt can appear before the capture is ready](ARCHITECTURE.md#capture-start-limitation).

1. Wait for the program to ask you to connect the box.
2. Connect the box to the dedicated Ethernet port.
3. Switch on the box.
4. Accept the debugging prompt on the television.
5. Wait for the report and quarantine clean-up. To stop the scan early, press Ctrl-C.

### Disconnect the box

**Warning** — Unplug the box before you reconnect the port to another network. If clean-up fails, unplug the box immediately.

After successful clean-up, the port stays disconnected. To use the port again, replace `NAME` with the port name and run this command.

```sh
nmcli device connect NAME
```

## Results

Read `captures/report-*.md` first. Check which items the program could not examine. A report with no findings does not prove that the box is safe. A package name match alone does not confirm an infection.

A full scan saves these files in `captures/`. The asterisk represents the start time of the scan.

| File | Contents |
| --- | --- |
| `report-*.md` | Markdown report with findings and incomplete checks |
| `scan-data-*.json` | Scan data for a new copy of the report |
| `capture-*.log` | Network traffic that `tcpdump` recorded |
| `quarantine-*.log` | Quarantine log |
| `unreadable-paths-*.txt` | Paths that the file check could not read because of permission errors, if any |

| Exit status | Meaning |
| --- | --- |
| 0 | All checks completed without a finding. |
| 1 | At least one indicator matched. Other items can still be unchecked. |
| 2 | An error occurred, or some items were not checked and there was no finding. |

A capture or clean-up error can give status 2 even if the report contains a finding.

## Use saved files

Replace `PATH` with the path to the specified file. Neither command connects to the box.

### Print a report again

Use the `scan-data-*.json` file from a full scan. Use `--report-from` on its own.

```sh
uv run badbox-botnet-detector --report-from PATH
```

### Check a saved capture

Use the original `capture-*.log` file.

```sh
uv run badbox-botnet-detector --only-network-check PATH
```

## Check the device only

**Warning** — Use an existing isolated connection. Partial checks do not isolate the box.

Replace `HOST:PORT` with the address and debugging port of the box.

```sh
uv run badbox-botnet-detector --only-device-checks HOST:PORT
```

You can combine `--only-device-checks` and `--only-network-check` in one command. Partial checks print the report without saving it.

## Contributions

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development tools, tests and pull request procedure.

## AI disclaimer

AI agents were used to write this code. The code can contain errors. The tests use simulated tools. Review the code and read the [limits of each check](ARCHITECTURE.md#what-the-report-covers) before you run a full check. A report with no findings does not prove that the box is safe.

## Licence

The [MIT licence](LICENSE) covers the project code and documentation. It does not cover the indicator file that you download from Synthient.
