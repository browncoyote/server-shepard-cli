# server-shepard-cli

Server Shepard is a terminal-based Linux triage and monitoring dashboard. It displays system load and memory usage, failed systemd units, listening sockets, authentication events, system journal entries, and the ability to inspect a local file or packet capture.

## Requirements

- Linux
- Rust and Cargo (Rust 1.70 or newer recommended)
- A terminal with alternate-screen and raw-mode support
- `systemd`/`journalctl` for service and journal telemetry
- `ss` from the `iproute2` package
- Standard Linux utilities: `uname`, `uptime`, `df`
- `tcpdump` (optional; required for packet capture summaries)
- Read access to the system journal and `/var/log/auth.log` or `/var/log/secure` (some entries may require elevated permissions)

On Debian or Ubuntu, install the system packages with:

```bash
sudo apt update
sudo apt install build-essential rustc cargo iproute2 tcpdump
```

Rust dependencies are managed by Cargo:

- `crossterm 0.28`
- `ratatui 0.29`
- `sha2 0.10`

## Setup

Clone the repository and enter the TUI project directory:

```bash
git clone https://github.com/browncoyote/server-shepard-cli.git
cd server-shepard-cli/shepard-tui
```

Create a host baseline from the example file:

```bash
cp baseline.md.example baseline.md
```

Baseline notes are optional. The application first looks for `baseline.md`, then falls back to `baseline.md.example`.

## Build and run

Build and run in one step:

```bash
cargo run
```

Build an optimized executable:

```bash
cargo build --release
```

Run the built executable:

```bash
./target/release/shepard-tui
```

Run from the `shepard-tui` directory. The application reads `baseline.md` relative to its current working directory.

## Keyboard commands

| Key | Action |
| --- | --- |
| `1` | Open the overview |
| `2` | Open listening sockets |
| `3` | Open logs |
| `4` | Open file/PCAP triage |
| `Tab` | Cycle through views |
| `r` | Refresh telemetry |
| `e` | Toggle error-only systemd journal entries in the Logs view |
| `i` or `Enter` | Edit the triage path |
| `Esc` | Cancel path editing |
| `q` | Quit |

In the Triage view, enter a path and press `Enter` to inspect it. The app accepts files under `/tmp`, `/var/tmp`, `/var/log`, or the current user's home directory. It reports the file size and SHA-256 hash, tails text files, and summarizes PCAP/PCAPNG/CAP files with `tcpdump`.

## Development commands

```bash
cargo check
cargo fmt --check
cargo test
cargo clippy -- -D warnings
```
