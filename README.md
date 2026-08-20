# IP Scanner — Cinnamon applet

A local network scanner on the Linux Mint panel, in the spirit of Angry IP
Scanner. The panel shows the icon and the number of hosts alive from the last
scan; clicking it opens the scanner.

No Nmap, no daemon, no `sudo`.

This is a Cinnamon port of the Omarchy bar plugin
[tuxmontero/omarchy-ipscan](https://github.com/tuxmontero/omarchy-ipscan),
rebuilt against the Cinnamon applet API.

> Only scan networks and systems you own or are authorised to test.

## Requirements

- Linux Mint with Cinnamon 4.8 or newer
- `python3` and `ping` — both present on a stock Mint install
- `iproute2` for subnet detection and MAC addresses (also stock)

Notably **not** required: OpenBSD netcat. See below.

## Install

```bash
bash install.sh
```

Restart Cinnamon with `Ctrl+Alt+Esc`, then right-click the panel →
**Applets** → **IP Scanner** → add to panel.

## Use

Click the icon to open the scanner. Your local subnet is detected and filled in
the first time it opens.

| Input                  | Action                          |
| ---------------------- | ------------------------------- |
| Click the icon         | Open or close                   |
| Middle-click           | Start or stop a scan            |
| Right-click            | Redetect subnet, copy results   |
| `Enter` in any field   | Start the scan                  |
| Start / Stop           | Run or cancel                   |
| Show                   | Cycle the display filter        |
| `on` / `off`           | Toggle TCP port checks          |

Display filters — **Alive hosts** (default), **All scanned hosts**, **Hosts
with open ports**. Filters only hide rows that are already there. They never
start another scan.

Results table: IP, ping latency, hostname (falling back to MAC address), and
open ports.

## Two deliberate departures from the original

**TCP checks use Python sockets, not `nc`.** The Omarchy plugin shells out to
OpenBSD netcat with `nc -4 -z -n -w 1`. Those flags are specific to the OpenBSD
build; Debian and Mint can have `netcat-traditional` or `ncat` under the same
name, where `-z` behaves differently or is absent. A Python `connect_ex` with a
timeout is exact, has no dependency, and avoids spawning a process per port —
which matters when a /24 with three ports is 762 probes.

**Hostname resolution is implemented.** It is the one unchecked box on the
original's roadmap. Reverse DNS runs at the end of a scan, against the hosts
that answered only, in a small thread pool. Turn it off in settings if your
resolver is slow. MAC addresses come free from the ARP table that the ping
sweep just populated, and fill the Host column when there is no DNS name.

## How a scan runs

```
Cinnamon panel
      │
      ▼
  applet.js ──────── spawns ───────► scripts/ipscan.py
  panel + popup                       │
  reads NDJSON lines                  ├─ phase 1  ping        (thread pool)
  as they arrive                      ├─ phase 2  TCP connect (thread pool)
  upserts rows by IP                  └─ phase 3  reverse DNS (thread pool)
                                            │
                          one JSON object per line, flushed
```

The backend streams results, so rows appear while the scan is still running
rather than all at once at the end. The applet coalesces those updates on a
250 ms timer so a large range does not rebuild the table hundreds of times.

States: `IDLE → PINGING → [PORTS] → [HOSTNAMES] → IDLE`, with `CANCELLING` from
any scanning state. Stop sends `SIGTERM`, which lets in-flight probes finish
and reports how far it got; if the process has not exited in three seconds the
applet sends `SIGKILL`.

## Safety limits

| Limit                    | Value |
| ------------------------ | ----- |
| Addresses per scan       | 4096  |
| Ports per scan           | 128   |
| Total probes             | 65536 |
| Rows rendered            | 400   |
| Parallel probes          | 4–256 (default 64) |

Every address, range and port is validated before a probe starts. External
commands are argument lists, never shell strings, so nothing typed into the
form can be interpreted by a shell.

## Settings

`cinnamon-settings applets ipscan@jonathan`

Range, ports and port-scan toggle, hostname resolution, parallel probes, probe
timeout, display filter, panel count, and popup dimensions.

## Layout

```
ipscan@jonathan/
├── metadata.json           applet identity and Cinnamon compatibility
├── applet.js               panel, popup, streaming reader, table
├── settings-schema.json    generates the settings window
├── stylesheet.css          slate palette; colour encodes host state
├── icons/ipscan-symbolic.svg
├── scripts/ipscan.py       probes, validation, NDJSON output
├── tests/
│   ├── scanner-test.py     backend validation and parsing
│   └── applet-logic-test.js applet state machine, filters, sorting
└── install.sh
```

## Backend on its own

```bash
python3 scripts/ipscan.py --detect
python3 scripts/ipscan.py --from 192.168.1.1 --to 192.168.1.254
python3 scripts/ipscan.py --from 192.168.1.1 --to 192.168.1.254 --ports 22,80,443
```

## Tests

```bash
python3 tests/scanner-test.py
node tests/applet-logic-test.js path/to/scan.ndjson
```

The JavaScript test stubs the Cinnamon imports and loads the real `applet.js`,
then drives it with recorded backend output. Produce a sample with:

```bash
python3 scripts/ipscan.py --from 192.168.1.1 --to 192.168.1.30 > /tmp/scan.ndjson
```

## Troubleshooting

Errors go to Looking Glass: `Alt+F2`, type `lg`, Enter, then the **Errors** tab.
Messages are prefixed `ipscan@jonathan:`.

If nothing is ever found, run the backend by hand — it prints exactly what the
probes returned:

```bash
python3 ~/.local/share/cinnamon/applets/ipscan@jonathan/scripts/ipscan.py \
    --from 192.168.1.1 --to 192.168.1.20
```

Some hosts firewall ICMP and will not appear in a ping sweep even though they
are up. Turn on port checks to find them: a host counts as alive if it answers
a ping **or** has at least one open port.

## Not implemented

IPv6, UDP, multiple interfaces at once, vendor lookup from MAC, wake-on-LAN,
scan history and export.

## Licence

MIT.
