#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Backend for the "IP Scanner" Cinnamon applet.

Discovers hosts on a local IPv4 range and prints one JSON object per line on
stdout (NDJSON) so the applet can fill the table while the scan is still
running.

Two phases:
  1. ICMP discovery, always. Shells out to `ping` because raw ICMP sockets
     need privileges we deliberately do not ask for.
  2. TCP connect checks, only when ports are requested. Done with Python
     sockets rather than netcat, so there is no dependency on which netcat
     variant is installed and no process spawn per port.

No sudo, no daemon, no shell interpolation: every external command is an
argument list built from validated input.

Usage:
    ipscan.py --detect
    ipscan.py --from 192.168.1.1 --to 192.168.1.254
    ipscan.py --from 192.168.1.1 --to 192.168.1.254 --ports 22,80,443
"""

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# Ceilings. A panel applet has no business launching an unbounded scan.
MAX_HOSTS = 4096
MAX_PORTS = 128
MAX_PROBES = 65536
DEFAULT_PORTS = "22,80,443"
DEFAULT_CONCURRENCY = 64
DEFAULT_TIMEOUT = 1.0

LATENCY = re.compile(r"time[=<]\s*([\d.]+)\s*ms")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.I)

_stop = threading.Event()
_emit_lock = threading.Lock()


def emit(**payload):
    """Write one NDJSON event. Flushed so the applet sees it immediately."""
    with _emit_lock:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def _on_signal(signum, frame):
    _stop.set()


# ---------------------------------------------------------------- #
# Validation
# ---------------------------------------------------------------- #

def parse_ip(value, label):
    try:
        return ipaddress.IPv4Address(value.strip())
    except Exception:
        raise ValueError("%s is not a valid IPv4 address." % label)


def expand_range(first, last):
    start = int(parse_ip(first, "The start address"))
    end = int(parse_ip(last, "The end address"))
    if end < start:
        raise ValueError("The end address is lower than the start address.")
    count = end - start + 1
    if count > MAX_HOSTS:
        raise ValueError(
            "That range covers %d addresses; the limit is %d." % (count, MAX_HOSTS))
    return [str(ipaddress.IPv4Address(n)) for n in range(start, end + 1)]


def parse_ports(spec):
    """Accepts "22,80,443" and "1-1024", or a mixture of the two."""
    if not spec or not spec.strip():
        return []
    ports = []
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            bits = chunk.split("-")
            if len(bits) != 2 or not bits[0].isdigit() or not bits[1].isdigit():
                raise ValueError("'%s' is not a valid port range." % chunk)
            low, high = int(bits[0]), int(bits[1])
            if high < low:
                raise ValueError("'%s' runs backwards." % chunk)
            ports.extend(range(low, high + 1))
        else:
            if not chunk.isdigit():
                raise ValueError("'%s' is not a valid port." % chunk)
            ports.append(int(chunk))

    for port in ports:
        if port < 1 or port > 65535:
            raise ValueError("Ports must be between 1 and 65535.")

    unique = sorted(set(ports))
    if len(unique) > MAX_PORTS:
        raise ValueError("That is %d ports; the limit is %d." % (len(unique), MAX_PORTS))
    return unique


# ---------------------------------------------------------------- #
# Local network detection
# ---------------------------------------------------------------- #

def run(argv, timeout=4):
    """Run an argument list. Never a shell string."""
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=False).stdout.decode("utf-8", "replace")


def default_interface():
    try:
        for line in run(["ip", "-o", "-4", "route", "show", "default"]).splitlines():
            fields = line.split()
            if "dev" in fields:
                return fields[fields.index("dev") + 1]
    except Exception:
        pass
    return None


def detect():
    """Find the local IPv4 network, preferring the default-route interface."""
    wanted = default_interface()
    candidates = []
    try:
        for line in run(["ip", "-o", "-4", "addr", "show", "scope", "global"]).splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            name, cidr = fields[1], fields[3]
            try:
                interface = ipaddress.IPv4Interface(cidr)
            except Exception:
                continue
            if interface.network.prefixlen < 16:
                continue    # too large to offer as a default scan
            candidates.append((name, interface))
    except FileNotFoundError:
        return {"ok": False, "error": "iproute2 is not installed, so the subnet "
                                      "could not be detected. Enter a range by hand."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    if not candidates:
        return {"ok": False, "error": "No active IPv4 network was found."}

    chosen = None
    for name, interface in candidates:
        if name == wanted:
            chosen = (name, interface)
            break
    if chosen is None:
        chosen = candidates[0]

    name, interface = chosen
    network = interface.network
    hosts = list(network.hosts()) if network.prefixlen < 31 else [network[0]]
    if not hosts:
        return {"ok": False, "error": "That interface has no usable host range."}

    first, last = hosts[0], hosts[-1]
    if int(last) - int(first) + 1 > MAX_HOSTS:
        last = ipaddress.IPv4Address(int(first) + MAX_HOSTS - 1)

    return {
        "ok": True,
        "interface": name,
        "address": str(interface.ip),
        "cidr": str(network),
        "from": str(first),
        "to": str(last),
        "count": int(last) - int(first) + 1,
    }


def arp_table():
    """MAC addresses learned while pinging. Best effort only."""
    table = {}
    try:
        for line in run(["ip", "-4", "neigh", "show"]).splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[3] == "lladdr" and MAC_RE.match(fields[4]):
                table[fields[0]] = fields[4].lower()
    except Exception:
        pass
    return table


# ---------------------------------------------------------------- #
# Probes
# ---------------------------------------------------------------- #

def ping(ip, timeout):
    """Return latency in ms, or None when the host did not reply."""
    if _stop.is_set():
        return None
    wait = str(max(1, int(round(timeout))))
    try:
        result = subprocess.run(
            ["ping", "-4", "-n", "-c", "1", "-W", wait, ip],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout + 2, check=False)
    except subprocess.TimeoutExpired:
        return None
    except FileNotFoundError:
        raise
    if result.returncode != 0:
        return None
    match = LATENCY.search(result.stdout.decode("utf-8", "replace"))
    return float(match.group(1)) if match else 0.0


def tcp_open(ip, port, timeout):
    if _stop.is_set():
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def resolve(ip):
    if _stop.is_set():
        return ""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# ---------------------------------------------------------------- #
# Scan
# ---------------------------------------------------------------- #

def scan(args):
    addresses = expand_range(args.range_from, args.range_to)
    ports = parse_ports(args.ports) if args.ports else []

    if ports and len(addresses) * len(ports) > MAX_PROBES:
        raise ValueError(
            "%d addresses by %d ports is %d probes; the limit is %d."
            % (len(addresses), len(ports), len(addresses) * len(ports), MAX_PROBES))

    started = time.time()
    emit(event="start", total=len(addresses), ports=ports,
         **{"from": addresses[0], "to": addresses[-1]})

    hosts = {ip: {"ip": ip, "alive": False, "ping_ms": None,
                  "hostname": "", "mac": "", "ports": []} for ip in addresses}

    # ---- Phase 1: ICMP -------------------------------------------------
    emit(event="phase", phase="ping", total=len(addresses))
    done = 0
    alive = 0
    missing_ping = False

    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = {pool.submit(ping, ip, args.timeout): ip for ip in addresses}
        for future in as_completed(futures):
            ip = futures[future]
            try:
                latency = future.result()
            except FileNotFoundError:
                missing_ping = True
                latency = None
            except Exception:
                latency = None

            done += 1
            if latency is not None:
                hosts[ip]["alive"] = True
                hosts[ip]["ping_ms"] = latency
                alive += 1
                # Emit at once so the table fills while the scan runs. The
                # same host is sent again later with ports and hostname.
                emit(event="host", **hosts[ip])

            if done % 8 == 0 or done == len(addresses):
                emit(event="progress", phase="ping", done=done,
                     total=len(addresses), alive=alive)
            if _stop.is_set():
                break

    if missing_ping:
        emit(event="error", message="`ping` was not found. Install iputils-ping.")
        emit(event="done", alive=0, scanned=0, elapsed=0, cancelled=True)
        return

    if _stop.is_set():
        emit(event="done", alive=alive, scanned=done,
             elapsed=round(time.time() - started, 1), cancelled=True)
        return

    # MAC addresses are a free side effect of having just pinged everything.
    macs = arp_table()
    for ip, mac in macs.items():
        if ip in hosts:
            hosts[ip]["mac"] = mac

    # ---- Phase 2: TCP --------------------------------------------------
    if ports and not _stop.is_set():
        total = len(addresses) * len(ports)
        emit(event="phase", phase="ports", total=total)
        done = 0
        pairs = [(ip, port) for ip in addresses for port in ports]

        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            futures = {pool.submit(tcp_open, ip, port, args.timeout): (ip, port)
                       for ip, port in pairs}
            for future in as_completed(futures):
                ip, port = futures[future]
                try:
                    if future.result():
                        hosts[ip]["ports"].append(port)
                        if not hosts[ip]["alive"]:
                            hosts[ip]["alive"] = True   # open port implies alive
                            alive += 1
                except Exception:
                    pass
                done += 1
                if done % 32 == 0 or done == total:
                    emit(event="progress", phase="ports", done=done,
                         total=total, alive=alive)
                if _stop.is_set():
                    break

    # ---- Phase 3: reverse DNS for the hosts we found -------------------
    live = [ip for ip in addresses if hosts[ip]["alive"]]
    if live and not args.no_hostnames and not _stop.is_set():
        emit(event="phase", phase="hostnames", total=len(live))
        socket.setdefaulttimeout(max(1.0, args.timeout))
        with ThreadPoolExecutor(max_workers=min(16, args.concurrency)) as pool:
            for ip, name in zip(live, pool.map(resolve, live)):
                hosts[ip]["hostname"] = name

    # Send the complete picture, including hosts that never replied, so the
    # "All scanned hosts" filter has something to show.
    for ip in addresses:
        host = hosts[ip]
        host["ports"].sort()
        emit(event="host", **host)

    emit(event="done", alive=alive, scanned=len(addresses),
         elapsed=round(time.time() - started, 1), cancelled=_stop.is_set())


def main():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--detect", action="store_true",
                        help="print the detected local subnet as JSON and exit")
    parser.add_argument("--from", dest="range_from", default="")
    parser.add_argument("--to", dest="range_to", default="")
    parser.add_argument("--ports", default="",
                        help="e.g. 22,80,443 or 1-1024; omit to skip TCP checks")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--no-hostnames", action="store_true")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    if args.detect:
        print(json.dumps(detect(), ensure_ascii=False))
        return 0

    args.concurrency = max(1, min(256, args.concurrency))
    args.timeout = max(0.2, min(10.0, args.timeout))

    if not args.range_from or not args.range_to:
        emit(event="error", message="A start and end address are required.")
        return 0

    try:
        scan(args)
    except ValueError as exc:
        emit(event="error", message=str(exc))
    except Exception as exc:
        emit(event="error", message="Scan failed: %s" % exc)

    # Worker threads may still be blocked on sockets; leaving normally could
    # hang for the length of a timeout. The scan is finished, so stop now.
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
