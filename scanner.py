#!/usr/bin/env python3
"""
mini-port-scanner — compact educational TCP port scanner

This tool is intended for learning and defensive use only. Do not scan
systems without explicit permission from the owner.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import datetime
import html
import json
import socket
import sys
from dataclasses import dataclass
from typing import List, Optional, Set

# -------------------------
# Known services map
# -------------------------
KNOWN_SERVICES: dict[int, str] = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-alt",
}


# -------------------------
# Data containers
# -------------------------

@dataclass
class PortResult:
    """Holds the result for a single port scan."""

    port: int
    is_open: bool
    service: Optional[str] = None
    error: Optional[str] = None


# -------------------------
# Ports parsing
# -------------------------


def parse_ports(spec: str) -> List[int]:
    """Parse a ports specification string into a sorted list of unique ports.

    Acceptable forms:
      - "22"
      - "22,80,443"
      - "20-25,80,443,8000-8010"

    Invalid entries and out-of-range ports are ignored.
    """
    if not spec:
        return []

    found: Set[int] = set()
    pieces = spec.split(",")
    for piece in pieces:
        piece = piece.strip()
        if not piece:
            continue
        if "-" in piece:
            try:
                a_str, b_str = piece.split("-", 1)
                a = int(a_str.strip())
                b = int(b_str.strip())
            except Exception:
                continue
            if a > b:
                a, b = b, a
            start = max(1, a)
            end = min(65535, b)
            for p in range(start, end + 1):
                found.add(p)
        else:
            try:
                p = int(piece)
            except Exception:
                continue
            if 1 <= p <= 65535:
                found.add(p)
    return sorted(found)


# -------------------------
# Service guessing
# -------------------------


def service_guess(port: int) -> Optional[str]:
    """Return known service name or try system lookup.

    Returns uppercase name when using socket.getservbyport result for consistency.
    """
    if port in KNOWN_SERVICES:
        return KNOWN_SERVICES[port]
    try:
        name = socket.getservbyport(port)
        return name.upper() if name else None
    except Exception:
        return None


# -------------------------
# Single port scan
# -------------------------


def scan_port(ip: str, port: int, timeout: float) -> PortResult:
    """Attempt a TCP connection to the ip:port and report the outcome.

    Uses AF_INET and SOCK_STREAM. All exceptions are captured and returned
    in the PortResult.error field as a repr string.
    """
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        svc = service_guess(port)
        return PortResult(port=port, is_open=True, service=svc, error=None)
    except Exception as exc:  # broad because network errors vary
        svc = service_guess(port)
        return PortResult(port=port, is_open=False, service=svc, error=repr(exc))
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass


# -------------------------
# Concurrent scan orchestrator
# -------------------------


def scan_host_concurrent(host_ip: str, ports: List[int], timeout: float, workers: int) -> List[PortResult]:
    """Scan many ports concurrently and return ordered results.

    Uses ThreadPoolExecutor and collects results as they finish.
    """
    results: List[PortResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host_ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            try:
                res = fut.result()
            except Exception as exc:
                port = futures.get(fut)
                if port is None:
                    continue
                results.append(PortResult(port=port, is_open=False, service=None, error=repr(exc)))
            else:
                results.append(res)
    results.sort(key=lambda r: r.port)
    return results


# -------------------------
# Terminal output
# -------------------------


def print_results_table(target: str, ip: str, results: List[PortResult]) -> None:
    """Display a simple fixed-width table of results with a timestamp."""
    ts = datetime.datetime.utcnow().isoformat() + "Z"
    print(f"Scan results for {target} (resolved: {ip}) at {ts}\n")

    hdr_port = "PORT"
    hdr_state = "STATE"
    hdr_service = "SERVICE"
    w1, w2, w3 = 8, 10, 24
    print(f"{hdr_port:<{w1}}{hdr_state:<{w2}}{hdr_service:<{w3}}")
    print("-" * (w1 + w2 + w3))
    for r in results:
        state = "open" if r.is_open else "closed"
        svc = r.service or "-"
        print(f"{r.port:<{w1}}{state:<{w2}}{svc:<{w3}}")
    print()


# -------------------------
# JSON report
# -------------------------


def write_json(path: str, target: str, ip: str, results: List[PortResult]) -> None:
    payload = {
        "host": target,
        "resolved_ip": ip,
        "timestamp_utc": datetime.datetime.utcnow().isoformat() + "Z",
        "results": [
            # support both attribute names: `is_open` (PortResult) or `open` (legacy)
            {
                "port": r.port,
                "open": getattr(r, "open", getattr(r, "is_open", False)),
                "service": r.service,
                "error": r.error,
            }
            for r in results
        ],
    }
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"[+] JSON report written to {path}")
    except Exception as exc:
        print(f"[!] Could not write JSON to {path}: {exc}")


# -------------------------
# HTML report
# -------------------------


def write_html(path: str, target: str, ip: str, results: List[PortResult]) -> None:
    ts = datetime.datetime.utcnow().isoformat() + "Z"
    rows_html = []
    for r in results:
        is_open = getattr(r, "is_open", getattr(r, "open", False))
        cls = "open" if is_open else "closed"
        svc = html.escape(r.service) if r.service else "-"
    rows_html.append(f"<tr><td>{r.port}</td><td class=\"{cls}\">{'open' if is_open else 'closed'}</td><td>{svc}</td></tr>")

    doc = f"""<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<title>Mini Port Scanner Report</title>
<style>
  body {{ font-family: sans-serif; margin: 20px; }}
  table {{ border-collapse: collapse; width: 100%; max-width: 900px; }}
  th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
  th {{ background: #f6f6f6; }}
  .open {{ color: green; font-weight: bold; }}
  .closed {{ color: #777; }}
  footer {{ margin-top: 12px; font-size: 0.9rem; color: #333; }}
</style>
</head>
<body>
<h1>Mini Port Scanner Report</h1>
<p><strong>Host:</strong> {html.escape(target)} &nbsp;&nbsp; <strong>IP:</strong> {html.escape(ip)}</p>
<p><strong>Timestamp (UTC):</strong> {ts}</p>
<table>
<thead><tr><th>Port</th><th>Status</th><th>Service</th></tr></thead>
<tbody>
{''.join(rows_html)}
</tbody>
</table>
<footer>Generated by mini-port-scanner (educational tool). Use responsibly and only on hosts you are authorized to test.</footer>
</body>
</html>
"""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        print(f"[+] HTML report written to {path}")
    except Exception as exc:
        print(f"[!] Could not write HTML to {path}: {exc}")


# -------------------------
# CLI
# -------------------------


def arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Mini Port Scanner — educational TCP scanner")
    p.add_argument("host", help="Target hostname or IPv4 address")
    p.add_argument("ports", help='Ports list, e.g. "22,80,443" or "1-1024"')
    p.add_argument("--timeout", type=float, default=1.0, help="Per-port timeout in seconds (default: 1.0)")
    p.add_argument("--workers", type=int, default=100, help="Concurrent worker threads (default: 100)")
    p.add_argument("--json", dest="json", help="Write JSON report to file")
    p.add_argument("--html", dest="html", help="Write HTML report to file")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    p = arg_parser()
    args = p.parse_args(argv)

    ports = parse_ports(args.ports)
    if not ports:
        print("[!] No valid ports found in the provided specification. Ensure ports are in 1-65535.")
        return 2

    try:
        ip = socket.gethostbyname(args.host)
    except Exception as exc:
        print(f"[!] Could not resolve host {args.host}: {exc}")
        return 3

    print(f"Scanning {len(ports)} ports on {args.host} ({ip})...")

    results = scan_host_concurrent(ip, ports, args.timeout, args.workers)

    print_results_table(args.host, ip, results)

    if args.json:
        write_json(args.json, args.host, ip, results)
    if args.html:
        write_html(args.html, args.host, ip, results)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
