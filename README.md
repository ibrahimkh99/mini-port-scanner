# Mini Port Scanner

Mini Port Scanner is a compact, educational TCP port scanner written in pure Python (standard library only).
It scans specified TCP ports on a host concurrently, attempts to guess services for common ports, and prints
results to the terminal. Optional JSON and self-contained HTML reports can be produced for sharing or archiving.

> ⚠️ Disclaimer: This project is for learning and defensive purposes only. Only scan hosts you own or are
> explicitly authorized to test. Unauthorized scanning may be illegal and unethical.

## Key features

- Accepts individual ports, comma-separated lists, and inclusive ranges (e.g. `20-25,80,443`).
- Concurrent scanning using a thread pool.
- Small built-in mapping of common ports to service names, with a fallback to system lookups.
- Human-friendly terminal table output.
- Optional JSON and HTML reports (self-contained HTML file).
- Uses only Python 3.10+ standard library (no external packages).

## Requirements

- Python 3.10 or later.

## Quick start

Clone or copy the project, then run `scanner.py` with the target and ports:

```powershell
python scanner.py example.com 22,80,443
```

Examples:

Scan a few ports:

```powershell
python scanner.py example.com 22,80,443
```

Scan a range:

```powershell
python scanner.py example.com 1-1024
```

Produce JSON output:

```powershell
python scanner.py example.com 20-25,80 --json scan.json
```

Produce HTML report:

```powershell
python scanner.py example.com 20-25,80 --html report.html
```

## Sample terminal output

```
Scan results for example.com (resolved: 93.184.216.34) at 2025-11-25T12:34:56Z

PORT    STATE     SERVICE
-------------------------------------------
22      open      SSH
80      open      HTTP
81      closed    -
```

## Project layout

```
mini-port-scanner/
├── scanner.py        # main script
├── README.md         # this file
└── requirements.txt  # notes about dependencies
```

## Next steps / ideas

- Add banner grabbing for richer service identification (only with permission).
- Add IPv6 support.
- Add unit tests for parsing and report generation.
- Add rate limiting and progress reporting for large scans.

If you want, I can also add unit tests and a small CI workflow to validate parsing and report creation automatically.
