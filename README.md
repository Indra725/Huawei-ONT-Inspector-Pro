# Huawei ONT Inspector Pro

Windows desktop application to inspect, diagnose, back up, and analyze
Huawei Optical Network Terminals (ONTs) through authorized Telnet and
Web UI access.

## Features

- Telnet connection manager (manual authorized credentials only)
- Device identification (model, hardware, firmware, uptime, LAN/WAN)
- Linux shell detection (WAP/Dopra prompts)
- Configuration file inspector (`/mnt/jffs2/hw_ctree.xml`), XML analysis
  with credential values withheld
- SHA-256 analyzer (text and files)
- Configuration backup manager with integrity verification
- Read-only ONT diagnostics (optical, WAN, PPPoE)
- Access recovery assistant (authorized procedures only)

No credential bypass, no password hash replacement, no privilege
escalation. Read-only against the device by default.

## Run from source

```
pip install -r requirements.txt
python launcher.py
python -m app.main --self-test
```

## Build Windows EXE

```
build.bat
```

Or use the GitHub Actions workflow `.github/workflows/windows.yml`
(windows-latest, Python 3.12), which runs the test suite and uploads
`Huawei_ONT_Inspector_Pro.exe` as an artifact / release asset.

## Tests

```
python -m pytest tests/ -q
```

Transport tests run against a loopback fake Telnet server, not physical
hardware. Hardware validation status: NOT TESTED.
