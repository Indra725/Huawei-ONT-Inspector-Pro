# Testing Report

Status vocabulary used throughout:

- **PASSED** - a command was executed and its output observed.
- **FAILED** - a command was executed and returned a failure.
- **NOT TESTED** - no execution occurred. Never read this as success.
- **PENDING** - the work itself does not exist yet.

Test classes are separated because they prove different things:

- **unit** - deterministic, no I/O, runs anywhere.
- **mock** - exercises real code against a controlled double (in-process
  socket server, temporary filesystem).
- **hardware** - a physical ONT. None has been used at any point in this
  project.

---

## 1. Windows application

### 1.1 Reported results from the development environment

The following were reported by the project owner from a tree outside this
workspace. They are recorded as **reported**, not independently verified here.

| Check | Reported result | Class |
|---|---|---|
| `python -m pytest tests/ -q` (first run) | 8 passed | unit + mock |
| `python -m pytest tests/ -q` (full suite) | all passed, 1 skipped, 0 failed | unit + mock |
| `python -m compileall app tests` | clean | static |
| `python -m app.main --version` | prints version | unit |
| `python -m app.main --self-test` | 6 passed, 0 failed | unit |
| `python -m app.main --gui-smoke` | constructs window, 10 pages | mock |

### 1.2 Coverage by module

| Test module | What it proves | Class |
|---|---|---|
| `test_security.py` | host/port/timeout/command validation, ANSI stripping, redaction, constant-time compare | unit |
| `test_hash_analyzer.py` | NIST known-answer vectors, streaming file digest, JSON/CSV export | unit |
| `test_xml_inspector.py` | DOCTYPE/ENTITY/XInclude rejection, depth and element caps, oversize | unit |
| `test_config_analyzer.py` | format detection, entropy, account classification matrix, case-insensitive withholding | unit |
| `test_backup_manager.py` | integrity, tamper detection, containment, no-overwrite restore, token-gated deletion | unit + mock |
| `test_device_detector.py` | evidence-only parsing, family map, read-only command policy | unit |
| `test_diagnostics.py` | optical/WAN/PPPoE/uptime parsers, status honesty, recovery flow | unit |
| `test_telnet_manager.py` | real sockets against an in-process server, IAC refusal, injection blocking, timeouts | mock |
| `test_logging_redaction.py` | filter behaviour, no credential in the log file after a login | mock |
| `test_gui_smoke.py` | 10 pages, navigation, masked field, settings schema, no socket at construction | mock |
| `test_cli.py` | `--version`, `--self-test`, `--gui-smoke` | unit |

### 1.3 The one skipped test

One test is skipped in the reported run. **The skip reason has not been
investigated.** A skip inside a security suite is a coverage hole until proven
otherwise. Before release, run:

```
python -m pytest tests/ -q -rs
```

`-rs` prints the skip reasons. If the skip is `PySide6 not installed` in CI, that
is acceptable only if `windows.yml` installs PySide6, which it does. If the skip
is a conditional guard on the test itself, treat it as an untested path.

### 1.4 Not tested at all

| Item | Status | Reason |
|---|---|---|
| Packaged `.exe` running | **NOT TESTED** | no Windows runner has executed the build |
| `--self-test` inside the packaged exe | **NOT TESTED** | depends on the above |
| Installer or portable-copy behaviour | **NOT TESTED** | not implemented |
| Physical ONT connection | **NOT TESTED** | no device available |

---

## 2. Zero-trust module

| Item | Status |
|---|---|
| `app/zerotrust/` source on disk | **PENDING** - module not written to this workspace |
| `pytest tests/ -q -k zt` | **NOT TESTED** |
| Argon2id hash/verify round-trip | **NOT TESTED** |
| scrypt fallback path | **NOT TESTED** |
| Account lockout | **NOT TESTED** |
| Session valid / expired / revoked | **NOT TESTED** |
| Invalid signature rejection | **NOT TESTED** |
| Replay cache behaviour | **NOT TESTED** |
| Token version mismatch | **NOT TESTED** |
| Deny-by-default floor | **NOT TESTED** |
| Deny-outranks-allow precedence | **NOT TESTED** |
| Fail-closed on internal error | **NOT TESTED** |
| Audit chain tamper detection | **NOT TESTED** |
| Audit redaction | **NOT TESTED** |
| OS keyring credential storage | **NOT TESTED** |
| GUI integration | **PENDING** - not implemented |
| Telnet integration | **PENDING** - not implemented |
| Backup manager integration | **PENDING** - not implemented |

The eight invariants Z1-Z8 are documented in SECURITY.md. None has been
demonstrated by execution in this environment. Do not describe the policy layer
as an active control until this table is populated with PASSED entries and the
run is attached to a release.

---

## 3. Build and release

| Target | Status | Reason |
|---|---|---|
| `Huawei_ONT_Inspector_Pro.exe` | **NOT TESTED** | `.github/workflows/windows.yml` has not executed |
| Release v1.0.0 with exe asset | **PENDING** | depends on the above |
| `Huawei_ONT_Inspector_Pro.apk` | **PENDING** | `android/` project does not exist |
| `Huawei_ONT_Inspector_Pro_Android.aab` | **PENDING** | same |
| Release with APK and AAB | **PENDING** | same |

The workflows are written and use `fail_on_unmatched_files: true`, so a Release
step cannot succeed with a missing asset. That is deliberate: a green badge must
mean the file exists.

---

## 4. Physical hardware

**No physical Huawei ONT has been used at any point in this project.**

The Telnet transport has been exercised only against `tests/fake_telnet_server.py`,
an in-process TCP double that speaks a simplified handshake. It proves the client
does not crash on the code paths exercised and that IAC negotiation is refused.
It does **not** prove behaviour against HG8145, HG8245, EG8145 or any other
firmware variant.

Specific unknowns:

- Real prompt strings per firmware version.
- Whether `WAP(Dopra Linux) #` is reachable with ordinary credentials on any
  given model.
- Actual `display` subcommand support.
- Real optical power value formats and units.
- Whether `hw_ctree.xml` is plaintext, gzip-compressed, or vendor-encrypted on
  a given device.

All of the above must remain **UNKNOWN** until a device test is performed and
recorded. They must not be reported as PASSED on the strength of the test double.

---

## 5. What a green run would and would not prove

A fully green `pytest` run would prove:

- Input validation rejects the crafted payloads in the suite.
- The XML gate blocks the injection attempts in the suite.
- The transport survives an in-process server's handshake.
- The policy engine returns deny for the scenarios encoded as tests.

It would not prove:

- That the ONT returns the expected data.
- That the credential stays secret on the wire.
- That the packaged exe runs correctly on Windows 10 and 11.
- That any Android build produces a working APK.

Those require a device, a runner, and an emulator respectively.
