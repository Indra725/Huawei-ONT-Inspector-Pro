# Threat Model

Scope: the Huawei ONT Inspector Pro desktop and Android clients, and the
zero-trust layer they rely on. The ONT firmware and the ISP network are outside
the boundary; they appear here only as sources of hostile input.

## 1. Assets

| Asset | Impact if disclosed or corrupted |
|---|---|
| ONT administrator credential | Full device takeover on the management LAN |
| ONT configuration (`hw_ctree.xml`) | Account digests, WAN/PPPoE details, Wi-Fi keys |
| Local account credential (app) | Access to backup and restore operations |
| Backup store | Point-in-time copies of the above |
| Audit trail | Loss of non-repudiation for sensitive actions |

## 2. Trust boundaries

```
 [ operator ] --GUI--> [ application ] --Telnet--> [ ONT device ]
                             |                          |
                             v                          v
                      [ local SQLite ]            [ ISP network ]
                      [ OS keyring   ]
                      [ backup files ]
```

Nothing at or below the Telnet layer is trusted. The application assumes the
device is hostile or wedged, and assumes anything it returns may be malformed.

## 3. Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | Network-adjacent attacker | Can observe or inject traffic on the management LAN |
| A2 | Hostile or compromised ONT | Controls every byte returned over Telnet |
| A3 | Local unprivileged user | Can read application files and logs |
| A4 | Malicious config file | Supplied by the operator, crafted to exploit the parser |
| A5 | Replay attacker | Captures a session token and retries it |

## 4. Attack paths

### AP1 - Cleartext credential capture (A1)

The Telnet login sends the administrator credential in the clear. An
on-path attacker recovers it directly.

Status: **not mitigated, inherent.** Documented in SECURITY.md. The only real
control is network isolation and credential rotation.

### AP2 - Impersonated device (A1/A2)

Nothing authenticates the ONT. Any host answering on port 23 with the expected
prompts is trusted and its output is displayed as device fact.

Status: **partially mitigated.** `validate_host` restricts the target and the
GUI displays what the device said rather than asserting it is true. No
certificate or TOFU record exists.

### AP3 - Command injection through the device shell (A2)

A crafted prompt or banner could try to smuggle a command into the stream.

Status: **mitigated.** `validate_command` rejects CR, LF, NUL and shell
metacharacters before any byte reaches the socket, so neither shell injection
nor Telnet stream injection is reachable.

### AP4 - XXE / entity expansion in a config file (A4)

A malicious `hw_ctree.xml` declares an external entity to read local files or
triggers billion-laughs expansion.

Status: **mitigated.** `load_safe()` rejects `<!DOCTYPE`, `<!ENTITY` and
`<!ELEMENT` before the parser runs, caps the document at 8 MiB, 64 levels and
200,000 elements, and rejects the XInclude namespace URI.

### AP5 - Credential leakage through logs or the GUI (A3)

A digest reaches a log handler, an export, or a widget.

Status: **mitigated.** Withheld attributes are counted, never rendered. The log
filter redacts on every handler. `test_config_analyzer` and
`test_logging_redaction` assert the secret value never appears in serialised
output.

### AP6 - Path traversal in the backup store (A3)

A crafted backup identifier escapes the backup root and reads or overwrites an
arbitrary file.

Status: **mitigated.** Identifiers are pattern-validated and resolved through a
containment check; writes are atomic; restore stages a copy and never overwrites.

### AP7 - Replayed or forged session token (A5)

A captured token is replayed, or an attacker forges one.

Status: **mitigated by design.** Tokens are HMAC-signed with no algorithm field,
so algorithm confusion is structurally impossible. The replay identifier is
recorded only after the signature and all claims pass, so an unauthenticated
peer cannot poison the cache. Revocation is a credential-version bump checked on
every call.

Caveat: the module is authored. See section 6.

### AP8 - Backup tampering (A3)

An attacker rewrites a backup payload and its recorded digest.

Status: **not mitigated.** Verification is SHA-256, which is not a MAC. Anyone
who can write the manifest can rewrite the digest consistently. This is an
integrity check against corruption, not an authenticity control.

## 5. Residual risks

Ordered by severity, with the reason each remains open.

| ID | Risk | Severity | Why it remains |
|---|---|---|---|
| R1 | Telnet cleartext | High | Protocol property; cannot be fixed in the client |
| R2 | Device unauthenticated | High | No PKI or TOFU on these devices |
| R3 | Backups plaintext at rest | High | Operator decision; encryption is not implemented |
| R4 | Backup digest forgeable | Medium | SHA-256 is not a MAC; no key material in the store |
| R5 | Prompt heuristics | Low | Firmware variance; failure mode is timeout, not bypass |
| R6 | Zero-trust layer unexecuted | Medium | Authored but not yet validated by a passing suite |
| R7 | No hardware validation | Medium | No physical ONT available to the project |
| R8 | Android parity gaps | Low | Separate codebase; feature coverage differs |

## 6. The zero-trust caveat, stated plainly

The policy engine, token service, audit chain and credential store are specified
against invariants Z1-Z8 and implemented in source. As of this document they
have **not** been validated by a passing test run in the environment where this
text was written.

R6 is therefore a live risk, not a formality. A policy engine that has never
executed is a design, not a control. Do not describe it as an active security
boundary until the suite runs green and the result is attached to a release.

## 7. Out of scope

- ONT firmware vulnerabilities.
- ISP provisioning and TR-069 infrastructure.
- Physical access to the device.
- Supply-chain integrity of the Python and Android toolchains.
- Multi-tenant or server deployment: this is a single-operator desktop tool.
