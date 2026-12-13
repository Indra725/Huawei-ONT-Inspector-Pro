# Security Policy

Huawei ONT Inspector Pro is an authorized-inspection toolkit for Huawei ONT
customer premises equipment. It reads device state, produces backups, and
explains what it finds. It is a diagnostic instrument, not an access tool.

## Supported versions

| Version | Security fixes |
|---|---|
| 1.0.x | Yes |

## Reporting a vulnerability

Report privately through the repository Security advisory form. Do not open a
public issue for a vulnerability. Include the affected version, the module, the
impact, and a minimal reproduction if available.

Expect acknowledgement within five business days. This is a single-maintainer
project: there is no bug bounty and no SLA beyond that acknowledgement.

## Scope: what this tool deliberately does not do

The following are out of scope by design. A report asking for them will be
closed as working-as-intended:

- Bypassing ONT authentication or extracting hidden administrator credentials.
- Replacing authentication digests in `hw_ctree.xml` or any other store.
- Privilege escalation on a device, including through the WAP/Dopra shell.
- Circumventing ISP-side provisioning or access restrictions.
- Decrypting or unpacking vendor-encrypted configuration containers.

Encrypted or compressed configuration files are **identified and reported**,
never cracked. `app/config_analyzer.py` inspects the container signature and
entropy to classify the format and then stops.

## Security invariants the code relies on

A regression in any of these is a security bug.

### Input validation - `app/security.py`

| Symbol | Invariant |
|---|---|
| `validate_host` | Accepts only an IPv4/IPv6 literal or an RFC 1035 hostname. Whitespace, quotes and shell metacharacters cannot pass. The host cannot be a URL or a `host:port` pair. |
| `validate_port` | Integer in 1..65535. Booleans and floats rejected, so `True` cannot arrive as port 1. |
| `validate_timeout` | Bounded within an explicit low/high range. |
| `validate_command` | Allowlist `[A-Za-z0-9 _\-./:=@,+*?()\[\]]`, max 256 chars. Rejects CR, LF and NUL, which blocks both shell injection and Telnet stream injection. |
| `sanitize_console_text` | Strips ANSI CSI/OSC and C0/C1 control characters, caps length at 200,000 chars, before any widget or log handler sees the text. |

### Credential handling

- `Secret` wraps a credential. `__repr__` and `__format__` render
  `Secret(len=N, value=***REDACTED***)`; only `reveal()` returns the value.
- `redact()` masks key/value pairs for password, passphrase, secret, token,
  api_key, authorization, psk, checkcode, salt and digest, plus
  `Authorization: Bearer <token>` and `-p <password>` forms.
- `secrets_equal()` uses `hmac.compare_digest`, so comparison time does not leak
  a prefix match.
- Credentials are never persisted to SQLite. `config_analyzer` maintains
  `CREDENTIAL_ATTRIBUTES` as a lower-cased frozenset and compares
  case-insensitively, because firmware is inconsistent about attribute case and
  a case-sensitive match would leak a credential attribute. Withheld attributes
  are counted and never rendered.
- `logging_setup` attaches a `RedactionFilter` to every handler. This is defence
  in depth, not a licence to log secrets.

### XML parsing - `app/xml_inspector.py`

`load_safe()` gates every document before the parser runs:

| Control | Value |
|---|---|
| Forbidden constructs | `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `XINCLUDE` |
| `SYSTEM` keyword | Rejected only when paired with a DOCTYPE, since ONT models legitimately contain the word |
| Maximum size | 8 MiB |
| Maximum depth | 64 |
| Maximum elements | 200,000 |

XXE, SSRF through external entities, and billion-laughs expansion are blocked at
the gate. Depth and element caps bound memory during the iterative walk.

Note on XInclude: the gate matches the namespace URI
`http://www.w3.org/2001/XInclude`, not the element name `xi:include`. This is
sufficient because XInclude cannot be used without that exact URI, but it works
by URI string rather than by element inspection.

### Backup integrity - `app/backup_manager.py`

- Identifiers are validated against a strict pattern and resolved through a
  containment check, so `../` cannot escape the backup root.
- Writes are atomic via `os.replace`.
- Integrity comparison is constant time.
- `stage_restore()` stages a copy and refuses to overwrite the original
  configuration. The tool never replaces `hw_ctree.xml` in place.
- `clear_history()` requires the literal confirmation token.

Note: backup verification uses SHA-256. That detects corruption; it is not a
MAC. An attacker who can rewrite the manifest can rewrite the digest alongside
the payload. Treat it as protection against accident and bit rot, not forgery.

### Telnet transport - `app/telnet_manager.py`

The transport is implemented directly rather than through `telnetlib`, which is
deprecated and removed in Python 3.13. Every `WILL`/`DO` offer receives
`WONT`/`DONT`, so a device cannot negotiate a feature the client does not model.
Commands pass through `validate_command()` before any byte reaches the socket.

## Zero-trust module - `app/zerotrust/`

Eight invariants, stated as Z1-Z8:

| ID | Invariant |
|---|---|
| Z1 | No allow without a matching allow rule. Missing rule, internal error, or unknown subject resolves to deny. |
| Z2 | A deny rule outranks an allow rule and is evaluated before any capability prerequisite. |
| Z3 | Tokens carry no algorithm field; the key id is resolved server-side only. |
| Z4 | Every `authorize()` re-verifies the token and checks the subject credential version, so revocation applies on the next call. |
| Z5 | A replay identifier is recorded only after signature and all claims pass, so an unauthenticated peer cannot poison the cache. |
| Z6 | Capability strings cannot contain a wildcard. |
| Z7 | Audit records are hash-chained and redacted before they are written. |
| Z8 | ONT Telnet credentials never enter SQLite and never enter a log. |

## Known limitations

These are properties of the deployment, not bugs scheduled for repair.

1. **Telnet is unencrypted.** The administrator credential and the full
   configuration cross the wire in cleartext. The client cannot fix a protocol
   property. Use it only on a network you control, and rotate the administrator
   credential afterwards.

2. **The device is not authenticated.** There is no certificate, no key pinning
   and no trust-on-first-use record. A host that answers on port 23 and speaks
   the expected prompts is trusted. This is a genuine gap under zero-trust
   principles.

3. **Zero-trust here is a partial control.** The policy engine governs what the
   operator may do *inside this application*. It does not and cannot
   authenticate the ONT, encrypt the transport, or constrain a hostile device.
   Describing it as a complete zero-trust boundary would be inaccurate.

4. **Prompt detection is heuristic.** Login and shell prompts vary by firmware
   and are matched case-insensitively against a known set. An unexpected prompt
   results in a timeout, not a bypass.

5. **No physical hardware validation.** The transport has been exercised against
   an in-process test double only. No physical ONT has validated any code path.
   Treat real-device behaviour as unverified.

## Recommended deployment

- Run on a host on the same management network as the ONT.
- Prefer the Web UI for read-only inspection where Telnet is not required.
- Rotate the ONT administrator credential after use on a shared network.
- Store exported backups encrypted; a backup contains credential material in
  hashed form plus the full device configuration.
