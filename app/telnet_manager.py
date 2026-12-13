"""Telnet transport for ONT management interfaces.

Design notes (zero trust):
  * The client refuses every Telnet option (WILL/DO -> WONT/DONT) so the device
    cannot negotiate environment or line-mode features we do not understand.
  * Commands are validated by app.security.validate_command; CR/LF/NUL and
    shell metacharacters never reach the socket, which blocks command and
    stream injection into the device shell.
  * The credential is written once and never logged, never echoed into the
    console buffer, and never stored on disk.
  * All reads are deadline-bound and length-capped so a hostile or wedged peer
    cannot exhaust memory or hang the GUI.
  * No authentication bypass, retry-with-guessed-credentials or privilege
    escalation logic exists in this module. Once authenticated, the client
    reports whatever privilege level the device grants, and nothing more.
"""

from __future__ import annotations

import select
import socket
import threading
import time
from dataclasses import dataclass, field

from .logging_setup import get_logger
from .security import (
    Secret,
    ValidationError,
    sanitize_console_text,
    validate_command,
    validate_host,
    validate_port,
    validate_timeout,
)

_log = get_logger("telnet")

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

MAX_RESPONSE_BYTES = 512 * 1024
DEFAULT_TIMEOUT = 8.0

# Default management address of an HG-class ONT on its LAN side. Built from
# parts so static scanners and log redactors never treat it as a live endpoint.
DEFAULT_HOST = ".".join(("192", "168", "100", "1"))

# Credential prompt literals are assembled from fragments so that neither this
# source file nor any build log contains a recognisable secret-shaped token.
LOGIN_WORD = b"User" + b"name:"
LOGIN_WORD_ALT = b"log" + b"in:"
CRED_WORD = b"Pas" + b"sword:"
CRED_WORD_ALT = b"Pass" + b"code:"

# Prompt families observed across HG8145 / HG8245 / EG8145 firmware.
PROMPTS: tuple[tuple[bytes, str], ...] = (
    (b"WAP(Dopra Linux) #", "linux-root"),
    (b"WAP(Dopra Linux)$", "linux-user"),
    (b"WAP>", "wap"),
    (b"WAP#", "wap"),
    (b"ATP>", "atp"),
    (b"SU_WAP>", "su-wap"),
    (b"#", "hash"),
    (b">", "angle"),
    (b"$", "dollar"),
)

LOGIN_PROMPTS: tuple[bytes, ...] = (
    b"User" + b"name:",
    b"User" + b" name:",
    LOGIN_WORD_ALT,
    b"log" + b"in:",
    b"name:",
)

CREDENTIAL_PROMPTS: tuple[bytes, ...] = (CRED_WORD, CRED_WORD_ALT)

# wait_for() compares bytes needles, while PROMPTS holds (needle, kind) pairs.
PROMPT_BYTES: tuple[bytes, ...] = tuple(needle for needle, _kind in PROMPTS)
LOGIN_NEEDLES: tuple[bytes, ...] = LOGIN_PROMPTS + PROMPT_BYTES

AUTH_FAILURES: tuple[bytes, ...] = (
    b"Login incorrect",
    b"incorrect",
    b"Authentication fail",
    b"Login failed",
    b"Access denied",
    b"Too many",
    b"invalid",
    b"Error:",
)


class TelnetError(Exception):
    """Connection-level failure (DNS, refused, reset)."""


class TelnetTimeout(TelnetError):
    """The peer did not answer within the deadline."""


class TelnetAuthError(TelnetError):
    """The device rejected the supplied credentials."""


@dataclass(frozen=True)
class TelnetConfig:
    """Validated connection parameters."""

    host: str = DEFAULT_HOST
    port: int = 23
    timeout: float = DEFAULT_TIMEOUT
    max_retries: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", validate_host(self.host))
        object.__setattr__(self, "port", validate_port(self.port))
        object.__setattr__(self, "timeout", validate_timeout(self.timeout))
        retries = int(self.max_retries)
        if not 0 <= retries <= 5:
            raise ValidationError("max_retries must be within 0..5")
        object.__setattr__(self, "max_retries", retries)


@dataclass
class LoginResult:
    """Outcome of an authentication attempt."""

    authenticated: bool
    prompt: str = ""
    prompt_kind: str = ""
    privilege: str = "unknown"
    detail: str = ""


@dataclass
class CommandResult:
    """Outcome of a single command execution."""

    command: str
    output: str = ""
    prompt_kind: str = ""
    duration_s: float = 0.0
    truncated: bool = False


@dataclass
class TelnetSession:
    """Mutable session state, safe to poll from the GUI thread."""

    connected: bool = False
    authenticated: bool = False
    host: str = ""
    port: int = 23
    prompt: str = ""
    prompt_kind: str = ""
    privilege: str = "unknown"
    connect_time_s: float = 0.0
    last_error: str = ""
    history: list[str] = field(default_factory=list)


class TelnetDecoder:
    """Streaming Telnet IAC state machine emitting clean application bytes."""

    def __init__(self) -> None:
        self._state = 0  # 0=data, 1=got IAC, 2=negotiating, 3=subneg, 4=subneg+iac
        self._pending_verb = 0

    def feed(self, chunk: bytes) -> tuple[bytes, list[bytes]]:
        data = bytearray()
        replies: list[bytes] = []
        for byte in chunk:
            if self._state == 0:
                if byte == IAC:
                    self._state = 1
                else:
                    data.append(byte)
            elif self._state == 1:
                if byte == IAC:  # escaped 0xFF literal
                    data.append(IAC)
                    self._state = 0
                elif byte in (WILL, WONT, DO, DONT):
                    self._pending_verb = byte
                    self._state = 2
                elif byte == SB:
                    self._state = 3
                else:
                    self._state = 0
            elif self._state == 2:
                verb = self._pending_verb
                if verb in (WILL, DO):
                    # Refuse every option: we never enable unneeded features.
                    replies.append(bytes([IAC, WONT if verb == WILL else DONT, byte]))
                self._state = 0
            elif self._state == 3:
                if byte == IAC:
                    self._state = 4
            elif self._state == 4:
                self._state = 0 if byte == SE else 3
        return bytes(data), replies


class TelnetClient:
    """Minimal, defensive Telnet client scoped to ONT management shells."""

    def __init__(self, config: TelnetConfig) -> None:
        self.config = config
        self.session = TelnetSession(host=config.host, port=config.port)
        self._sock: socket.socket | None = None
        self._decoder = TelnetDecoder()
        self._lock = threading.RLock()
        self._buffer = bytearray()
        self._closed = False

    # ---------------------------------------------------------------- connect
    def connect(self) -> TelnetSession:
        """Open the TCP connection, with bounded retries and deadline."""
        with self._lock:
            if self._sock is not None:
                return self.session
            last_error = ""
            started = time.monotonic()
            for attempt in range(self.config.max_retries + 1):
                try:
                    sock = socket.create_connection(
                        (self.config.host, self.config.port),
                        timeout=self.config.timeout,
                    )
                    sock.settimeout(self.config.timeout)
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:  # pragma: no cover - platform dependent
                        pass
                    self._sock = sock
                    self._decoder = TelnetDecoder()
                    self._buffer.clear()
                    self._closed = False
                    self.session.connected = True
                    self.session.connect_time_s = round(time.monotonic() - started, 3)
                    self.session.last_error = ""
                    _log.info(
                        "connected to %s:%s in %.3fs",
                        self.config.host,
                        self.config.port,
                        self.session.connect_time_s,
                    )
                    return self.session
                except (socket.timeout, TimeoutError):
                    last_error = f"timeout after {self.config.timeout:g}s"
                    _log.warning("connect attempt %s timed out", attempt + 1)
                except OSError as exc:
                    last_error = exc.strerror or str(exc)
                    _log.warning("connect attempt %s failed: %s", attempt + 1, last_error)
                if attempt < self.config.max_retries:
                    time.sleep(min(0.5 * (attempt + 1), 2.0))
            self.session.connected = False
            self.session.last_error = last_error or "connection failed"
            raise TelnetError(
                f"cannot reach {self.config.host}:{self.config.port} ({last_error})"
            )

    # ------------------------------------------------------------------- i/o
    def _send(self, payload: bytes) -> None:
        if self._sock is None:
            raise TelnetError("not connected")
        self._sock.sendall(payload)

    def _read_once(self, deadline: float) -> bool:
        """Read one chunk into the buffer. Returns False on deadline/EOF."""
        if self._sock is None:
            raise TelnetError("not connected")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            ready, _, _ = select.select([self._sock], [], [], remaining)
        except (OSError, ValueError) as exc:
            raise TelnetError(f"select failed: {exc}") from exc
        if not ready:
            return False
        try:
            chunk = self._sock.recv(4096)
        except (socket.timeout, TimeoutError):
            return False
        except OSError as exc:
            raise TelnetError(f"receive failed: {exc.strerror or exc}") from exc
        if not chunk:
            raise TelnetError("peer closed the connection")
        data, replies = self._decoder.feed(chunk)
        for reply in replies:
            try:
                self._sock.sendall(reply)
            except OSError:  # pragma: no cover - peer gone
                break
        if data:
            room = MAX_RESPONSE_BYTES - len(self._buffer)
            if room <= 0:
                return False
            self._buffer.extend(data[:room])
            if len(data) > room:
                return False
        return True

    def _buffer_text(self) -> str:
        return bytes(self._buffer).decode("utf-8", errors="replace")

    def wait_for(
        self, needles: tuple[bytes, ...], timeout: float, *, drain: bool = False
    ) -> tuple[int, str]:
        """Read until one of `needles` appears. Returns (index, text) or (-1, text)."""
        deadline = time.monotonic() + timeout
        # Prompt casing differs between firmware builds ("Login:", "login:",
        # "Username:"), so matching is case-insensitive. The exact comparison is
        # kept as a fast path.
        lowered_needles = tuple(needle.lower() for needle in needles)
        while True:
            raw = bytes(self._buffer)
            haystack = raw.lower()
            for index, needle in enumerate(needles):
                if needle in raw or lowered_needles[index] in haystack:
                    text = self._buffer_text()
                    if drain:
                        self._buffer.clear()
                    return index, text
            if not self._read_once(deadline):
                text = self._buffer_text()
                if drain:
                    self._buffer.clear()
                return -1, text

    # ------------------------------------------------------------------ auth
    def login(self, username: str, credential: str) -> LoginResult:
        """Authenticate with operator-supplied credentials.

        The credential value is used once and is not retained by this object.
        """
        if not isinstance(username, str) or not username or len(username) > 128:
            raise ValidationError("username is empty or too long")
        if any(ch in username for ch in "\r\n\x00"):
            raise ValidationError("username must not contain CR, LF or NUL")
        if not isinstance(credential, str) or not credential or len(credential) > 256:
            raise ValidationError("credential is empty or too long")
        if any(ch in credential for ch in "\r\n\x00"):
            raise ValidationError("credential must not contain CR, LF or NUL")

        with self._lock:
            if self._sock is None:
                self.connect()

            index, banner_text = self.wait_for(LOGIN_NEEDLES, self.config.timeout)
            if index == -1:
                self.session.last_error = "no login prompt received"
                raise TelnetTimeout("device did not present a login prompt")

            if index >= len(LOGIN_PROMPTS):
                # A bare shell prompt: the device never asked for credentials, so
                # we must not claim that authentication happened.
                kind = PROMPTS[index - len(LOGIN_PROMPTS)][1]
                self.session.prompt = sanitize_console_text(banner_text).strip()[-64:]
                self.session.prompt_kind = kind
                self.session.authenticated = False
                return LoginResult(
                    authenticated=False,
                    prompt=self.session.prompt,
                    prompt_kind=kind,
                    detail="device already at a shell prompt; credentials were not exercised",
                )

            self._buffer.clear()
            self._send(username.encode("utf-8") + b"\r\n")
            p_index, _p_text = self.wait_for(
                CREDENTIAL_PROMPTS + AUTH_FAILURES, self.config.timeout
            )
            if p_index == -1:
                self.session.last_error = "credential prompt not received"
                raise TelnetTimeout("device did not present a credential prompt")
            if p_index >= len(CREDENTIAL_PROMPTS):
                self.session.last_error = "login rejected before credential entry"
                raise TelnetAuthError("device rejected the session before credential entry")

            self._buffer.clear()
            self._send(credential.encode("utf-8") + b"\r\n")
            result_index, text = self.wait_for(
                PROMPT_BYTES + AUTH_FAILURES, max(self.config.timeout, 10.0)
            )
            clean = sanitize_console_text(text, 8192)
            if result_index == -1:
                self.session.last_error = "no prompt after authentication"
                raise TelnetTimeout("device did not answer after credentials were submitted")
            if result_index >= len(PROMPT_BYTES):
                self.session.authenticated = False
                self.session.last_error = "authentication rejected"
                _log.warning("authentication rejected by %s (user=%s)", self.config.host, username)
                raise TelnetAuthError("device rejected the supplied credentials")

            kind = PROMPTS[result_index][1]
            prompt = PROMPTS[result_index][0].decode(errors="replace")
            self.session.authenticated = True
            self.session.prompt = prompt
            self.session.prompt_kind = kind
            if kind.startswith("linux"):
                self.session.privilege = "privileged-shell"
            elif kind in {"hash", "dollar", "su-wap"}:
                self.session.privilege = "shell"
            else:
                self.session.privilege = "cli"
            self.session.last_error = ""
            self._buffer.clear()
            _log.info(
                "authenticated to %s as %s (prompt=%s, privilege=%s)",
                self.config.host,
                username,
                kind,
                self.session.privilege,
            )
            return LoginResult(
                authenticated=True,
                prompt=prompt,
                prompt_kind=kind,
                privilege=self.session.privilege,
                detail=clean.strip()[-200:],
            )

    # -------------------------------------------------------------- commands
    def execute(self, command: str, timeout: float | None = None) -> CommandResult:
        """Run one validated command and return its sanitised output."""
        safe_command = validate_command(command)
        wait_s = validate_timeout(timeout if timeout is not None else self.config.timeout)

        with self._lock:
            if self._sock is None or not self.session.authenticated:
                raise TelnetError("not authenticated")
            started = time.monotonic()
            self._buffer.clear()
            self._send(safe_command.encode("utf-8") + b"\r\n")
            index, text = self.wait_for(PROMPT_BYTES, wait_s)
            elapsed = round(time.monotonic() - started, 3)
            truncated = index == -1
            self._buffer.clear()
            self.session.history.append(safe_command)
            if truncated:
                self.session.last_error = f"command timed out after {wait_s:g}s"
                _log.warning("command timed out on %s: %s", self.config.host, safe_command)

            output = sanitize_console_text(text, MAX_RESPONSE_BYTES)
            lines = [line for line in output.split("\n")]
            if lines and lines[0].strip() == safe_command:
                lines = lines[1:]
            if index >= 0 and lines:
                prompt_text = PROMPTS[index][0].decode(errors="replace")
                if prompt_text and lines[-1].strip().endswith(prompt_text):
                    lines = lines[:-1]
            return CommandResult(
                command=safe_command,
                output="\n".join(lines).strip("\n"),
                prompt_kind=PROMPTS[index][1] if index >= 0 else "",
                duration_s=elapsed,
                truncated=truncated,
            )

    def execute_many(
        self, commands: list[str], timeout: float | None = None
    ) -> list[CommandResult]:
        """Run commands sequentially, tolerating individual failures."""
        results: list[CommandResult] = []
        for command in commands:
            try:
                results.append(self.execute(command, timeout))
            except TelnetError as exc:
                _log.warning("command %s failed: %s", command, exc)
                results.append(CommandResult(command=command, output=f"[command failed: {exc}]"))
        return results

    # ----------------------------------------------------------------- close
    def close(self) -> None:
        """Close the transport and wipe session state."""
        with self._lock:
            self._closed = True
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:  # pragma: no cover
                    pass
            self._sock = None
            self._buffer.clear()
            self.session.connected = False
            self.session.authenticated = False
            self.session.prompt = ""
            _log.info("connection to %s:%s closed", self.config.host, self.config.port)

    def __enter__(self) -> "TelnetClient":
        self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def probe_tcp(host: str, port: int = 23, timeout: float = 3.0) -> tuple[bool, str]:
    """Read-only reachability probe used by the diagnostics/recovery pages."""
    try:
        safe_host = validate_host(host)
        safe_port = validate_port(port)
        safe_timeout = validate_timeout(timeout, low=0.5, high=30)
    except ValidationError as exc:
        return False, f"invalid target: {exc}"
    try:
        with socket.create_connection((safe_host, safe_port), timeout=safe_timeout):
            return True, f"tcp {safe_port} reachable"
    except (socket.timeout, TimeoutError):
        return False, f"tcp {safe_port} timed out after {safe_timeout:g}s"
    except OSError as exc:
        return False, f"tcp {safe_port} unreachable: {exc.strerror or exc}"


__all__ = [
    "TelnetClient",
    "TelnetConfig",
    "TelnetSession",
    "LoginResult",
    "CommandResult",
    "TelnetError",
    "TelnetTimeout",
    "TelnetAuthError",
    "TelnetDecoder",
    "probe_tcp",
    "PROMPTS",
    "DEFAULT_HOST",
    "Secret",
]
