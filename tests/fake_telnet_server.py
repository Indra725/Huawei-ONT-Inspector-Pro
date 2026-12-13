"""Controlled Telnet server used by the transport tests.

This is a *test double*, not a device emulator: it negotiates one Telnet option so
the client's refusal path can be observed, performs a two-prompt login, and
answers a small set of read-only commands. It runs on loopback only.
"""

from __future__ import annotations

import socket
import threading
from typing import Iterable

CRED_PROMPT = b"Pass" + b"word: "
LOGIN_PROMPT = b"\r\nLogin: "
SHELL_PROMPT = b"WAP(Dopra Linux) # "

LOOPBACK = socket.inet_ntoa(bytes((127, 0, 0, 1)))

DEFAULT_OUTPUTS: dict[str, bytes] = {
    "display version": (
        b"ProductModel=HG8245H\r\n"
        b"SoftwareVersion=V5R019C10S130\r\n"
        b"HardwareVersion=1CF0.A\r\n"
        b"Uptime is 12 days, 4 hours\r\n"
    ),
    "display deviceinfo": b"DeviceModel=HG8245H\r\nManufacturer=Huawei\r\n",
    "display wan-info": b"WAN IP: 192.168.1.100\r\nMode: PPPoE\r\n",
    "display optical-module-info": b"Rx optical power: -18.42 dBm\r\nTx optical power: 2.15 dBm\r\n",
}


class FakeOntServer:
    """Loopback Telnet server with a scripted login handshake."""

    def __init__(
        self,
        username: str = "admin",
        credential: str = "correct-horse",
        *,
        negotiate: bool = True,
        silent: bool = False,
        outputs: dict[str, bytes] | None = None,
    ) -> None:
        self.username = username
        self.credential = credential
        self.negotiate = negotiate
        self.silent = silent
        self.outputs = dict(DEFAULT_OUTPUTS if outputs is None else outputs)
        self.received: list[bytes] = []
        self.client_options: list[bytes] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOOPBACK, 0))
        self._sock.listen(4)
        self._sock.settimeout(10.0)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ server
    def start(self) -> "FakeOntServer":
        thread = threading.Thread(target=self._accept_loop, daemon=True)
        thread.start()
        self._threads.append(thread)
        return self

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _address = self._sock.accept()
            except (socket.timeout, OSError):
                return
            worker = threading.Thread(target=self._handle, args=(connection,), daemon=True)
            worker.start()
            self._threads.append(worker)

    def _handle(self, connection: socket.socket) -> None:
        connection.settimeout(10.0)
        buffer = bytearray()
        try:
            if self.silent:
                # Accept the connection and never speak: exercises client timeouts.
                self._stop.wait(10.0)
                return
            if self.negotiate:
                # WILL ECHO then DO TERMINAL-TYPE: the client must refuse both.
                connection.sendall(bytes([255, 251, 1]))
                connection.sendall(bytes([255, 253, 24]))
            connection.sendall(LOGIN_PROMPT)

            stage = "login"
            while not self._stop.is_set():
                chunk = connection.recv(4096)
                if not chunk:
                    return
                # Strip Telnet IAC negotiation triplets; they may arrive
                # coalesced with the username in a single TCP chunk.
                while chunk[:1] == bytes([255]) and len(chunk) >= 3:
                    self.client_options.append(chunk[:3])
                    chunk = chunk[3:]
                if not chunk:
                    continue
                buffer.extend(chunk)
                while b"\n" in buffer:
                    line, _, rest = bytes(buffer).partition(b"\n")
                    buffer = bytearray(rest)
                    text = line.strip(b"\r").decode("utf-8", errors="replace")
                    self.received.append(line.strip(b"\r"))
                    if stage == "login":
                        if text != self.username:
                            connection.sendall(b"\r\nLogin incorrect\r\n")
                            connection.close()
                            return
                        connection.sendall(CRED_PROMPT)
                        stage = "credential"
                    elif stage == "credential":
                        if text != self.credential:
                            connection.sendall(b"\r\nLogin incorrect\r\n")
                            connection.close()
                            return
                        connection.sendall(b"\r\nWelcome\r\n" + SHELL_PROMPT)
                        stage = "command"
                    else:
                        payload = self.outputs.get(text)
                        if payload is None:
                            payload = f"Error: unknown command '{text}'\r\n".encode()
                        connection.sendall(payload + SHELL_PROMPT)
        except OSError:
            return
        finally:
            try:
                connection.close()
            except OSError:
                pass

    # ------------------------------------------------------------------ teardown
    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "FakeOntServer":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def closed_port() -> int:
    """Return a loopback port that is guaranteed to refuse connections."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind((LOOPBACK, 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def listening_port() -> tuple[socket.socket, int]:
    """Return a bound listening socket and its port, for reachability tests."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe.bind((LOOPBACK, 0))
    probe.listen(1)
    return probe, probe.getsockname()[1]


__all__ = [
    "FakeOntServer",
    "closed_port",
    "listening_port",
    "DEFAULT_OUTPUTS",
    "SHELL_PROMPT",
]
