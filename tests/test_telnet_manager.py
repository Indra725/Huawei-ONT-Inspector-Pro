"""Telnet transport tests against a controlled loopback server.

These tests exercise real sockets. No physical ONT hardware is involved, so
successful transport tests must not be read as hardware validation.
"""

from __future__ import annotations

import pytest

from app.security import ValidationError
from app.telnet_manager import (
    CommandResult,
    TelnetAuthError,
    TelnetClient,
    TelnetConfig,
    TelnetDecoder,
    TelnetError,
    TelnetTimeout,
    probe_tcp,
)
from tests.fake_telnet_server import FakeOntServer, closed_port, listening_port

IAC = 255
WONT = 252
DONT = 254
WILL = 251
DO = 253
SB = 250
SE = 240

USERNAME = "admin"
CREDENTIAL = "correct-horse"


def _client(port: int, loopback: str, *, timeout: float = 3.0, retries: int = 0) -> TelnetClient:
    return TelnetClient(TelnetConfig(host=loopback, port=port, timeout=timeout, max_retries=retries))


# ------------------------------------------------------------------- config
def test_config_validates_parameters() -> None:
    with pytest.raises(ValidationError):
        TelnetConfig(host="host;id")
    with pytest.raises(ValidationError):
        TelnetConfig(port=0)
    with pytest.raises(ValidationError):
        TelnetConfig(timeout=0.1)
    with pytest.raises(ValidationError):
        TelnetConfig(max_retries=9)


def test_config_is_immutable() -> None:
    config = TelnetConfig(host="ont.lan")
    with pytest.raises(Exception):
        config.host = "other"  # type: ignore[misc]


# ------------------------------------------------------------------ decoder
def test_decoder_passes_plain_data() -> None:
    data, replies = TelnetDecoder().feed(b"plain text")
    assert data == b"plain text"
    assert replies == []


def test_decoder_refuses_will_and_do_options() -> None:
    decoder = TelnetDecoder()
    data, replies = decoder.feed(bytes([IAC, WILL, 1]))
    assert data == b""
    assert replies == [bytes([IAC, WONT, 1])]

    data, replies = decoder.feed(bytes([IAC, DO, 24]))
    assert data == b""
    assert replies == [bytes([IAC, DONT, 24])]


def test_decoder_ignores_wont_and_dont() -> None:
    data, replies = TelnetDecoder().feed(bytes([IAC, WONT, 1]) + b"x")
    assert data == b"x"
    assert replies == []


def test_decoder_strips_subnegotiation() -> None:
    data, replies = TelnetDecoder().feed(bytes([IAC, SB, 24, 1, IAC, SE]) + b"after")
    assert data == b"after"
    assert replies == []


def test_decoder_unescapes_escaped_iac() -> None:
    data, _replies = TelnetDecoder().feed(bytes([255, 255]))
    assert data == bytes([255])


def test_decoder_handles_split_negotiation_across_chunks() -> None:
    decoder = TelnetDecoder()
    data, replies = decoder.feed(bytes([IAC]))
    assert (data, replies) == (b"", [])
    data, replies = decoder.feed(bytes([WILL, 1]))
    assert data == b""
    assert replies == [bytes([IAC, WONT, 1])]


# ------------------------------------------------------------------- connect
def test_connect_reaches_listening_peer(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            session = client.connect()
            assert session.connected is True
            assert session.host == loopback
            assert session.last_error == ""
        finally:
            client.close()


def test_connect_reports_refused_port(loopback: str) -> None:
    client = _client(closed_port(), loopback, timeout=1.0)
    with pytest.raises(TelnetError, match="cannot reach"):
        client.connect()
    assert client.session.connected is False
    assert client.session.last_error


# --------------------------------------------------------------------- login
def test_login_succeeds_and_reports_privilege(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            result = client.login(USERNAME, CREDENTIAL)
            assert result.authenticated is True
            assert result.prompt_kind == "linux-root"
            assert result.privilege == "privileged-shell"
            assert client.session.authenticated is True
            # The client refused the server's Telnet option negotiation.
            assert server.client_options, "client did not answer option negotiation"
            assert all(option[1] in (WONT, DONT) for option in server.client_options)
        finally:
            client.close()


def test_login_rejects_wrong_credential(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            with pytest.raises(TelnetAuthError):
                client.login(USERNAME, "wrong-credential")
            assert client.session.authenticated is False
        finally:
            client.close()


def test_login_rejects_unknown_username(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            with pytest.raises(TelnetAuthError):
                client.login("intruder", CREDENTIAL)
        finally:
            client.close()


def test_login_times_out_on_silent_peer(loopback: str) -> None:
    with FakeOntServer(silent=True) as server:
        client = _client(server.port, loopback, timeout=1.0)
        try:
            client.connect()
            with pytest.raises(TelnetTimeout):
                client.login(USERNAME, CREDENTIAL)
        finally:
            client.close()


def test_login_validates_credential_shape() -> None:
    client = TelnetClient(TelnetConfig())
    with pytest.raises(ValidationError):
        client.login("", CREDENTIAL)
    with pytest.raises(ValidationError):
        client.login(USERNAME, "")
    with pytest.raises(ValidationError):
        client.login(USERNAME + "\n", CREDENTIAL)
    with pytest.raises(ValidationError):
        client.login(USERNAME, CREDENTIAL + "\r")


# ------------------------------------------------------------------ commands
def test_execute_returns_sanitised_output(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            client.login(USERNAME, CREDENTIAL)
            result = client.execute("display version")
            assert isinstance(result, CommandResult)
            assert "ProductModel=HG8245H" in result.output
            assert "SoftwareVersion=V5R019C10S130" in result.output
            assert result.prompt_kind == "linux-root"
            assert result.truncated is False
            assert result.duration_s >= 0
            assert "WAP(Dopra Linux)" not in result.output
            assert client.session.history == ["display version"]
        finally:
            client.close()


def test_execute_blocks_command_injection_before_sending(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            client.login(USERNAME, CREDENTIAL)
            for payload in ("display version; reboot", "display version | sh", "display $(reboot)"):
                with pytest.raises(ValidationError):
                    client.execute(payload)
            assert not any(b"reboot" in line for line in server.received)
            assert not any(b"|" in line for line in server.received)
        finally:
            client.close()


def test_execute_requires_authentication(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            with pytest.raises(TelnetError, match="not authenticated"):
                client.execute("display version")
        finally:
            client.close()


def test_execute_many_tolerates_failure(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            client.login(USERNAME, CREDENTIAL)
            results = client.execute_many(["display version", "display unknown-thing"])
            assert len(results) == 2
            assert "HG8245H" in results[0].output
            assert "unknown command" in results[1].output
        finally:
            client.close()


def test_credential_is_not_retained_in_session_state(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        try:
            client.connect()
            client.login(USERNAME, CREDENTIAL)
            client.execute("display version")
            state = repr(client.session) + repr(client.__dict__)
            assert CREDENTIAL not in state
        finally:
            client.close()


def test_close_resets_session(loopback: str) -> None:
    with FakeOntServer() as server:
        client = _client(server.port, loopback)
        client.connect()
        client.login(USERNAME, CREDENTIAL)
        client.close()
        assert client.session.connected is False
        assert client.session.authenticated is False
        assert client.session.prompt == ""
        with pytest.raises(TelnetError):
            client.execute("display version")


# -------------------------------------------------------------------- probes
def test_probe_tcp_detects_listening_port(loopback: str) -> None:
    sock, port = listening_port()
    try:
        reachable, message = probe_tcp(loopback, port, timeout=1.0)
        assert reachable is True
        assert "reachable" in message
    finally:
        sock.close()


def test_probe_tcp_detects_closed_port(loopback: str) -> None:
    reachable, message = probe_tcp(loopback, closed_port(), timeout=1.0)
    assert reachable is False
    assert "unreachable" in message or "timed out" in message


def test_probe_tcp_rejects_invalid_target() -> None:
    reachable, message = probe_tcp("bad host;id", 23)
    assert reachable is False
    assert message.startswith("invalid target")
