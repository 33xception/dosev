import socket
import ssl
import struct
import threading

import pytest

from dosev.tls import (
    create_client_context,
    create_server_context,
    apply_pqc_mode,
    get_available_groups,
    get_negotiated_group,
    validate_pqc_mode,
)
from dosev.resolver import DNSResolver


def _parse_client_hello(data):
    pos = 0
    handshake = None
    while pos + 5 <= len(data):
        typ = data[pos]
        length = int.from_bytes(data[pos + 3:pos + 5], "big")
        payload = data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if typ == 22:
            handshake = payload
            break
    if not handshake or handshake[0] != 1:
        return None
    body = handshake[4:4 + int.from_bytes(handshake[1:4], "big")]
    pos = 34
    pos += 1 + body[pos]
    pos += 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 1 + body[pos]
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = pos + ext_len
    supported = []
    key_shares = []
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_length = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        value = body[pos:pos + ext_length]
        pos += ext_length
        if ext_type == 10:
            count = int.from_bytes(value[:2], "big")
            supported = [
                int.from_bytes(value[p:p + 2], "big")
                for p in range(2, count + 2, 2)
            ]
        if ext_type == 51:
            p = 2
            while p + 4 <= len(value):
                group = int.from_bytes(value[p:p + 2], "big")
                share_length = int.from_bytes(value[p + 2:p + 4], "big")
                p += 4
                p += share_length
                key_shares.append((group, share_length))
    return supported, key_shares


def _capture_client_hello(context):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    captured = []

    def accept_once():
        connection, _ = listener.accept()
        connection.settimeout(2)
        try:
            chunks = []
            total = 0
            while True:
                chunk = connection.recv(65535)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= 5:
                    record_length = int.from_bytes(b"".join(chunks)[3:5], "big")
                    if total >= 5 + record_length:
                        break
            if chunks:
                captured.append(b"".join(chunks))
        except (TimeoutError, ConnectionResetError, OSError):
            pass
        finally:
            connection.close()
            listener.close()

    thread = threading.Thread(target=accept_once)
    thread.start()
    connection = socket.create_connection(("127.0.0.1", port), timeout=2)
    tls = context.wrap_socket(connection, server_hostname="127.0.0.1", do_handshake_on_connect=False)
    try:
        tls.do_handshake()
    except (ssl.SSLError, ConnectionResetError, OSError):
        pass
    finally:
        tls.close()
    thread.join(timeout=3)
    return _parse_client_hello(captured[0]) if captured else None


@pytest.mark.skipif(
    not hasattr(ssl.SSLContext, "set_groups"),
    reason="SSLContext.set_groups is unavailable",
)
def test_off_removes_hybrid_from_client_hello():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    assert apply_pqc_mode(context, "off") is True
    parsed = _capture_client_hello(context)
    assert parsed is not None
    supported, key_shares = parsed
    assert 0x11EC not in supported
    assert all(group != 0x11EC for group, _ in key_shares)


@pytest.mark.skipif(
    ssl.OPENSSL_VERSION_INFO < (3, 5, 0, 0, 0),
    reason="OpenSSL >= 3.5 is required to test the X25519MLKEM768 default",
)
def test_auto_sends_hybrid_on_verified_openssl35_build():
    """Environment-specific OpenSSL 3.5 wire-default test; absence of 0x11EC is a failure."""
    context = create_client_context("auto")
    parsed = _capture_client_hello(context)
    assert parsed is not None
    supported, key_shares = parsed
    assert 0x11EC in supported
    assert (0x11EC, 1216) in key_shares


@pytest.mark.parametrize(
    ("group_name", "label"),
    [
        ("X25519MLKEM768", "hybrid"),
        ("SecP256r1MLKEM768", "hybrid"),
        ("SecP384r1MLKEM1024", "hybrid"),
        ("X25519", "classical"),
        ("x25519", "classical"),
        ("secp256r1", "classical"),
        ("secp384r1", "classical"),
        ("secp521r1", "classical"),
        ("SECP256R1", "classical"),
        ("SECP384R1", "classical"),
        ("SECP521R1", "classical"),
        ("X448", "classical"),
        ("x448", "classical"),
        ("MLKEM768", "other"),
    ],
)
def test_negotiated_group_metric_labels(group_name, label):
    resolver = DNSResolver(upstreams=[], metrics_enabled=True)
    labels = {}
    class CounterChild:
        def inc(self):
            labels["inc"] = True
    class Counter:
        def labels(self, **kwargs):
            labels.update(kwargs)
            return CounterChild()
    resolver._metrics = {"tls_negotiated_group": Counter()}
    class Writer:
        def get_extra_info(self, name):
            return FakeSslObject()
    class FakeSslObject:
        def group(self):
            return group_name
    resolver._record_tls_group(Writer(), "DoT")
    assert labels["transport"] == "DoT"
    assert labels["group"] == label


@pytest.mark.skipif(
    not hasattr(ssl.SSLContext, "set_groups") or not hasattr(ssl.SSLSocket, "group"),
    reason="SSLContext.set_groups and SSLSocket.group are required",
)
def test_real_loopback_classical_group_metric_label():
    from dosev.cryptoinfo import ssl_loopback_self_test
    group, evidence = ssl_loopback_self_test("off")
    if group is None:
        pytest.skip(f"Loopback negotiated group not observable: {evidence}")
    resolver = DNSResolver(upstreams=[], metrics_enabled=True)
    observed = {}
    class CounterChild:
        def inc(self):
            observed["inc"] = True
    class Counter:
        def labels(self, **kwargs):
            observed.update(kwargs)
            return CounterChild()
    resolver._metrics = {"tls_negotiated_group": Counter()}
    class FakeSslObject:
        def group(self):
            return group
    class Writer:
        def get_extra_info(self, name):
            return FakeSslObject()
    resolver._record_tls_group(Writer(), "DoT")
    assert observed["group"] == "classical"


def test_get_available_groups_handles_not_implemented():
    class Context:
        def get_groups(self):
            raise NotImplementedError("Getting implemented groups requires OpenSSL 3.5 or later.")
    assert get_available_groups(Context()) is None


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("AUTO", "auto"), ("Auto", "auto"), ("OFF", "off"), ("Off", "off"), ("invalid", "auto")],
)
def test_validate_pqc_mode_normalizes(mode, expected):
    assert validate_pqc_mode(mode) == expected


def test_get_negotiated_group_handles_not_implemented():
    class Socket:
        def group(self):
            raise NotImplementedError("Getting selected group requires OpenSSL 3.2 or later.")
    assert get_negotiated_group(Socket()) is None


def test_apply_pqc_mode_does_not_claim_get_groups_verification():
    class Context:
        def set_groups(self, groups):
            self.applied = groups
        def get_groups(self):
            raise AssertionError("get_groups must not be used to verify set_groups")
    context = Context()
    assert apply_pqc_mode(context, "off") is True
    assert context.applied == "?P-256:?P-384:?P-521:?X25519:?X448"


def test_apply_pqc_mode_falls_back_to_smaller_classical_list():
    attempts = []
    class Context:
        def set_groups(self, groups):
            attempts.append(groups)
            if len(attempts) < 4:
                raise ssl.SSLError("unrecognized group")
    context = Context()
    assert apply_pqc_mode(context, "off") is True
    assert attempts[-1] == "P-256:X25519"


def test_apply_pqc_mode_raises_if_no_classical_list_applies():
    class Context:
        def set_groups(self, groups):
            raise ssl.SSLError("unrecognized group")
    with pytest.raises(RuntimeError, match="could not apply a classical-only"):
        apply_pqc_mode(Context(), "off")
