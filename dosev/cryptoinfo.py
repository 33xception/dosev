"""Evidence-based cryptographic environment diagnostics."""

import socket
import ssl
import sys
import tempfile
import threading
import os
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Dict, Optional, Tuple


def get_openssl_version_info() -> Tuple[int, ...]:
    return ssl.OPENSSL_VERSION_INFO


def get_openssl_version_string() -> str:
    return ssl.OPENSSL_VERSION


def get_python_version() -> str:
    return sys.version


def get_package_versions() -> Dict[str, Optional[str]]:
    values: Dict[str, Optional[str]] = {}
    for name in ("aioquic", "httpx", "aiohttp", "cryptography", "dnspython", "uvloop"):
        try:
            values[name] = version(name)
        except PackageNotFoundError:
            values[name] = None
    return values


def can_observe_tls_group() -> Tuple[bool, str]:
    if not hasattr(ssl.SSLSocket, "group"):
        return False, "ssl.SSLSocket.group() is not present"
    return True, "ssl.SSLSocket.group() is present; availability depends on OpenSSL 3.2+"


def check_aioquic_pq_support() -> Tuple[bool, str]:
    try:
        from aioquic.tls import Group
        from cryptography.hazmat.backends.openssl.backend import backend
        member = getattr(Group, "X25519MLKEM768", None)
        if member is None:
            return False, "aioquic Group.X25519MLKEM768 is absent"
        try:
            mlkem_supported = backend.mlkem_supported()
        except Exception as exc:
            return False, f"cryptography backend mlkem_supported() raised {exc.__class__.__name__}: {exc}"
        if mlkem_supported:
            return True, "aioquic has ML-KEM groups: X25519MLKEM768; cryptography backend mlkem_supported() is true"
        return False, "aioquic has X25519MLKEM768 in its enum, but cryptography backend mlkem_supported() is false"
    except ImportError as exc:
        return False, f"aioquic or cryptography unavailable: {exc}"


def check_dnssec_mldsa44_support() -> Tuple[bool, str]:
    try:
        import dns
        from dns.dnssectypes import Algorithm
        import dns.dnssecalgs
        if not hasattr(Algorithm, "MLDSA44") or Algorithm.MLDSA44 != 18:
            return False, "Installed dnspython does not register MLDSA44 as algorithm 18"
        dns.dnssecalgs.get_algorithm_cls(Algorithm.MLDSA44)
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA44PrivateKey.generate()
        return True, "dnspython and cryptography provide ML-DSA-44 support"
    except ImportError as exc:
        return False, f"ML-DSA-44 dependency unavailable: {exc}"
    except Exception as exc:
        return False, f"ML-DSA-44 support check failed: {exc}"


def _ssl_hybrid_evidence() -> Tuple[str, str]:
    from .tls import get_available_groups
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    groups = get_available_groups(context)
    if groups is None:
        return "unknown", "Python ssl group availability is not verifiable on this build"
    normalized = {group.lower() for group in groups}
    if "x25519mlkem768" in normalized:
        return "hybrid available", "Python ssl get_groups() contains X25519MLKEM768; this is availability, not a sent or negotiated group"
    return "classical only", "Python ssl get_groups() does not contain X25519MLKEM768"


def get_transport_pq_status() -> Dict[str, str]:
    ssl_status, ssl_reason = _ssl_hybrid_evidence()
    aio_status, aio_reason = check_aioquic_pq_support()
    if ssl_status == "hybrid available":
        dot_status = "hybrid available"
    elif ssl_status == "classical only":
        dot_status = "classical only"
    else:
        dot_status = "unknown"
    if aio_status:
        quic_status = "hybrid expected (not observable here)"
    else:
        quic_status = "unknown"
    return {
        "DoT": dot_status,
        "DoH/1.1": dot_status,
        "DoH/2": dot_status,
        "DoH/3": quic_status,
        "DoQ": quic_status,
        "DoT server": dot_status,
        "DoH server": dot_status,
        "DoH/3 server": quic_status,
    }


def get_transport_evidence() -> Dict[str, str]:
    ssl_status, ssl_reason = _ssl_hybrid_evidence()
    aio_status, aio_reason = check_aioquic_pq_support()
    return {
        "Python ssl": ssl_reason,
        "aioquic": aio_reason,
    }


def ssl_loopback_self_test(pqc_mode: str = "auto") -> Tuple[Optional[str], str]:
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    from .tls import create_client_context, create_server_context
    with tempfile.TemporaryDirectory() as temp_dir:
        cert_path = os.path.join(temp_dir, "cert.pem")
        key_path = os.path.join(temp_dir, "key.pem")
        with open(cert_path, "wb") as cert_file:
            cert_file.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as key_file:
            key_file.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        try:
            server_ctx = create_server_context(cert_path, key_path, pqc_mode)
            client_ctx = create_client_context(pqc_mode)
        except RuntimeError as exc:
            return None, f"TLS configuration could not be applied: {exc}"
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

        listener = socket.socket()
        listener.settimeout(3)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        result: Dict[str, Optional[str]] = {}

        def server() -> None:
            connection = None
            try:
                connection, _ = listener.accept()
                with server_ctx.wrap_socket(connection, server_side=True) as tls:
                    tls.settimeout(3)
                    tls.recv(1)
            except (ssl.SSLError, socket.timeout, ConnectionResetError, OSError):
                pass
            finally:
                if connection is not None:
                    try:
                        connection.close()
                    except OSError:
                        pass
                listener.close()

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        client = None
        try:
            client = socket.create_connection(("127.0.0.1", port), timeout=3)
            with client_ctx.wrap_socket(client, server_hostname="127.0.0.1") as tls:
                from .tls import get_negotiated_group
                negotiated = get_negotiated_group(tls)
                if negotiated is not None:
                    result["group"] = negotiated
                tls.sendall(b"x")
        except (ssl.SSLError, socket.timeout, ConnectionResetError, OSError) as exc:
            result["error"] = str(exc)
        finally:
            if client is not None:
                try:
                    client.close()
                except OSError:
                    pass
            try:
                listener.close()
            except OSError:
                pass
        thread.join(timeout=3)
    group = result.get("group")
    if group:
        return group, f"loopback TLS handshake observed negotiated group with pqc_mode={pqc_mode}"
    if result.get("error"):
        return None, f"loopback TLS handshake failed: {result['error']}"
    return None, "loopback handshake completed but negotiated group is unobservable"


def aioquic_static_check() -> Tuple[Optional[str], str]:
    supported, reason = check_aioquic_pq_support()
    if supported:
        return None, "static aioquic check found X25519MLKEM768 support; negotiated group not verified for QUIC"
    return None, "static aioquic check found no verified X25519MLKEM768 support; negotiated group not verified for QUIC"


def get_crypto_info(self_test: bool = False, pqc_mode: str = "auto") -> Dict[str, Any]:
    from .tls import validate_pqc_mode
    pqc_mode = validate_pqc_mode(pqc_mode)
    info: Dict[str, Any] = {
        "python_version": get_python_version(),
        "openssl_version": get_openssl_version_string(),
        "openssl_version_info": get_openssl_version_info(),
        "openssl_35_or_higher": get_openssl_version_info() >= (3, 5, 0, 0, 0),
        "packages": get_package_versions(),
        "can_observe_tls_group": can_observe_tls_group(),
        "aioquic_pq_support": check_aioquic_pq_support(),
        "dnssec_mldsa44_support": check_dnssec_mldsa44_support(),
        "transport_status": get_transport_pq_status(),
        "transport_evidence": get_transport_evidence(),
    }
    if pqc_mode == "off":
        from .tls import can_set_groups, create_client_context, apply_pqc_mode
        if can_set_groups():
            client_ok = False
            server_ok = False
            try:
                create_client_context("off")
                client_ok = True
            except RuntimeError as exc:
                client_error = str(exc)
            try:
                server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                apply_pqc_mode(server_ctx, "off")
                server_ok = True
            except RuntimeError as exc:
                server_error = str(exc)
            evidence_parts = []
            if client_ok:
                evidence_parts.append("client TLS context accepted the classical-only configuration")
                for transport in ("DoT", "DoH/1.1", "DoH/2"):
                    info["transport_status"][transport] = "classical only"
            else:
                for transport in ("DoT", "DoH/1.1", "DoH/2"):
                    info["transport_status"][transport] = "unknown"
                evidence_parts.append(f"client TLS context failure: {client_error}")
            if server_ok:
                evidence_parts.append("server TLS context accepted the classical-only configuration")
                for transport in ("DoT server", "DoH server"):
                    info["transport_status"][transport] = "classical only"
            else:
                for transport in ("DoT server", "DoH server"):
                    info["transport_status"][transport] = "unknown"
                evidence_parts.append(f"server TLS context failure: {server_error}")
            info["ssl_off_evidence"] = "; ".join(evidence_parts)
        else:
            evidence = "pqc_mode=off is not enforceable on this build because SSLContext.set_groups is unavailable"
            for transport in ("DoT", "DoH/1.1", "DoH/2", "DoT server", "DoH server"):
                info["transport_status"][transport] = "unknown"
            info["ssl_off_evidence"] = evidence
    if self_test:
        info["ssl_loopback"] = ssl_loopback_self_test(pqc_mode)
        info["aioquic_static"] = aioquic_static_check()
        loopback_group, _ = info["ssl_loopback"]
        from .tls import can_set_groups
        if pqc_mode == "off":
            normalized = loopback_group.lower() if loopback_group else None
            classical_names = ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448")
            if loopback_group is not None and normalized in classical_names and can_set_groups():
                info["transport_status"]["DoT"] = "classical only"
                info["transport_status"]["DoT server"] = "classical only"
            elif can_set_groups():
                for transport in ("DoT", "DoT server"):
                    info["transport_status"][transport] = "unknown"
            else:
                for transport in ("DoT", "DoT server", "DoH/1.1", "DoH/2", "DoH server"):
                    info["transport_status"][transport] = "unknown"
            if can_set_groups():
                evidence = "pqc_mode=off restricts the configured TLS mode to classical groups (not observed unless self-test is run)"
                for transport in ("DoH/1.1", "DoH/2", "DoH server"):
                    info["transport_status"][transport] = "classical only"
                info["ssl_off_evidence"] = evidence
        elif loopback_group is not None and loopback_group.lower() == "x25519mlkem768":
            for transport in ("DoT", "DoT server"):
                info["transport_status"][transport] = "hybrid verified"
        elif loopback_group is not None:
            normalized = loopback_group.lower()
            if normalized in ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448"):
                # An observed classical negotiation does not prove the offered
                # group list was classical-only. Preserve the availability status.
                pass
    return info


def format_crypto_info(info: Optional[Dict[str, Any]] = None) -> str:
    if info is None:
        info = get_crypto_info()
    lines = [
        "Post-Quantum Readiness Diagnostics",
        "=" * 40,
        "",
        "Python/OpenSSL Environment:",
        f"  Python version: {info['python_version']}",
        f"  ssl.OPENSSL_VERSION: {info['openssl_version']}",
        f"  ssl.OPENSSL_VERSION_INFO: {info['openssl_version_info']}",
        f"  OpenSSL >= 3.5: {'YES' if info['openssl_35_or_higher'] else 'NO'}",
        "",
        "Package Versions:",
    ]
    for package, package_version in info["packages"].items():
        lines.append(f"  {package}: {package_version or 'N/A'}")
    lines.extend(["", "TLS Group Support:", f"  Observation API: {info['can_observe_tls_group'][1]}"])
    for package, evidence in info["transport_evidence"].items():
        lines.append(f"  {package}: {evidence}")
    lines.extend(["", "Transport PQ Status:", "  (hybrid verified | hybrid available | hybrid expected (not observable here) | classical only | unknown)"])
    for transport, status in info["transport_status"].items():
        lines.append(f"  {transport}: {status}")
    if "ssl_off_evidence" in info:
        lines.extend(["", "PQC Mode Evidence:", f"  {info['ssl_off_evidence']}"])
    if "ssl_loopback" in info:
        group, evidence = info["ssl_loopback"]
        lines.extend(["", "SSL Loopback Self-Test:", f"  Negotiated group: {group or 'unknown'}", f"  Evidence: {evidence}"])
    if "aioquic_static" in info:
        group, evidence = info["aioquic_static"]
        lines.extend(["", "aioquic Static Check:", f"  Negotiated group: not verified for QUIC", f"  Evidence: {evidence}"])
    supported, evidence = info["dnssec_mldsa44_support"]
    lines.extend(["", "DNSSEC PQ Support:", f"  ML-DSA-44: {'YES' if supported else 'NO'}", f"  Evidence: {evidence}"])
    return "\n".join(lines)
