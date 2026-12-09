"""Central TLS context construction and PQC group policy."""

import logging
import ssl
from typing import Optional


CLASSICAL_GROUPS = "P-256:P-384:P-521:X25519:X448"
HYBRID_GROUP_NAME = "X25519MLKEM768"
_startup_status_logged = set()


def validate_pqc_mode(pqc_mode: Optional[str]) -> str:
    mode = (pqc_mode or "auto").lower()
    return mode if mode in ("auto", "off") else "auto"


def apply_pqc_mode(context: ssl.SSLContext, pqc_mode: str) -> bool:
    """Apply an enforceable classical-only policy when Python ssl supports it."""
    mode = validate_pqc_mode(pqc_mode)
    if mode == "off" and hasattr(context, "set_groups"):
        candidates = (
            "?P-256:?P-384:?P-521:?X25519:?X448",
            CLASSICAL_GROUPS,
            "P-256:P-384:P-521:X25519",
            "P-256:X25519",
            "P-256",
            "X25519",
        )
        last_error = None
        for candidate in candidates:
            try:
                context.set_groups(candidate)
                setattr(context, "_dosev_applied_classical_groups", candidate)
                return True
            except (AttributeError, NotImplementedError, ssl.SSLError) as exc:
                last_error = exc
        if last_error is not None:
            raise RuntimeError(
                "pqc_mode=off could not apply a classical-only TLS group list"
            ) from last_error
        raise RuntimeError("pqc_mode=off could not apply a classical-only TLS group list")
    return False


def get_available_groups(context: ssl.SSLContext) -> Optional[list[str]]:
    """Return context groups, or None if this build cannot query them."""
    if not hasattr(context, "get_groups"):
        return None
    try:
        return list(context.get_groups())
    except (AttributeError, NotImplementedError, ssl.SSLError):
        return None


def get_negotiated_group(ssl_object: object) -> Optional[str]:
    """Return an established socket's negotiated group, or None if unavailable."""
    if not hasattr(ssl_object, "group"):
        return None
    try:
        return ssl_object.group()
    except (AttributeError, NotImplementedError, ssl.SSLError):
        return None


def can_set_groups() -> bool:
    return hasattr(ssl.SSLContext, "set_groups")


def create_client_context(pqc_mode: str = "auto", cafile: Optional[str] = None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cafile)
    apply_pqc_mode(context, pqc_mode)
    return context


def create_certifi_client_context(pqc_mode: str = "auto") -> ssl.SSLContext:
    try:
        import certifi
    except ImportError:
        return create_client_context(pqc_mode=pqc_mode)
    return create_client_context(pqc_mode=pqc_mode, cafile=certifi.where())


def create_server_context(cert_file: str, key_file: str, pqc_mode: str = "auto") -> ssl.SSLContext:
    if not cert_file or not key_file:
        raise ValueError("TLS listener requires both cert_file and key_file")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    apply_pqc_mode(context, pqc_mode)
    return context


def log_pqc_startup(logger: logging.Logger, pqc_mode: str) -> None:
    global _startup_status_logged
    mode = validate_pqc_mode(pqc_mode)
    can_control_ssl = hasattr(ssl.SSLContext, "set_groups")
    can_observe_ssl = hasattr(ssl.SSLSocket, "group")
    key = (mode, can_control_ssl, can_observe_ssl)
    if key in _startup_status_logged:
        return
    _startup_status_logged.add(key)
    if mode == "auto":
        groups = get_available_groups(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        if groups is not None:
            normalized_groups = {group.lower() for group in groups}
            if HYBRID_GROUP_NAME.lower() in normalized_groups:
                logger.info(
                    "pqc_mode=auto: X25519MLKEM768 is available in this Python ssl/OpenSSL build for DoT, "
                    "DoH/1.1, DoH/2 and DoH server listeners"
                )
            else:
                logger.warning(
                    "pqc_mode=auto: X25519MLKEM768 is not present in this Python ssl/OpenSSL group list"
                )
        else:
            if ssl.OPENSSL_VERSION_INFO >= (3, 5, 0, 0, 0):
                logger.info(
                    "pqc_mode=auto: hybrid offer verified on tested builds; "
                    "not verifiable at runtime from this Python version"
                )
            else:
                logger.warning(
                    "pqc_mode=auto: hybrid availability is not verifiable from Python ssl on this build "
                    "because SSLContext.get_groups() could not be queried"
                )
    elif can_control_ssl:
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            applied = apply_pqc_mode(probe, "off")
            if applied:
                applied_list = getattr(probe, "_dosev_applied_classical_groups", "classical list")
                logger.info(
                    "pqc_mode=off: Python ssl classical-only group list applied: %s",
                    applied_list,
                )
        except RuntimeError as exc:
            logger.warning("pqc_mode=off: %s", exc)
        logger.warning(
            "pqc_mode=off: aioquic transports (DoH/3 and DoQ) have no QuicConfiguration group control; "
            "classical-only is not enforced for them"
        )
    else:
        logger.warning(
            "pqc_mode=off: this Python ssl build cannot enforce classical-only groups "
            "(DoT, DoH/1.1, DoH/2 and DoH server)"
        )
        logger.warning(
            "pqc_mode=off: aioquic transports (DoH/3 and DoQ) have no verified group control; "
            "classical-only is not enforced"
        )
