"""TLS helpers for authenticated, encrypted peer and client connections."""

from __future__ import annotations

import contextlib
import ssl
from pathlib import Path

MINIMUM_TLS_VERSION = ssl.TLSVersion.TLSv1_2


def _validate_existing_file(path: str | Path, label: str) -> str:
    candidate = Path(path)
    if not candidate.is_file():
        raise ValueError(f"{label} does not exist or is not a file: {candidate}")
    return str(candidate)


def create_server_ssl_context(
    certfile: str | Path,
    keyfile: str | Path,
    *,
    ca_file: str | Path | None = None,
    require_client_cert: bool = False,
) -> ssl.SSLContext:
    """Create a hardened server-side TLS context."""
    cert = _validate_existing_file(certfile, "TLS certificate")
    key = _validate_existing_file(keyfile, "TLS private key")
    if require_client_cert and ca_file is None:
        raise ValueError("require_client_cert needs a CA file for client verification")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MINIMUM_TLS_VERSION
    context.options |= ssl.OP_NO_COMPRESSION
    with contextlib.suppress(AttributeError, ValueError):
        context.set_ciphers("HIGH:!aNULL:!eNULL:!MD5:!3DES:!RC4:!DES")
    if ca_file is not None:
        context.load_verify_locations(cafile=_validate_existing_file(ca_file, "TLS CA file"))
    context.verify_mode = ssl.CERT_REQUIRED if require_client_cert else ssl.CERT_NONE
    context.load_cert_chain(certfile=cert, keyfile=key)
    return context


def create_client_ssl_context(
    *,
    ca_file: str | Path | None = None,
    certfile: str | Path | None = None,
    keyfile: str | Path | None = None,
) -> ssl.SSLContext:
    """Create a client TLS context with peer verification enabled."""
    if (certfile is None) != (keyfile is None):
        raise ValueError("Both certfile and keyfile are required for client authentication")
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=_validate_existing_file(ca_file, "TLS CA file") if ca_file is not None else None,
    )
    context.minimum_version = MINIMUM_TLS_VERSION
    with contextlib.suppress(AttributeError, ValueError):
        context.set_ciphers("HIGH:!aNULL:!eNULL:!MD5:!3DES:!RC4:!DES")
    if certfile is not None and keyfile is not None:
        context.load_cert_chain(
            certfile=_validate_existing_file(certfile, "TLS client certificate"),
            keyfile=_validate_existing_file(keyfile, "TLS client key"),
        )
    return context


def wrap_client_socket(context: ssl.SSLContext, sock, hostname: str):
    """Wrap a connected client socket and enforce certificate hostname checking."""
    return context.wrap_socket(sock, server_hostname=hostname)
