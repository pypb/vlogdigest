"""TLS contexts for the HTTP and SMTP clients."""

from __future__ import annotations

import ssl


def ssl_context(ca_file: str = "", verify: bool = True) -> ssl.SSLContext:
    """The system trust store, plus ``ca_file`` (a PEM bundle) when given.

    The system store honours the usual SSL_CERT_FILE and SSL_CERT_DIR
    environment variables, so a private CA can also be added that way.
    """
    ctx = ssl.create_default_context()
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx
