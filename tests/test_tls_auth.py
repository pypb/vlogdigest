# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Ollama auth headers and private CAs."""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING

import pytest

from vlogdigest import llm
from vlogdigest.config import ConfigError, LLMConfig, NtfyConfig, parse_config
from vlogdigest.notify import NotifyError, send_ntfy

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from vlogdigest.config import JSON


def test_llm_auth_headers() -> None:
    """api_key, basic auth and explicit headers, in that order of precedence."""
    assert llm.request_headers(LLMConfig(api_key="k"))["authorization"] == "Bearer k"
    basic = llm.request_headers(LLMConfig(username="u", password="p"))
    assert basic["authorization"] == "Basic dTpw"
    custom = llm.request_headers(LLMConfig(api_key="k", headers={"Authorization": "X"}))
    assert custom["authorization"] == "X"  # explicit headers win
    assert "authorization" not in llm.request_headers(LLMConfig())
    with pytest.raises(ConfigError, match="either"):
        LLMConfig(api_key="k", username="u")


def test_missing_ca_file() -> None:
    """A CA file that does not exist is a config error."""
    with pytest.raises(ConfigError, match=r"llm\.ca_file"):
        parse_config(
            {
                "victorialogs": {"url": "x"},
                "checks": [{"name": "a", "type": "volume"}],
                "llm": {"ca_file": "/nonexistent/ca.pem"},
            }
        )


@pytest.fixture(scope="module")
def private_ca(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Create a throwaway CA and a localhost certificate signed by it."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl not installed")
    d = tmp_path_factory.mktemp("pki")

    def run(*args: str) -> None:
        # Fixed arguments to the openssl found above.
        subprocess.run([openssl, *args], cwd=d, check=True, capture_output=True)  # noqa: S603

    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=Test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    run(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        "srv.key",
        "-out",
        "srv.csr",
    )
    (d / "ext.cnf").write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid\n"
    )
    run(
        "x509",
        "-req",
        "-in",
        "srv.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "ext.cnf",
        "-out",
        "srv.pem",
    )
    return d


@pytest.fixture
def https_server(private_ca: Path) -> Iterator[tuple[str, dict[str, JSON]]]:
    """Serve HTTPS with the private CA's certificate; yield its URL and requests."""
    got: dict[str, JSON] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args: object) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(private_ca / "srv.pem", private_ca / "srv.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://localhost:{srv.server_port}/", got
    srv.shutdown()


def test_custom_ca(https_server: tuple[str, dict[str, JSON]], private_ca: Path) -> None:
    """The private CA is rejected by default and trusted with ca_file."""
    url, got = https_server
    with pytest.raises(NotifyError, match="CERTIFICATE_VERIFY_FAILED"):
        send_ntfy(NtfyConfig(url=url, topic="t"), "title", "msg", "low")
    send_ntfy(
        NtfyConfig(url=url, topic="t", ca_file=str(private_ca / "ca.pem")), "title", "msg", "low"
    )
    assert got["body"]["topic"] == "t"
    got.clear()
    send_ntfy(NtfyConfig(url=url, topic="t2", verify_tls=False), "title", "msg", "low")
    assert got["body"]["topic"] == "t2"
