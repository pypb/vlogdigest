import json
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vlogdigest import llm
from vlogdigest.config import ConfigError, LLMConfig, NtfyConfig, parse_config
from vlogdigest.notify import NotifyError, send_ntfy


def test_llm_auth_headers():
    assert llm.request_headers(LLMConfig(api_key="k"))["Authorization"] == "Bearer k"
    basic = llm.request_headers(LLMConfig(username="u", password="p"))
    assert basic["Authorization"] == "Basic dTpw"
    custom = llm.request_headers(LLMConfig(api_key="k", headers={"Authorization": "X"}))
    assert custom["Authorization"] == "X"  # explicit headers win
    assert "Authorization" not in llm.request_headers(LLMConfig())
    with pytest.raises(ConfigError, match="either"):
        LLMConfig(api_key="k", username="u")


def test_missing_ca_file():
    with pytest.raises(ConfigError, match="llm.ca_file"):
        parse_config(
            {
                "victorialogs": {"url": "x"},
                "checks": [{"name": "a", "type": "volume"}],
                "llm": {"ca_file": "/nonexistent/ca.pem"},
            }
        )


@pytest.fixture(scope="module")
def private_ca(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    d = tmp_path_factory.mktemp("pki")

    def run(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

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
def https_server(private_ca):
    got = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(private_ca / "srv.pem", private_ca / "srv.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://localhost:{srv.server_port}/", got
    srv.shutdown()


def test_custom_ca(https_server, private_ca):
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
