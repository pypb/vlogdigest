# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""The ntfy, e-mail and script channels."""

from __future__ import annotations

import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, ClassVar, Protocol, Self

import pytest

from vlogdigest import notify
from vlogdigest.checks import CheckResult, Finding
from vlogdigest.config import ConfigError
from vlogdigest.report import Digest

if TYPE_CHECKING:
    import ssl
    from email.message import EmailMessage
    from pathlib import Path

    from conftest import MakeConfig

    from vlogdigest.config import JSON, EmailConfig


class MakeDigest(Protocol):
    """The ``make_digest`` fixture."""

    def __call__(self, notify_cfg: JSON, *, findings: bool = True) -> Digest:
        """Return a digest with this notify config, and one finding or none."""
        ...


@pytest.fixture
def make_digest(make_config: MakeConfig) -> MakeDigest:
    """Return a factory for digests from a critical volume check."""

    def make(notify_cfg: JSON, *, findings: bool = True) -> Digest:
        cfg = make_config(
            [{"name": "vol", "type": "volume", "by": ["hostname"], "severity": "critical"}],
            notify=notify_cfg,
        )
        res = CheckResult(cfg.checks[0])
        if findings:
            res.findings = [Finding("silent", {"hostname": "db1"}, 0, 120.0, 10.0)]
        return Digest(cfg, [res], datetime(2026, 1, 2, tzinfo=UTC))

    return make


def test_title(make_digest: MakeDigest) -> None:
    """The title counts findings and failed checks."""
    d = make_digest({})
    assert d.title() == "vlogdigest: 1 finding (high)"
    d.results[0].error = "boom"
    assert d.title("x") == "x: 1 finding (high), 1 check failed"
    assert make_digest({}, findings=False).title() == "vlogdigest: all quiet"


def test_ntfy(make_digest: MakeDigest) -> None:
    """The digest is published as JSON to the server root."""
    got: dict[str, JSON] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            got["path"] = self.path
            got["auth"] = self.headers["Authorization"]
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args: object) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/"
        d = make_digest({"ntfy": {"url": url, "topic": "t", "token": "tk"}})
        assert notify.dispatch(d.cfg.notify, d) == []
    finally:
        srv.shutdown()
    assert got["path"] == "/"
    assert got["auth"] == "Bearer tk"
    body = got["body"]
    assert isinstance(body, dict)
    assert body["topic"] == "t"
    assert body["priority"] == 4
    assert body["markdown"] is True
    assert body["title"] == "vlogdigest: 1 finding (high)"
    assert "`hostname=db1` silent" in str(body["message"])


def test_ntfy_unreachable(make_digest: MakeDigest) -> None:
    """An unreachable server is a notification error, not a crash."""
    d = make_digest({"ntfy": {"url": "http://127.0.0.1:9/", "topic": "t"}})
    [err] = notify.dispatch(d.cfg.notify, d)
    assert err.startswith("ntfy:")


class FakeSMTP:
    """Records what the e-mail channel does with an SMTP connection."""

    instances: ClassVar[list[FakeSMTP]] = []

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
    ) -> None:
        """Remember the connection details."""
        del timeout, context
        self.host, self.port = host, port
        self.calls: list[SMTPCall] = []
        self.sent: list[EmailMessage] = []
        FakeSMTP.instances.append(self)

    def __enter__(self) -> Self:
        """Open the fake connection."""
        return self

    def __exit__(self, *_exc: object) -> None:
        """Close the fake connection."""
        self.calls.append("quit")

    def starttls(self, context: ssl.SSLContext | None = None) -> None:
        """Record STARTTLS."""
        del context
        self.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        """Record the login."""
        self.calls.append(("login", user, password))

    def send_message(self, msg: EmailMessage) -> None:
        """Keep the message."""
        self.sent.append(msg)


type SMTPCall = str | tuple[str, str, str]


@pytest.mark.parametrize(
    "case",
    [
        ("starttls", "SMTP", 587, ["starttls", ("login", "u", "p"), "quit"]),
        ("ssl", "SMTP_SSL", 465, [("login", "u", "p"), "quit"]),
        ("none", "SMTP", 25, [("login", "u", "p"), "quit"]),
    ],
    ids=["starttls", "ssl", "none"],
)
def test_email(
    make_digest: MakeDigest,
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[str, str, int, list[SMTPCall]],
) -> None:
    """Each security mode connects, logs in and sends the full report."""
    security, cls, port, calls = case
    FakeSMTP.instances = []
    monkeypatch.setattr(notify.smtplib, cls, FakeSMTP)
    d = make_digest(
        {
            "email": {
                "host": "mail.example",
                "security": security,
                "from": "digest@example.com",
                "to": "me@example.com",
                "username": "u",
                "password": "p",
            },
        },
    )
    assert notify.dispatch(d.cfg.notify, d) == []
    [smtp] = FakeSMTP.instances
    assert (smtp.host, smtp.port, smtp.calls) == ("mail.example", port, calls)
    [msg] = smtp.sent
    assert msg["Subject"] == "vlogdigest: 1 finding (high)"
    assert msg["To"] == "me@example.com"
    assert msg["Importance"] == "high"
    plain, html = msg.get_body(("plain",)), msg.get_body(("html",))
    assert plain is not None
    assert "## vol (critical)" in plain.get_content()
    assert html is not None
    assert "vol <span" in html.get_content()


def test_email_config_errors(make_config: MakeConfig) -> None:
    """A missing sender or an unknown security mode is a config error."""
    with pytest.raises(ConfigError, match="from"):
        make_config(
            [{"name": "a", "type": "volume"}],
            notify={"email": {"host": "h", "to": ["a@b"]}},
        )
    with pytest.raises(ConfigError, match="security"):
        make_config(
            [{"name": "a", "type": "volume"}],
            notify={"email": {"host": "h", "to": "a@b", "from": "c@d", "security": "tls"}},
        )


def test_script(make_digest: MakeDigest, tmp_path: Path) -> None:
    """The script gets the digest on stdin and the summary in its environment."""
    out = tmp_path / "out.json"
    code = (
        "import json, os, sys; d = json.load(sys.stdin); "
        "d['env'] = {k: v for k, v in os.environ.items() if k.startswith(('VLOGDIGEST_', 'X_'))}; "
        f"open({str(out)!r}, 'w').write(json.dumps(d)); print('ok')"
    )
    d = make_digest({"script": {"command": [sys.executable, "-c", code], "env": {"X_A": 1}}})
    assert notify.dispatch(d.cfg.notify, d) == []
    got = json.loads(out.read_text())
    assert got["title"] == "vlogdigest: 1 finding (high)"
    assert got["level"] == "high"
    assert got["checks"][0]["findings"][0]["kind"] == "silent"
    assert "`hostname=db1` silent" in got["short"]
    assert got["markdown"].startswith("# vlogdigest")
    assert got["env"] == {
        "VLOGDIGEST_TITLE": got["title"],
        "VLOGDIGEST_LEVEL": "high",
        "VLOGDIGEST_FINDINGS": "1",
        "VLOGDIGEST_QUIET": "false",
        "X_A": "1",
    }


def test_script_string_command_and_failures(make_digest: MakeDigest) -> None:
    """Exit codes, missing commands and timeouts are notification errors."""
    d = make_digest({"script": f"{sys.executable} -c 'import sys; sys.exit(3)'"})
    assert d.cfg.notify.script is not None
    assert d.cfg.notify.script.command[-1] == "import sys; sys.exit(3)"
    [err] = notify.dispatch(d.cfg.notify, d)
    assert "exit code 3" in err
    d = make_digest({"script": {"command": ["/nonexistent/hook"]}})
    [err] = notify.dispatch(d.cfg.notify, d)
    assert err.startswith("script /nonexistent/hook:")
    d = make_digest(
        {
            "script": {
                "command": [sys.executable, "-c", "import time; time.sleep(5)"],
                "timeout": 0.2,
            },
        },
    )
    [err] = notify.dispatch(d.cfg.notify, d)
    assert "timed out" in err


def test_all_channels_run_despite_failures(
    make_digest: MakeDigest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failing channel does not keep the others from sending."""
    sent: list[str] = []

    def ntfy_down(*_args: object) -> None:
        msg = "ntfy: down"
        raise notify.NotifyError(msg)

    def fake_email(
        _cfg: EmailConfig, subject: str, _body: str, _level: str, _html: str | None
    ) -> None:
        sent.append(subject)

    monkeypatch.setattr(notify, "send_ntfy", ntfy_down)
    monkeypatch.setattr(notify, "send_email", fake_email)
    d = make_digest(
        {
            "ntfy": {"url": "http://x", "topic": "t"},
            "email": {"host": "h", "to": "a@b", "from": "c@d"},
        },
    )
    assert notify.dispatch(d.cfg.notify, d) == ["ntfy: down"]
    assert sent == ["vlogdigest: 1 finding (high)"]


def test_when_quiet(make_digest: MakeDigest, monkeypatch: pytest.MonkeyPatch) -> None:
    """'All quiet' is sent only with when_quiet on."""
    sent: list[str] = []

    def fake_email(
        _cfg: EmailConfig, subject: str, _body: str, _level: str, _html: str | None
    ) -> None:
        sent.append(subject)

    monkeypatch.setattr(notify, "send_email", fake_email)
    email: JSON = {"host": "h", "to": "a@b", "from": "c@d"}
    d = make_digest({"email": email, "when_quiet": False}, findings=False)
    assert notify.dispatch(d.cfg.notify, d) == []
    assert sent == []
    d = make_digest({"email": email}, findings=False)
    notify.dispatch(d.cfg.notify, d)
    assert sent == ["vlogdigest: all quiet"]
