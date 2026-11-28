import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vlogdigest import notify
from vlogdigest.checks import CheckResult, Finding
from vlogdigest.config import ConfigError
from vlogdigest.report import Digest


@pytest.fixture
def make_digest(make_config):
    def make(notify_cfg, findings=True):
        cfg = make_config(
            [{"name": "vol", "type": "volume", "by": ["hostname"], "severity": "critical"}],
            notify=notify_cfg,
        )
        res = CheckResult(cfg.checks[0])
        if findings:
            res.findings = [Finding("silent", {"hostname": "db1"}, 0, 120.0, 10.0)]
        return Digest(cfg, [res], datetime(2026, 1, 2, tzinfo=UTC))

    return make


def test_title(make_digest):
    d = make_digest({})
    assert d.title() == "vlogdigest: 1 finding (high)"
    d.results[0].error = "boom"
    assert d.title("x") == "x: 1 finding (high), 1 check failed"
    assert make_digest({}, findings=False).title() == "vlogdigest: all quiet"


def test_ntfy(make_digest):
    got = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got["path"] = self.path
            got["auth"] = self.headers["Authorization"]
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/"
        d = make_digest({"ntfy": {"url": url, "topic": "t", "token": "tk"}})
        assert notify.dispatch(d.cfg.notify, d) == []
    finally:
        srv.shutdown()
    assert got["path"] == "/" and got["auth"] == "Bearer tk"
    body = got["body"]
    assert body["topic"] == "t" and body["priority"] == 4 and body["markdown"] is True
    assert body["title"] == "vlogdigest: 1 finding (high)"
    assert "`hostname=db1` silent" in body["message"]


def test_ntfy_unreachable(make_digest):
    d = make_digest({"ntfy": {"url": "http://127.0.0.1:9/", "topic": "t"}})
    [err] = notify.dispatch(d.cfg.notify, d)
    assert err.startswith("ntfy:")


class FakeSMTP:
    instances: list["FakeSMTP"] = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.calls, self.sent = host, port, [], []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.calls.append("quit")

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, msg):
        self.sent.append(msg)


@pytest.mark.parametrize(
    "security,cls,port,calls",
    [
        ("starttls", "SMTP", 587, ["starttls", ("login", "u", "p"), "quit"]),
        ("ssl", "SMTP_SSL", 465, [("login", "u", "p"), "quit"]),
        ("none", "SMTP", 25, [("login", "u", "p"), "quit"]),
    ],
)
def test_email(make_digest, monkeypatch, security, cls, port, calls):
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
            }
        }
    )
    assert notify.dispatch(d.cfg.notify, d) == []
    [smtp] = FakeSMTP.instances
    assert (smtp.host, smtp.port, smtp.calls) == ("mail.example", port, calls)
    [msg] = smtp.sent
    assert msg["Subject"] == "vlogdigest: 1 finding (high)"
    assert msg["To"] == "me@example.com" and msg["Importance"] == "high"
    assert "## vol (critical)" in msg.get_content()


def test_email_config_errors(make_config):
    with pytest.raises(ConfigError, match="from"):
        make_config(
            [{"name": "a", "type": "volume"}], notify={"email": {"host": "h", "to": ["a@b"]}}
        )
    with pytest.raises(ConfigError, match="security"):
        make_config(
            [{"name": "a", "type": "volume"}],
            notify={"email": {"host": "h", "to": "a@b", "from": "c@d", "security": "tls"}},
        )


def test_script(make_digest, tmp_path):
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
    assert got["level"] == "high" and got["checks"][0]["findings"][0]["kind"] == "silent"
    assert "`hostname=db1` silent" in got["short"] and got["markdown"].startswith("# vlogdigest")
    assert got["env"] == {
        "VLOGDIGEST_TITLE": got["title"],
        "VLOGDIGEST_LEVEL": "high",
        "VLOGDIGEST_FINDINGS": "1",
        "VLOGDIGEST_QUIET": "false",
        "X_A": "1",
    }


def test_script_string_command_and_failures(make_digest):
    d = make_digest({"script": f"{sys.executable} -c 'import sys; sys.exit(3)'"})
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
            }
        }
    )
    [err] = notify.dispatch(d.cfg.notify, d)
    assert "timed out" in err


def test_all_channels_run_despite_failures(make_digest, monkeypatch):
    sent = []
    monkeypatch.setattr(
        notify, "send_ntfy", lambda *a: (_ for _ in ()).throw(notify.NotifyError("ntfy: down"))
    )
    monkeypatch.setattr(notify, "send_email", lambda cfg, subj, body, lvl: sent.append(subj))
    d = make_digest(
        {
            "ntfy": {"url": "http://x", "topic": "t"},
            "email": {"host": "h", "to": "a@b", "from": "c@d"},
        }
    )
    assert notify.dispatch(d.cfg.notify, d) == ["ntfy: down"]
    assert sent == ["vlogdigest: 1 finding (high)"]


def test_when_quiet(make_digest, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send_email", lambda cfg, subj, body, lvl: sent.append(subj))
    email = {"host": "h", "to": "a@b", "from": "c@d"}
    d = make_digest({"email": email, "when_quiet": False}, findings=False)
    assert notify.dispatch(d.cfg.notify, d) == [] and sent == []
    d = make_digest({"email": email}, findings=False)
    notify.dispatch(d.cfg.notify, d)
    assert sent == ["vlogdigest: all quiet"]
