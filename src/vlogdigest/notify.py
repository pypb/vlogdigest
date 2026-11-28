"""Deliver the digest: ntfy, e-mail (SMTP) and/or a custom script."""

from __future__ import annotations

import base64
import json
import logging
import os
import smtplib
import subprocess
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .config import EmailConfig, NotifyConfig, NtfyConfig, ScriptConfig
from .report import Digest, render_markdown, render_short, to_json
from .tls import ssl_context

log = logging.getLogger(__name__)

# ntfy priorities: 1 min, 2 low, 3 default, 4 high, 5 urgent.
PRIORITY = {"ok": 2, "low": 3, "medium": 3, "high": 4}


class NotifyError(Exception):
    pass


def send_ntfy(cfg: NtfyConfig, title: str, message: str, level: str, timeout: float = 30) -> None:
    payload = {
        "topic": cfg.topic,
        "title": title,
        "message": message,
        "priority": PRIORITY.get(level, 3),
        "tags": cfg.tags + (["white_check_mark"] if level == "ok" else []),
        "markdown": True,
    }
    if cfg.click:
        payload["click"] = cfg.click
    headers = {"Content-Type": "application/json"}
    if cfg.token:
        headers["Authorization"] = f"Bearer {cfg.token}"
    elif cfg.username:
        cred = base64.b64encode(f"{cfg.username}:{cfg.password}".encode()).decode()
        headers["Authorization"] = f"Basic {cred}"
    # JSON publishing goes to the server root, with the topic in the body.
    req = urllib.request.Request(
        cfg.url.rstrip("/"), data=json.dumps(payload).encode(), headers=headers
    )
    ctx = ssl_context(cfg.ca_file, cfg.verify_tls)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            resp.read()
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise NotifyError(f"ntfy: HTTP {e.code}: {detail}") from e
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise NotifyError(f"ntfy: {e}") from e
    log.info("sent to ntfy topic %s", cfg.topic)


def build_email(cfg: EmailConfig, subject: str, body: str, level: str) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.sender
    msg["To"] = ", ".join(cfg.to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=cfg.sender.rpartition("@")[2] or None)
    if level == "high":
        msg["X-Priority"] = "2"
        msg["Importance"] = "high"
    msg.set_content(body)  # the Markdown report reads fine as plain text
    return msg


def send_email(cfg: EmailConfig, subject: str, body: str, level: str) -> None:
    msg = build_email(cfg, subject, body, level)
    ctx = ssl_context(cfg.ca_file, cfg.verify_tls)
    try:
        if cfg.security == "ssl":
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(
                cfg.host, cfg.port, timeout=cfg.timeout, context=ctx
            )
        else:
            smtp = smtplib.SMTP(cfg.host, cfg.port, timeout=cfg.timeout)
        with smtp:
            if cfg.security == "starttls":
                smtp.starttls(context=ctx)
            if cfg.username:
                smtp.login(cfg.username, cfg.password)
            smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:
        raise NotifyError(f"email via {cfg.host}:{cfg.port}: {e}") from e
    log.info("sent e-mail to %s", ", ".join(cfg.to))


def run_script(cfg: ScriptConfig, d: Digest, title: str) -> None:
    """Run the command with the digest as JSON on stdin.

    The JSON is the same as output.json, plus ``title``, ``short`` (the
    notification text) and ``markdown`` (the full report).
    """
    data = {**to_json(d), "title": title, "short": render_short(d), "markdown": render_markdown(d)}
    env = {
        **os.environ,
        **cfg.env,
        "VLOGDIGEST_TITLE": title,
        "VLOGDIGEST_LEVEL": d.level,
        "VLOGDIGEST_FINDINGS": str(d.finding_count),
        "VLOGDIGEST_QUIET": "true" if d.quiet else "false",
    }
    name = cfg.command[0]
    try:
        proc = subprocess.run(
            cfg.command,
            input=json.dumps(data, ensure_ascii=False),
            capture_output=True,
            text=True,
            env=env,
            timeout=cfg.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise NotifyError(f"script {name}: timed out after {cfg.timeout:g}s") from e
    except OSError as e:
        raise NotifyError(f"script {name}: {e}") from e
    if proc.stdout.strip():
        log.info("script %s: %s", name, proc.stdout.strip()[-500:])
    if proc.returncode != 0:
        raise NotifyError(
            f"script {name}: exit code {proc.returncode}: {proc.stderr.strip()[-300:]}"
        )
    log.info("ran script %s", name)


def dispatch(cfg: NotifyConfig, d: Digest) -> list[str]:
    """Send the digest through every configured channel; return the errors."""
    if d.quiet and not cfg.when_quiet:
        log.info("all quiet and when_quiet is off: not notifying")
        return []
    errors = []
    sends = []
    if cfg.ntfy:
        n = cfg.ntfy
        sends.append(lambda: send_ntfy(n, d.title(n.title), render_short(d), d.level))
    if cfg.email:
        e = cfg.email
        sends.append(lambda: send_email(e, d.title(e.subject), render_markdown(d), d.level))
    if cfg.script:
        s = cfg.script
        sends.append(lambda: run_script(s, d, d.title()))
    for send in sends:
        try:
            send()
        except NotifyError as err:
            log.error("%s", err)
            errors.append(str(err))
        except Exception as err:  # noqa: BLE001 - one channel must not stop the others
            log.exception("notification failed")
            errors.append(f"{type(err).__name__}: {err}")
    return errors
