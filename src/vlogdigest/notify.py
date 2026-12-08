# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Deliver the digest: ntfy, e-mail (SMTP) and/or a custom script."""

from __future__ import annotations

import json
import logging
import os
import smtplib
import subprocess
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from typing import TYPE_CHECKING

import httpx

from .report import render_html, render_markdown, render_short, to_json
from .tls import ssl_context

if TYPE_CHECKING:
    from .config import EmailConfig, NotifyConfig, NtfyConfig, ScriptConfig
    from .report import Digest

log = logging.getLogger(__name__)

# ntfy priorities: 1 min, 2 low, 3 default, 4 high, 5 urgent.
PRIORITY = {"ok": 2, "low": 3, "medium": 3, "high": 4}


class NotifyError(Exception):
    """A notification could not be delivered."""


def send_ntfy(
    cfg: NtfyConfig,
    title: str,
    message: str,
    level: str,
    transport: httpx.BaseTransport | None = None,
) -> None:
    """Publish the message to ntfy; ``transport`` is for tests."""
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
    headers = {}
    auth: httpx.Auth | None = None
    if cfg.token:
        headers["Authorization"] = f"Bearer {cfg.token}"
    elif cfg.username:
        auth = httpx.BasicAuth(cfg.username, cfg.password)
    verify = ssl_context(cfg.ca_file, verify=cfg.verify_tls)
    try:
        with httpx.Client(timeout=cfg.timeout, verify=verify, transport=transport) as client:
            # JSON publishing goes to the server root, with the topic in the body.
            resp = client.post(cfg.url.rstrip("/"), json=payload, headers=headers, auth=auth)
    except httpx.HTTPError as e:
        msg = f"ntfy: {e}"
        raise NotifyError(msg) from e
    if not resp.is_success:
        msg = f"ntfy: HTTP {resp.status_code}: {resp.text[:300]}"
        raise NotifyError(msg)
    log.info("sent to ntfy topic %s", cfg.topic)


def build_email(
    cfg: EmailConfig,
    subject: str,
    body: str,
    level: str,
    html: str | None = None,
) -> EmailMessage:
    """Return the digest e-mail, flagged important when the level is high.

    ``body`` is the plain-text part; with ``html`` the mail also gets an
    HTML part, which mail clients show instead.
    """
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.sender
    msg["To"] = ", ".join(cfg.to)
    msg["Date"] = formatdate(localtime=True)
    # The sender may have a display name: "vlogdigest <noreply@example.com>".
    domain = parseaddr(cfg.sender)[1].rpartition("@")[2]
    msg["Message-ID"] = make_msgid(domain=domain or None)
    if level == "high":
        msg["X-Priority"] = "2"
        msg["Importance"] = "high"
    msg.set_content(body)  # the Markdown report reads fine as plain text
    if html is not None:
        msg.add_alternative(html, subtype="html")
    return msg


def send_email(
    cfg: EmailConfig,
    subject: str,
    body: str,
    level: str,
    html: str | None = None,
) -> None:
    """Send the digest e-mail over SMTP."""
    msg = build_email(cfg, subject, body, level, html)
    ctx = ssl_context(cfg.ca_file, verify=cfg.verify_tls)
    try:
        if cfg.security == "ssl":
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(
                cfg.host,
                cfg.port,
                timeout=cfg.timeout,
                context=ctx,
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
        msg = f"email via {cfg.host}:{cfg.port}: {e}"
        raise NotifyError(msg) from e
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
        # Running the configured command is the point of this channel; it
        # comes from the config file, never from log data.
        proc = subprocess.run(  # noqa: S603
            cfg.command,
            input=json.dumps(data, ensure_ascii=False),
            capture_output=True,
            text=True,
            env=env,
            timeout=cfg.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        msg = f"script {name}: timed out after {cfg.timeout:g}s"
        raise NotifyError(msg) from e
    except OSError as e:
        msg = f"script {name}: {e}"
        raise NotifyError(msg) from e
    if proc.stdout.strip():
        log.info("script %s: %s", name, proc.stdout.strip()[-500:])
    if proc.returncode != 0:
        msg = f"script {name}: exit code {proc.returncode}: {proc.stderr.strip()[-300:]}"
        raise NotifyError(msg)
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
        sends.append(
            lambda: send_email(
                e,
                d.title(e.subject),
                render_markdown(d),
                d.level,
                render_html(d),
            ),
        )
    if cfg.script:
        s = cfg.script
        sends.append(lambda: run_script(s, d, d.title()))
    for send in sends:
        try:
            send()
        except NotifyError as err:
            # Expected failures (server down, bad credentials): no traceback.
            errors.append(str(err))
        except Exception as err:
            # One channel must not stop the others.
            log.exception("notification failed")
            errors.append(f"{type(err).__name__}: {err}")
    for err in errors:
        log.error("notification failed: %s", err)
    return errors
