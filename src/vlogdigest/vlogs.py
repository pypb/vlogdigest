"""Minimal VictoriaLogs client for the LogsQL query endpoint."""

from __future__ import annotations

import base64
import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import VictoriaLogsConfig
from .durations import format_duration
from .tls import ssl_context

log = logging.getLogger(__name__)


class VictoriaLogsError(Exception):
    pass


def time_filter(window_s: int, offset_s: int = 0) -> str:
    f = f"_time:{format_duration(window_s)}"
    if offset_s:
        f += f" offset {format_duration(offset_s)}"
    return f


def stats_query(
    window_s: int,
    offset_s: int,
    flt: str,
    by: list[str],
    pipes: str = "",
    limit: int = 0,
) -> str:
    """Build ``<time> (<filter>) <pipes> | stats by (...) count() n``."""
    q = f"{time_filter(window_s, offset_s)} ({flt.strip() or '*'})"
    if pipes:
        q += f" {pipes.strip()}"
    by_clause = f"by ({', '.join(by)}) " if by else ""
    q += f" | stats {by_clause}count() n"
    if limit:
        q += f" | sort by (n desc) | limit {limit}"
    return q


class VictoriaLogs:
    def __init__(self, cfg: VictoriaLogsConfig, retries: int = 2):
        self.cfg = cfg
        self.retries = retries
        self.endpoint = cfg.url.rstrip("/") + "/select/logsql/query"
        self.headers = {"Accept": "application/json", **cfg.headers}
        if cfg.bearer_token:
            self.headers["Authorization"] = f"Bearer {cfg.bearer_token}"
        elif cfg.username:
            cred = f"{cfg.username}:{cfg.password}".encode()
            self.headers["Authorization"] = "Basic " + base64.b64encode(cred).decode()
        self.ssl_ctx = ssl_context(cfg.ca_file, cfg.verify_tls)

    def query(self, logsql: str) -> list[dict[str, Any]]:
        """Run a LogsQL query and return its rows."""
        body = urllib.parse.urlencode({"query": logsql}).encode()
        log.debug("query: %s", logsql)
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.endpoint, data=body, headers=self.headers)
            try:
                with urllib.request.urlopen(
                    req, timeout=self.cfg.timeout, context=self.ssl_ctx
                ) as resp:
                    text = resp.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                # 4xx is a bad query or bad credentials; retrying won't help.
                if e.code < 500 or attempt == self.retries:
                    raise VictoriaLogsError(f"HTTP {e.code} for {logsql!r}: {detail}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt == self.retries:
                    raise VictoriaLogsError(f"{self.endpoint}: {e}") from e
            time.sleep(2**attempt)
        return [json.loads(line) for line in text.splitlines() if line.strip()]
