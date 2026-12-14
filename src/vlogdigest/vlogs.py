# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Minimal VictoriaLogs client for the LogsQL query endpoint."""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, timedelta
from typing import TYPE_CHECKING, Any, Self

import httpx

from .durations import format_duration
from .tls import ssl_context

if TYPE_CHECKING:
    from datetime import datetime
    from types import TracebackType

    from .config import VictoriaLogsConfig

log = logging.getLogger(__name__)

# 5xx answers are retried; 4xx means a bad query or bad credentials.
SERVER_ERROR = 500


class VictoriaLogsError(Exception):
    """A query failed."""


def time_filter(window_s: int, offset_s: int = 0, *, end: datetime | None = None) -> str:
    """Return a ``_time`` filter for a window ending ``offset_s`` before ``end``.

    Without ``end`` the window is relative to now (``_time:1d offset 2d``);
    with it, an absolute half-open range (``_time:[start, stop)``) in UTC.
    """
    if end is None:
        f = f"_time:{format_duration(window_s)}"
        if offset_s:
            f += f" offset {format_duration(offset_s)}"
        return f
    stop = end.astimezone(UTC) - timedelta(seconds=offset_s)
    start = stop - timedelta(seconds=window_s)
    return f"_time:[{start:%Y-%m-%dT%H:%M:%SZ}, {stop:%Y-%m-%dT%H:%M:%SZ})"


def stats_query(  # noqa: PLR0913 (all but two are keyword-only)
    time_range: str,
    flt: str,
    *,
    by: list[str],
    pipes: str = "",
    limit: int = 0,
    extra: str = "",
    value: str = "count()",
) -> str:
    """Build ``<time_range> (<filter>) <pipes> | stats by (...) <value> n[, <extra>]``."""
    q = f"{time_range} ({flt.strip() or '*'})"
    if pipes:
        q += f" {pipes.strip()}"
    by_clause = f"by ({', '.join(by)}) " if by else ""
    q += f" | stats {by_clause}{value.strip()} n"
    if extra:
        q += f", {extra}"
    if limit:
        q += f" | sort by (n desc) | limit {limit}"
    return q


class VictoriaLogs:
    """Runs LogsQL queries; use as a context manager to close the connection."""

    def __init__(
        self,
        cfg: VictoriaLogsConfig,
        retries: int = 2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Set up the HTTP client; ``transport`` is for tests."""
        self.retries = retries
        auth: httpx.Auth | None = None
        headers = {"Accept": "application/json"}
        if cfg.bearer_token:
            headers["Authorization"] = f"Bearer {cfg.bearer_token}"
        elif cfg.username:
            auth = httpx.BasicAuth(cfg.username, cfg.password)
        self.client = httpx.Client(
            base_url=cfg.url.rstrip("/"),
            headers={**headers, **cfg.headers},
            auth=auth,
            timeout=cfg.timeout,
            verify=ssl_context(cfg.ca_file, verify=cfg.verify_tls),
            transport=transport,
        )

    def __enter__(self) -> Self:
        """Return the client itself."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the HTTP client."""
        self.close()

    def close(self) -> None:
        """Close the HTTP client."""
        self.client.close()

    def query(self, logsql: str) -> list[dict[str, Any]]:
        """Run a LogsQL query and return its rows."""
        log.debug("query: %s", logsql)
        attempt = 0
        while True:
            last = attempt >= self.retries
            try:
                resp = self.client.post("/select/logsql/query", data={"query": logsql})
            except httpx.TransportError as e:
                if last:
                    msg = f"{self.client.base_url}: {e}"
                    raise VictoriaLogsError(msg) from e
            else:
                if resp.is_success:
                    return [json.loads(line) for line in resp.text.splitlines() if line.strip()]
                if resp.status_code < SERVER_ERROR or last:
                    msg = f"HTTP {resp.status_code} for {logsql!r}: {resp.text[:500]}"
                    raise VictoriaLogsError(msg)
            time.sleep(2**attempt)
            attempt += 1
