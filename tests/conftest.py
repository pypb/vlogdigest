# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures: a fake VictoriaLogs and a config factory."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Protocol, Self

import pytest

from vlogdigest.config import parse_config

if TYPE_CHECKING:
    from vlogdigest.config import JSON, Config


class FakeVL:
    """Answers queries from a table of (regex, rows); records every query."""

    def __init__(self, table: list[tuple[str, list[dict[str, Any]]]]) -> None:
        """Answer a query with the rows of the first regex that matches it."""
        self.table = [(re.compile(p), rows) for p, rows in table]
        self.queries: list[str] = []

    def __enter__(self) -> Self:
        """Act like the real client's context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Nothing to close."""

    def query(self, q: str) -> list[dict[str, Any]]:
        """Record the query and return the matching rows, or none."""
        self.queries.append(q)
        for rx, rows in self.table:
            if rx.search(q):
                return rows
        return []


class MakeConfig(Protocol):
    """The ``make_config`` fixture: a config from checks and top-level keys."""

    def __call__(self, checks: JSON, **extra: JSON) -> Config:
        """Return the parsed config."""
        ...


@pytest.fixture
def make_config() -> MakeConfig:
    """Return a factory for configs with a dummy VictoriaLogs URL."""

    def make(checks: JSON, **extra: JSON) -> Config:
        return parse_config({"victorialogs": {"url": "http://vl:9428"}, "checks": checks, **extra})

    return make
