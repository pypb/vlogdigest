from __future__ import annotations

import re
from typing import Any

import pytest

from vlogdigest.config import parse_config


class FakeVL:
    """Answers queries from a table of (regex, rows); records every query."""

    def __init__(self, table: list[tuple[str, list[dict[str, Any]]]]):
        self.table = [(re.compile(p), rows) for p, rows in table]
        self.queries: list[str] = []

    def query(self, q: str) -> list[dict[str, Any]]:
        self.queries.append(q)
        for rx, rows in self.table:
            if rx.search(q):
                return rows
        return []


@pytest.fixture
def make_config():
    def make(checks: list[dict[str, Any]], **extra: Any):
        raw = {"victorialogs": {"url": "http://vl:9428"}, "checks": checks, **extra}
        return parse_config(raw)

    return make
