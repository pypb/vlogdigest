# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Config parsing and validation."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from vlogdigest.config import ConfigError, parse_config

if TYPE_CHECKING:
    from vlogdigest.config import JSON

BASE: dict[str, JSON] = {
    "victorialogs": {"url": "http://vl"},
    "checks": [{"name": "a", "type": "volume"}],
}


def test_defaults() -> None:
    """A minimal config gets the documented defaults."""
    cfg = parse_config(BASE)
    assert cfg.window_s == 86400
    assert cfg.baseline_periods == 7
    assert not cfg.llm.enabled
    assert cfg.notify.ntfy is None


def test_env_expansion(monkeypatch: pytest.MonkeyPatch) -> None:
    """${NAME} and ${NAME:-default} are expanded."""
    monkeypatch.setenv("VL_PASS", "from-env")
    cfg = parse_config(
        {
            **BASE,
            "victorialogs": {
                "url": "http://vl",
                "password": "${VL_PASS}",
                "username": "${VL_USER:-reader}",
            },
        },
    )
    assert cfg.victorialogs.password == "from-env"
    assert cfg.victorialogs.username == "reader"


def test_missing_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unset variable without default is an error naming the variable."""
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(ConfigError, match="NOPE"):
        parse_config({**BASE, "victorialogs": {"url": "${NOPE}"}})


@pytest.mark.parametrize(
    ("check", "msg"),
    [
        ({"name": "a", "type": "bogus"}, "type"),
        ({"name": "a", "type": "volume", "severity": "loud"}, "severity"),
        ({"name": "a", "type": "volume", "pipes": "extract x"}, "pipes"),
        ({"name": "a", "type": "volume", "by": ["n"]}, "cannot be by"),
        ({"name": "a", "type": "volume", "normalize_fields": ["unit"]}, "normalize_fields"),
        ({"name": "a", "type": "volume", "ignore": ["("]}, "regex"),
        ({"name": "a", "type": "volume", "colour": "red"}, "unknown"),
    ],
)
def test_bad_checks(check: JSON, msg: str) -> None:
    """Invalid checks are rejected with a message about the problem."""
    with pytest.raises(ConfigError, match=msg):
        parse_config({**BASE, "checks": [check]})


def test_duplicate_names() -> None:
    """Check names must be unique."""
    with pytest.raises(ConfigError, match="duplicate"):
        parse_config({**BASE, "checks": [{"name": "a", "type": "volume"}] * 2})


def test_window_longer_than_period() -> None:
    """The window must fit in one baseline period."""
    with pytest.raises(ConfigError, match="window"):
        parse_config({**BASE, "window": "2d"})


def test_llm_needs_model() -> None:
    """An enabled LLM needs a model."""
    with pytest.raises(ConfigError, match="model"):
        parse_config({**BASE, "llm": {"enabled": True}})


def test_ntfy() -> None:
    """The ntfy channel is parsed; when_quiet defaults to on."""
    cfg = parse_config({**BASE, "notify": {"ntfy": {"url": "https://n", "topic": "t"}}})
    assert cfg.notify.ntfy is not None
    assert cfg.notify.ntfy.topic == "t"
    assert cfg.notify.when_quiet


@pytest.mark.parametrize(
    ("check", "msg"),
    [
        ({"type": "threshold", "value": "count_uniq(port) | delete n"}, "stats function"),
        ({"type": "threshold", "value": "port"}, "stats function"),
        ({"type": "volume", "value": "count_uniq(port)"}, "only for threshold and summary"),
        ({"type": "patterns", "value": "count_uniq(port)"}, "only for threshold and summary"),
    ],
)
def test_bad_value(check: dict[str, str], msg: str) -> None:
    """A value must be a stats function, on a check type that supports it."""
    cfg = {"victorialogs": {"url": "http://vl:9428"}, "checks": [{"name": "c", **check}]}
    with pytest.raises(ConfigError, match=msg):
        parse_config(cfg)
