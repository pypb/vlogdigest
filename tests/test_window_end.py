# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Windows that end at midnight instead of now."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

import pytest
from conftest import FakeVL

from vlogdigest.checks import Runner
from vlogdigest.config import ConfigError, EmailConfig
from vlogdigest.notify import build_email
from vlogdigest.vlogs import time_filter

if TYPE_CHECKING:
    from conftest import MakeConfig

STOCKHOLM = ZoneInfo("Europe/Stockholm")


def test_time_filter_absolute() -> None:
    """With an end, the filter is an absolute half-open range in UTC."""
    end = datetime(2026, 11, 28, tzinfo=STOCKHOLM)
    assert time_filter(86400, end=end) == "_time:[2026-11-26T23:00:00Z, 2026-11-27T23:00:00Z)"
    assert time_filter(86400, 86400, end=end) == (
        "_time:[2026-11-25T23:00:00Z, 2026-11-26T23:00:00Z)"
    )


@pytest.mark.parametrize(
    ("now", "end"),
    [
        # Just after midnight in winter (UTC+1) and in summer (UTC+2).
        (datetime(2026, 11, 27, 23, 20, tzinfo=UTC), "2026-11-28T00:00:00+01:00"),
        (datetime(2026, 7, 14, 22, 15, tzinfo=UTC), "2026-07-15T00:00:00+02:00"),
        # Late in the day: still the midnight that started it.
        (datetime(2026, 11, 28, 22, 59, tzinfo=UTC), "2026-11-28T00:00:00+01:00"),
    ],
)
def test_window_end_at_midnight(make_config: MakeConfig, now: datetime, end: str) -> None:
    """Midnight is the last one in the configured time zone."""
    cfg = make_config(
        [{"name": "a", "type": "volume"}],
        window="1d",
        window_end="midnight",
        timezone="Europe/Stockholm",
    )
    got = cfg.window_end_at(now)
    assert got is not None
    assert got.isoformat() == end


def test_window_end_now_and_label(make_config: MakeConfig) -> None:
    """The default ends now; the label shows the range for midnight."""
    cfg = make_config([{"name": "a", "type": "volume"}])
    assert cfg.window_end_at(datetime.now(UTC)) is None
    assert cfg.window_label(None) == "the last 24h"
    cfg = make_config(
        [{"name": "a", "type": "volume"}],
        window="1d",
        window_end="midnight",
        timezone="Europe/Stockholm",
    )
    end = datetime(2026, 11, 28, tzinfo=STOCKHOLM)
    assert cfg.window_label(end) == "2026-11-27 00:00 to 2026-11-28 00:00 CET"


@pytest.mark.parametrize(
    ("extra", "msg"),
    [({"window_end": "noon"}, "window_end"), ({"timezone": "Mars/Olympus"}, "time zone")],
)
def test_window_end_config_errors(make_config: MakeConfig, extra: dict[str, str], msg: str) -> None:
    """Unknown window ends and time zones are rejected."""
    with pytest.raises(ConfigError, match=msg):
        make_config([{"name": "a", "type": "volume"}], **extra)


def test_runner_uses_absolute_ranges(make_config: MakeConfig) -> None:
    """Every query, current and baseline, covers whole days before midnight."""
    cfg = make_config(
        [
            {"name": "v", "type": "volume", "by": ["hostname"]},
            {"name": "t", "type": "threshold", "by": ["hostname"]},
        ],
        window="1d",
        window_end="midnight",
        timezone="Europe/Stockholm",
        baseline={"periods": 2},
    )
    end = datetime(2026, 11, 28, tzinfo=STOCKHOLM)
    vl = FakeVL([(r"^_time:\[2026-11-26T23", [{"hostname": "a", "n": "5"}])])
    runner = Runner(cfg, vl, end)
    for check in cfg.checks:
        runner.run(check)
    ranges = [q.split(" (")[0] for q in vl.queries]
    assert ranges == [
        # volume: yesterday, then each baseline day
        "_time:[2026-11-26T23:00:00Z, 2026-11-27T23:00:00Z)",
        "_time:[2026-11-25T23:00:00Z, 2026-11-26T23:00:00Z)",
        "_time:[2026-11-24T23:00:00Z, 2026-11-25T23:00:00Z)",
        # threshold: yesterday, then the two baseline days in one query,
        # then the finding's latest and earliest example lines from yesterday
        "_time:[2026-11-26T23:00:00Z, 2026-11-27T23:00:00Z)",
        "_time:[2026-11-24T23:00:00Z, 2026-11-26T23:00:00Z)",
        "_time:[2026-11-26T23:00:00Z, 2026-11-27T23:00:00Z)",
        "_time:[2026-11-26T23:00:00Z, 2026-11-27T23:00:00Z)",
    ]


def test_email_message_id_with_display_name() -> None:
    """A sender with a display name still gives a valid Message-ID."""
    cfg = EmailConfig(host="h", to=["root@example.com"], sender="vlogdigest <noreply@example.com>")
    msg = build_email(cfg, "subject", "body", "low")
    assert msg["Message-ID"].endswith("@example.com>")
    assert msg["From"] == "vlogdigest <noreply@example.com>"
