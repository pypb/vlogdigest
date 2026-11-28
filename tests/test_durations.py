import pytest

from vlogdigest.durations import format_duration, parse_duration


@pytest.mark.parametrize(
    "text,seconds",
    [("30s", 30), ("15m", 900), ("24h", 86400), ("7d", 604800), ("1w", 604800), ("1h30m", 5400)],
)
def test_parse(text, seconds):
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "1", "1x", "h", "1h 30m", "0h"])
def test_parse_invalid(text):
    with pytest.raises(ValueError):
        parse_duration(text)


@pytest.mark.parametrize(
    "seconds,text", [(86400, "1d"), (604800, "1w"), (5400, "90m"), (90, "90s"), (172800, "2d")]
)
def test_format(seconds, text):
    assert format_duration(seconds) == text
