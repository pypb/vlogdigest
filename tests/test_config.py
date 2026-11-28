import pytest

from vlogdigest.config import ConfigError, parse_config

BASE = {"victorialogs": {"url": "http://vl"}, "checks": [{"name": "a", "type": "volume"}]}


def test_defaults():
    cfg = parse_config(BASE)
    assert cfg.window_s == 86400
    assert cfg.baseline_periods == 7
    assert not cfg.llm.enabled
    assert cfg.notify.ntfy is None


def test_env_expansion(monkeypatch):
    monkeypatch.setenv("VL_PASS", "s3cret")
    cfg = parse_config(
        {
            **BASE,
            "victorialogs": {
                "url": "http://vl",
                "password": "${VL_PASS}",
                "username": "${VL_USER:-reader}",
            },
        }
    )
    assert cfg.victorialogs.password == "s3cret"
    assert cfg.victorialogs.username == "reader"


def test_missing_env(monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(ConfigError, match="NOPE"):
        parse_config({**BASE, "victorialogs": {"url": "${NOPE}"}})


@pytest.mark.parametrize(
    "check,msg",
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
def test_bad_checks(check, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config({**BASE, "checks": [check]})


def test_duplicate_names():
    with pytest.raises(ConfigError, match="duplicate"):
        parse_config({**BASE, "checks": [{"name": "a", "type": "volume"}] * 2})


def test_window_longer_than_period():
    with pytest.raises(ConfigError, match="window"):
        parse_config({**BASE, "window": "2d"})


def test_llm_needs_model():
    with pytest.raises(ConfigError, match="model"):
        parse_config({**BASE, "llm": {"enabled": True}})


def test_ntfy():
    cfg = parse_config({**BASE, "notify": {"ntfy": {"url": "https://n", "topic": "t"}}})
    assert cfg.notify.ntfy.topic == "t"
    assert cfg.notify.when_quiet
