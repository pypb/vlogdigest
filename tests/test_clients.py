# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""The VictoriaLogs and Ollama clients, against httpx mock transports."""

from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING

import httpx
import pytest

from vlogdigest import llm, vlogs
from vlogdigest.config import LLMConfig, VictoriaLogsConfig

if TYPE_CHECKING:
    from collections.abc import Callable


def transport(
    handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    """Return a mock transport and the list of requests it received."""
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return httpx.MockTransport(record), seen


def test_vlogs_query_and_basic_auth() -> None:
    """Rows come back parsed; credentials go out as basic auth."""
    body = '{"hostname":"a","n":"3"}\n\n{"hostname":"b","n":"1"}\n'
    mock, seen = transport(lambda _: httpx.Response(200, text=body))
    cfg = VictoriaLogsConfig(url="https://vl.example/", username="u", password="p")
    with vlogs.VictoriaLogs(cfg, transport=mock) as client:
        rows = client.query("_time:1h | stats count() n")
    assert rows == [{"hostname": "a", "n": "3"}, {"hostname": "b", "n": "1"}]
    [req] = seen
    assert str(req.url) == "https://vl.example/select/logsql/query"
    assert req.headers["authorization"] == "Basic " + base64.b64encode(b"u:p").decode()
    assert req.content == b"query=_time%3A1h+%7C+stats+count%28%29+n"


def test_vlogs_bearer_and_extra_headers() -> None:
    """A bearer token and custom headers are sent."""
    mock, seen = transport(lambda _: httpx.Response(200, text=""))
    cfg = VictoriaLogsConfig(url="http://vl", bearer_token="t", headers={"AccountID": "7"})
    with vlogs.VictoriaLogs(cfg, transport=mock) as client:
        assert client.query("*") == []
    assert seen[0].headers["authorization"] == "Bearer t"
    assert seen[0].headers["accountid"] == "7"


def test_vlogs_retries_server_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """5xx answers and connection errors are retried, then reported."""
    monkeypatch.setattr(vlogs.time, "sleep", lambda _: None)
    answers = iter([httpx.Response(503), httpx.Response(200, text='{"n":"1"}')])
    mock, seen = transport(lambda _: next(answers))
    with vlogs.VictoriaLogs(VictoriaLogsConfig(url="http://vl"), transport=mock) as client:
        assert client.query("*") == [{"n": "1"}]
    assert len(seen) == 2

    def refuse(request: httpx.Request) -> httpx.Response:
        msg = "refused"
        raise httpx.ConnectError(msg, request=request)

    mock, seen = transport(refuse)
    with (
        vlogs.VictoriaLogs(VictoriaLogsConfig(url="http://vl"), transport=mock) as client,
        pytest.raises(vlogs.VictoriaLogsError, match="refused"),
    ):
        client.query("*")
    assert len(seen) == 3  # the first try and two retries


def test_vlogs_does_not_retry_bad_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 4xx answer fails at once, with the server's message."""
    monkeypatch.setattr(vlogs.time, "sleep", lambda _: pytest.fail("must not retry"))
    mock, seen = transport(lambda _: httpx.Response(400, text="cannot parse query"))
    with (
        vlogs.VictoriaLogs(VictoriaLogsConfig(url="http://vl"), transport=mock) as client,
        pytest.raises(vlogs.VictoriaLogsError, match=r"HTTP 400.*cannot parse query"),
    ):
        client.query("bad(")
    assert len(seen) == 1


ANSWER = {"overall": "low", "summary": "Fine.", "items": []}


def chat_response(content: str) -> httpx.Response:
    """Return an Ollama /api/chat answer with ``content`` as the message."""
    return httpx.Response(
        200,
        json={
            "model": "m",
            "created_at": "2026-01-01T00:00:00Z",
            "message": {"role": "assistant", "content": content},
            "done": True,
        },
    )


def test_ollama_request() -> None:
    """The official client sends the schema, options and auth header."""
    mock, seen = transport(lambda _: chat_response(json.dumps(ANSWER)))
    cfg = LLMConfig(
        url="https://ollama.example",
        model="m",
        api_key="k",
        think="low",
        keep_alive="5m",
        num_ctx=8192,
    )
    out = llm.chat(llm.make_client(cfg, transport=mock), cfg, "m", "sys", "user")
    assert out == ANSWER
    [req] = seen
    assert str(req.url) == "https://ollama.example/api/chat"
    assert req.headers["authorization"] == "Bearer k"
    body = json.loads(req.content)
    assert body["model"] == "m"
    assert body["stream"] is False
    assert body["format"] == llm.SCHEMA
    assert body["think"] == "low"
    assert body["keep_alive"] == "5m"
    assert body["options"] == {"temperature": 0.2, "num_ctx": 8192}
    assert [m["role"] for m in body["messages"]] == ["system", "user"]


def test_ollama_env_api_key_does_not_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Our own credentials win over OLLAMA_API_KEY in the environment."""
    monkeypatch.setenv("OLLAMA_API_KEY", "from-env")
    mock, seen = transport(lambda _: chat_response(json.dumps(ANSWER)))
    cfg = LLMConfig(model="m", username="u", password="p")
    llm.chat(llm.make_client(cfg, transport=mock), cfg, "m", "s", "u")
    assert seen[0].headers["authorization"].startswith("Basic ")


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (httpx.Response(404, json={"error": "model 'm' not found"}), "m: HTTP 404: model 'm' not"),
        (chat_response("this is not json"), "m: answer is not JSON"),
        (httpx.Response(200, text="<html>proxy error</html>"), "m: "),
    ],
)
def test_ollama_errors(response: httpx.Response, error: str) -> None:
    """Server errors, non-JSON answers and garbage replies become LLMError."""
    mock, _ = transport(lambda _: response)
    cfg = LLMConfig(model="m")
    with pytest.raises(llm.LLMError, match=error):
        llm.chat(llm.make_client(cfg, transport=mock), cfg, "m", "s", "u")


def test_ollama_unreachable() -> None:
    """A connection error becomes LLMError."""

    def refuse(request: httpx.Request) -> httpx.Response:
        msg = "refused"
        raise httpx.ConnectError(msg, request=request)

    mock, _ = transport(refuse)
    cfg = LLMConfig(model="m")
    with pytest.raises(llm.LLMError, match="m: "):
        llm.chat(llm.make_client(cfg, transport=mock), cfg, "m", "s", "u")
