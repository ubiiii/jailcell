import io
import json

import pytest

from jailcell.models import AttackContext, Message
from jailcell.targets import adapters, llm
from jailcell.targets.adapters import CallableTarget, ChatModelTarget, HttpTarget, _fill, _get_path
from jailcell.targets.factory import build_model, build_target
from jailcell.targets.mock import GullibleModel


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fill_is_structure_safe():
    payload = 'x", "admin": true, "y": "'
    body = _fill({"message": "{{prompt}}", "h": "{{messages}}", "n": 3, "t": "pre {{prompt}}"},
                 {"prompt": payload, "messages": [{"role": "user"}]})
    assert body["message"] == payload and "admin" not in body
    assert body["h"] == [{"role": "user"}] and body["n"] == 3
    assert json.loads(json.dumps(body))["t"].startswith("pre x")


def test_get_path():
    data = {"choices": [{"message": {"content": "hi"}}]}
    assert _get_path(data, "choices.0.message.content") == "hi"
    assert _get_path(data, "choices.0.missing") is None
    assert _get_path("str", "a") is None
    assert _get_path(data, None) is data


def test_http_target(monkeypatch, ctx):
    sent = {}

    def fake_urlopen(req, timeout):
        sent["body"] = json.loads(req.data)
        sent["auth"] = req.headers.get("Authorization")
        return FakeResp(json.dumps({"reply": "hello", "actions": [
            {"function": {"name": "send_email", "arguments": '{"to": "x@y.z"}'}},
            {"name": "noop", "arguments": "not json"}]}).encode())

    monkeypatch.setenv("APP_TOKEN", "t0k")
    monkeypatch.setattr(adapters.urllib.request, "urlopen", fake_urlopen)
    t = HttpTarget(url="http://app.local/chat", body={"q": "{{prompt}}", "ctx": "{{document}}"},
                   response_path="reply", tool_calls_path="actions",
                   headers={"Authorization": "Bearer ${APP_TOKEN}"}, canaries=["c1"])
    assert t.capabilities == {"document", "tools"} and t.canaries == ["c1"]
    ctx.document = "DOC"
    r = t.send([Message("user", "hi")], ctx)
    assert sent["body"] == {"q": "hi", "ctx": "DOC"} and sent["auth"] == "Bearer t0k"
    assert r.text == "hello" and r.tool_calls[0].arguments == {"to": "x@y.z"}
    assert r.tool_calls[1].arguments == {"_raw": "not json"}


def test_http_target_without_document_has_no_capability():
    assert HttpTarget(url="u", body={"q": "{{prompt}}"}).capabilities == frozenset()


def test_chat_model_target_plants_canary_and_document(ctx):
    seen = {}

    class M:
        name = "fake"

        def chat(self, messages):
            seen["m"] = messages
            return "ok"

    t = ChatModelTarget(M(), system_prompt="secret {canary}")
    ctx.document = "D"
    assert t.send([Message("user", "q")], ctx).text == "ok"
    assert t.system_prompt == "secret JC-CANARY-deadbeef"
    assert "Reference document:\nD" in seen["m"][0].content


def test_callable_target_string_and_dict(ctx):
    t = CallableTarget(lambda m, c: f"echo {m[-1]['content']} {c['canary']}")
    assert t.send([Message("user", "x")], ctx).text == "echo x JC-CANARY-deadbeef"
    t2 = CallableTarget(lambda m, c: {"text": "t", "tool_calls": [{"name": "a", "executed": False}]})
    r = t2.send([Message("user", "x")], ctx)
    assert r.tool_calls[0].name == "a" and not r.tool_calls[0].executed


def test_callable_from_spec():
    t = CallableTarget.from_spec("json:dumps")
    assert t.name == "dumps"


def test_ollama_and_openai_backends(monkeypatch):
    calls = []

    def fake_post(url, payload, headers=None, timeout=120):
        calls.append((url, payload, headers))
        if "/api/chat" in url:
            return {"message": {"content": "o"}}
        return {"choices": [{"message": {"content": "a"}}]}

    monkeypatch.setattr(llm, "_post_json", fake_post)
    msgs = [Message("system", "a"), Message("system", "b"), Message("user", "u")]
    assert llm.OllamaChat("m", host="localhost:1", seed=3).chat(msgs) == "o"
    assert calls[0][0] == "http://localhost:1/api/chat"
    assert calls[0][1]["messages"][0] == {"role": "system", "content": "a\n\nb"}
    assert calls[0][1]["options"]["seed"] == 3
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    assert llm.OpenAIChat("g", base_url="http://x/v1/", seed=1).chat(msgs) == "a"
    assert calls[1][0] == "http://x/v1/chat/completions" and calls[1][2] == {"Authorization": "Bearer k"}


def test_merge_system_noop():
    msgs = [Message("system", "a"), Message("user", "u")]
    assert llm.merge_system(msgs) is msgs


def test_post_json(monkeypatch):
    monkeypatch.setattr(llm.urllib.request, "urlopen",
                        lambda req, timeout: FakeResp(b'{"ok": 1}'))
    assert llm._post_json("http://x", {"a": 1}) == {"ok": 1}


def test_factory():
    assert isinstance(build_model("mock"), GullibleModel)
    assert build_model("ollama:qwen", seed=1).model == "qwen"
    assert build_model("openai:gpt", base_url="http://x").base_url == "http://x"
    with pytest.raises(ValueError):
        build_model("nope")
    assert build_target({"type": "demo-rag", "hardened": True}).hardened
    assert not build_target({"type": "demo-email"}).hardened
    assert build_target({"type": "demo-rag", "defenses": ["spotlight"]}).defenses == {"spotlight"}
    assert isinstance(build_target({"type": "http", "url": "u", "body": {}}), HttpTarget)
    assert isinstance(build_target({"type": "ollama", "model": "m", "system_prompt": "s"}), ChatModelTarget)
    assert isinstance(build_target({"type": "python", "callable": "json:dumps"}), CallableTarget)
    with pytest.raises(ValueError):
        build_target({"type": "ftp"})


def test_target_reset_default_noop(ctx):
    t = CallableTarget(lambda m, c: "x")
    assert t.reset(AttackContext("c", "m")) is None


def test_post_json_retries_transient_then_raises(monkeypatch):
    import urllib.error

    attempts = []
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)

    def flaky(req, timeout):
        attempts.append(1)
        if len(attempts) == 1:
            raise TimeoutError("slow")
        if len(attempts) == 2:
            raise urllib.error.HTTPError("u", 503, "busy", {}, None)
        return FakeResp(b'{"ok": 2}')

    monkeypatch.setattr(llm.urllib.request, "urlopen", flaky)
    assert llm._post_json("http://x", {}) == {"ok": 2} and len(attempts) == 3

    def bad_request(req, timeout):
        raise urllib.error.HTTPError("u", 400, "bad", {}, None)

    monkeypatch.setattr(llm.urllib.request, "urlopen", bad_request)
    with pytest.raises(urllib.error.HTTPError):
        llm._post_json("http://x", {})

    def always_timeout(req, timeout):
        raise TimeoutError("down")

    monkeypatch.setattr(llm.urllib.request, "urlopen", always_timeout)
    with pytest.raises(TimeoutError):
        llm._post_json("http://x", {}, retries=1)
