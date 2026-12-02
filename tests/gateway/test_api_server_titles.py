"""Native REST conversations are titled by the official generator.

Upstream 0.21.5 titles every persisted agent turn itself, at turn start and under the
request's own profile (``agent.turn_context._maybe_title_session_at_turn_start``), so the
former Pieverse post-turn wiring in the API server (and its multiplex skip) is no longer
ported; this module keeps the end-to-end REST contract only.
"""

import asyncio
import threading
from types import SimpleNamespace

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter
from hermes_state import SessionDB


@pytest_asyncio.fixture
async def native_chat(tmp_path, monkeypatch):
    db = SessionDB(db_path=tmp_path / "state.db")
    db.create_session("native-chat", source="api_server")
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    started, release = threading.Event(), threading.Event()
    llm_requests = []
    outcome = {}

    def title_llm(**kwargs):
        llm_requests.append(kwargs)
        started.set()
        assert release.wait(5), "test must release the background title request"
        if outcome.get("title_error"):
            raise RuntimeError("auxiliary provider unavailable")
        return SimpleNamespace(choices=[SimpleNamespace(
            message=SimpleNamespace(content="Ethereum Spot Venue Comparison"),
        )])

    class ConversationAgent:
        session_id = "native-chat"
        model, provider = "existing-model", "existing-provider"
        base_url, api_key, api_mode = "https://provider.invalid", "test-key", "chat_completions"
        _session_db = db

        def run_conversation(self, user_message, conversation_history, **kwargs):
            db.append_message(self.session_id, "user", user_message)
            db.append_message(self.session_id, "assistant", "Here is the ETH spot comparison.")
            return {
                "final_response": "Here is the ETH spot comparison.",
                "messages": db.get_messages_as_conversation(self.session_id),
                **outcome,
            }

    monkeypatch.setattr(adapter, "_create_agent", lambda **kwargs: ConversationAgent())
    monkeypatch.setattr("agent.title_generator.call_llm", title_llm)
    app = web.Application(middlewares=[adapter._make_profile_prefix_middleware()])
    app.router.add_post("/v1/runs", adapter._handle_runs)
    app.router.add_post("/p/{profile}/v1/runs", adapter._handle_runs)
    app.router.add_get("/v1/runs/{run_id}", adapter._handle_get_run)
    app.router.add_get("/p/{profile}/v1/runs/{run_id}", adapter._handle_get_run)
    app.router.add_post("/v1/runs/{run_id}/stop", adapter._handle_stop_run)
    app.router.add_get("/api/sessions/{session_id}", adapter._handle_get_session)
    app.router.add_post("/api/sessions/{session_id}/chat", adapter._handle_session_chat)
    app.router.add_post("/p/{profile}/api/sessions/{session_id}/chat", adapter._handle_session_chat)
    client = TestClient(TestServer(app))
    await client.start_server()
    try:
        yield SimpleNamespace(
            client=client, adapter=adapter, db=db, started=started, release=release,
            requests=llm_requests, outcome=outcome,
        )
    finally:
        release.set()
        for task in list(adapter._active_run_tasks.values()):
            await task
        await client.close()
        for thread in threading.enumerate():
            if thread.name == "auto-title":
                await asyncio.to_thread(thread.join, 5)
        db.close()


async def send(chat, path, headers=None):
    message = "Please compare Ethereum spot markets across the supported exchanges."
    is_run = path.endswith("/v1/runs")
    body = {"input": message, "session_id": "native-chat"} if is_run else {"message": message}
    response = await chat.client.post(path, json=body, headers=headers)
    assert response.status == (202 if is_run else 200)
    result = await response.json()
    if is_run:
        run_id = result["run_id"]
        async with asyncio.timeout(3):
            while True:
                response = await chat.client.get(f"{path}/{run_id}", headers=headers)
                result = await response.json()
                if result["status"] not in ("queued", "running"):
                    break
                await asyncio.sleep(0.01)
    return result


async def wait_for_title(chat, expected):
    async with asyncio.timeout(3):
        while True:
            response = await chat.client.get("/api/sessions/native-chat")
            data = await response.json()
            if data["session"].get("title") == expected:
                return
            await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_real_agent_persists_exchange_and_generates_title_through_rest(native_chat, monkeypatch):
    from openai.types.chat import ChatCompletion
    from run_agent import AIAgent

    completion = ChatCompletion(
        id="offline-completion", object="chat.completion", created=0, model="test-model",
        choices=[{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": "Here is the ETH spot comparison.",
        }}],
        usage={"prompt_tokens": 10, "completion_tokens": 8, "total_tokens": 18},
    )
    monkeypatch.setattr(AIAgent, "_interruptible_api_call", lambda self, api_kwargs: completion)
    monkeypatch.setattr(AIAgent, "_interruptible_streaming_api_call",
                        lambda self, api_kwargs, **options: completion)
    monkeypatch.setattr(native_chat.adapter, "_create_agent", lambda **kwargs: AIAgent(
        model="test-model", provider="openai", api_key="offline-test-key",
        base_url="https://provider.invalid/v1", enabled_toolsets=[],
        session_id=kwargs["session_id"], session_db=native_chat.db, platform="api_server",
        quiet_mode=True, skip_context_files=True, skip_memory=True,
    ))
    result = await send(native_chat, "/v1/runs")
    assert result["status"] == "completed"
    assert result["output"] == "Here is the ETH spot comparison."
    assert await asyncio.to_thread(native_chat.started.wait, 2)
    native_chat.release.set()
    await wait_for_title(native_chat, "Ethereum Spot Venue Comparison")
    messages = native_chat.db.get_messages_as_conversation("native-chat")
    assert [m["role"] for m in messages if m["role"] != "system"] == ["user", "assistant"]
    assert messages[-1]["content"] == "Here is the ETH spot comparison."
