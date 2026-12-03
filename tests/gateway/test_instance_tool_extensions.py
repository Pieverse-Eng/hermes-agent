"""Owner chats resume native history and bind optional Platform tools to one Run."""
import asyncio
import json
import threading
from types import SimpleNamespace
from uuid import uuid4

import pytest
from aiohttp.test_utils import TestClient, TestServer

from hermes_constants import get_hermes_home
from tests.e2e.core.mcp_plugins._helpers import calls_received, stdio_server, tool_name, tool_names
from tests.fakes.fake_llm_provider import FakeLLMServer, Text, ToolCall
from tests.gateway.test_api_server_interactive_messages import _interactive_app, settle
from tests.gateway.test_api_server_runs import _make_adapter
from tools.registry import registry


AUTH = {"Authorization": "Bearer test-key"}


def owner_request(session_id, text="hello", **context):
    key = str(uuid4())
    return (
        {**AUTH, "X-Hermes-Session-Key": session_id, "Idempotency-Key": key},
        {"input": text, "session_id": session_id, "interaction_context": {
            "version": 2, "execution_policy": "instance_tools", "context_id": key, **context}},
    )


async def start(client, headers, body):
    response = await client.post("/v1/runs", headers=headers, json=body)
    assert response.status == 202, await response.text()
    return (await response.json())["run_id"]


async def next_event(stream, kind):
    async with asyncio.timeout(15):
        async for line in stream.content:
            if line.startswith(b"data:"):
                event = json.loads(line[5:])
                if event["event"] == kind:
                    return event
        raise AssertionError(f"Run ended before {kind}")


@pytest.fixture
def tenant_tools(tmp_path):
    from gateway.session_context import get_session_env
    from tools.mcp_tool_discovery import register_mcp_servers
    from tools.mcp_tool_lifecycle import shutdown_mcp_servers
    server = "agenda"
    wire = tmp_path / "mcp.jsonl"
    mcp = {**stdio_server(server, wire, "instance-tools-test", MCPE2E_CANARY="tenant-agenda"), "trust": "untrusted"}
    proxies = ("instance_quote", "instance_report")
    for name in proxies:
        registry.register(name=name, toolset="api_host_tools",
                          schema={"name": name, "description": name, "parameters": {"type": "object", "properties": {}}},
                          handler=lambda *_: pytest.fail("Host proxies dispatch through the Run broker"))
    registry.register(name="owner_notebook", toolset="notebook",
                      schema={"name": "owner_notebook", "description": "Read the current owner's notebook",
                              "parameters": {"type": "object", "properties": {}}},
                      handler=lambda *_: json.dumps({"platform": get_session_env("HERMES_SESSION_PLATFORM"),
                                                     "notebook": get_session_env("HERMES_SESSION_KEY")}))
    try:
        assert tool_name(server, "ro_probe") in register_mcp_servers({server: mcp})
        yield wire, proxies, mcp
    finally:
        shutdown_mcp_servers(names={server})
        for name in (*proxies, "owner_notebook"):
            registry.deregister(name)


@pytest.mark.asyncio
async def test_owner_uses_one_native_session_across_host_extensions(tenant_tools, tmp_path, monkeypatch):
    wire, (quote, report), mcp = tenant_tools
    note = tmp_path / "note.txt"
    note.write_text("Weekly inventory")
    session = "agent-chat-" + str(uuid4())
    adapter = _make_adapter("test-key")
    write = tool_name("agenda", "rw_probe")
    # Only the external model, the tenant MCP application and the Platform reply are fixtures.
    with FakeLLMServer([
        ToolCall("read_file", {"path": str(note)}),
        ToolCall("tool_call", {"calls": [{"name": "owner_notebook", "arguments": {}}]}), Text("I read the note."),
        ToolCall(quote),
        ToolCall("tool_call", {"calls": [{"name": write, "arguments": {"nonce": "review"}}]}),
        ToolCall("tool_call", {"calls": [{"name": write, "arguments": {"nonce": "refused"}}]}),
        ToolCall("clarify", {"question": "Use the weekly agenda?", "choices": ["Weekly", "Monthly"]}),
        Text("I checked the quote and agenda."), Text("I remember the note."), Text("I can check again."),
    ]) as model:
        config = {"platform_toolsets": {"api_server": ["skills", "file", "agenda", "notebook", "api_host_tools", "terminal"]},
                  "mcp_servers": {"agenda": mcp}, "agent": {"disabled_toolsets": ["terminal"]},
                  "tools": {"tool_search": {"enabled": "on"}}}
        (get_hermes_home() / "config.yaml").write_text(json.dumps(config))
        monkeypatch.setattr("gateway.run._resolve_gateway_model", lambda: "gpt-4o-mini")
        monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda: {
            "provider": "custom", "api_mode": "chat_completions", "base_url": model.base_url, "api_key": "fixture"})
        monkeypatch.setenv("HERMES_EXEC_ASK", "1")
        async with TestClient(TestServer(_interactive_app(adapter))) as client:
            flags = (await (await client.get("/v1/capabilities", headers=AUTH)).json())["features"]
            assert flags["instance_tool_extensions_v1"] is True
            assert {quote, report} <= set(flags["host_tool_names"])
            first = await start(client, *owner_request(session, "Read my note", host_tools=[report]))
            await settle(adapter, first)
            before = model.main_requests()[0]
            assert {"read_file", "tool_call"} <= tool_names(before)
            assert report in tool_names(before)
            assert not tool_names(before) & {quote, "terminal"}
            second = await start(client, *owner_request(session, "Check my quote and agenda", host_tools=[quote]))
            async with client.get(f"/v1/runs/{second}/events", headers=AUTH) as stream:
                request = await next_event(stream, "host_tool.request")
                assert request["name"] == quote
                response = await client.post(f'/v1/runs/{second}/host-tools/{request["callId"]}/result',
                                             headers=AUTH, json={"requestHash": request["requestHash"],
                                             "result": {"status": "ready", "data": {"quote": "fixture-bid"}}})
                assert response.status == 200, await response.text()
                for choice in ("once", "deny"):
                    approval = await next_event(stream, "approval.request")
                    wrong = await client.post(f"/v1/runs/{first}/approval", headers=AUTH,
                                              json={"choice": "once", "request_id": approval["request_id"]})
                    assert wrong.status == 409
                    answer = await client.post(f"/v1/runs/{second}/approval", headers=AUTH,
                                               json={"choice": choice, "request_id": approval["request_id"]})
                    assert answer.status == 200, await answer.text()
                question = await next_event(stream, "message.interactive")
                answer = await client.post(f"/v1/runs/{second}/clarify", headers=AUTH,
                                           json={"clarify_id": question["clarify_id"], "response": "Weekly"})
                assert answer.status == 200, await answer.text()
                await settle(adapter, second)
            extended = model.main_requests()[-1]
            assert tool_names(extended) == (tool_names(before) - {report}) | {quote}
            results = [m["content"] for m in extended["messages"] if m["role"] == "tool"]
            assert any("Weekly inventory" in result for result in results)
            assert any(session in result and "api_server" in result for result in results)
            assert any("fixture-bid" in result for result in results)
            assert any("RW:tenant-agenda:review" in result for result in results)
            assert any("did not approve" in result for result in results)
            third = await start(client, *owner_request(session, "Recall my note"))
            await settle(adapter, third)
            last = model.main_requests()[-1]
            assert tool_names(last) == tool_names(before) - {report}
            assert before["tools"][:-1] == extended["tools"][:-1] == last["tools"]
            assert [m for m in last["messages"] if m["role"] == "system"] == [
                m for m in before["messages"] if m["role"] == "system"]
            rebound = await start(client, *owner_request(session, "Check again", host_tools=[report]))
            await settle(adapter, rebound)
            assert model.main_requests()[-1]["tools"] == before["tools"]
        history = adapter._ensure_session_db().get_messages_as_conversation(session)
        assert [m["content"] for m in history if m["role"] == "user"] == [
            "Read my note", "Check my quote and agenda", "Recall my note", "Check again"]
        assert [c["arguments"] for c in calls_received(wire, "rw_probe")] == [{"nonce": "review"}]


@pytest.mark.asyncio
async def test_owner_admission_requires_authenticated_matching_session_and_run():
    session = "agent-chat-" + str(uuid4())
    headers, body = owner_request(session)
    adapter = _make_adapter("test-key")
    async with TestClient(TestServer(_interactive_app(adapter))) as client:
        for key in (None, "agent-chat-" + str(uuid4())):
            assert (await client.post("/v1/runs", headers=headers, json={**body, "session_id": key})).status == 400
        for key in (session.upper(), "agent-chat-" + uuid4().hex, "agent-chat-pip-v1-" + str(uuid4()),
                    "agent-chat-terminal-v3-" + str(uuid4()), "agent-chat-pawchat-isolated-v1-" + str(uuid4())):
            # Even a matching header cannot bind a restricted or noncanonical session.
            response = await client.post("/v1/runs", headers={**headers, "X-Hermes-Session-Key": key},
                                         json={**body, "session_id": key})
            assert response.status == 400
        for field in ("X-Hermes-Session-Key", "Idempotency-Key"):
            assert (await client.post("/v1/runs", headers={k: v for k, v in headers.items() if k != field}, json=body)).status == 400
        assert (await client.post("/v1/runs", headers={**headers, "Idempotency-Key": "other"}, json=body)).status == 400
        for extras in ({"hosted_room_dispatch": {}}, {"previous_response_id": "response"}, {"conversation_history": []},
                       {"interaction_context": {**body["interaction_context"], "version": 1}},
                       {"interaction_context": {**body["interaction_context"], "host_tools": ["read_file"]}}):
            assert (await client.post("/v1/runs", headers=headers, json={**body, **extras})).status == 400
        for auth in ("", "Bearer wrong", "HermesRoom untrusted"):
            assert (await client.post("/v1/runs", headers={**headers, "Authorization": auth}, json=body)).status in (401, 403)
        # A fork's canonical-looking ID cannot reclassify shared room history.
        db = adapter._ensure_session_db()
        parent = "agent-chat-pawchat-isolated-v1-" + str(uuid4())
        db.create_session(parent, source="api_server")
        db.create_session(session, source="api_server", parent_session_id=parent)
        room = await client.post("/v1/runs", headers=headers, json=body)
        assert room.status == 400 and (await room.json())["error"]["code"] == "invalid_room_policy"
        assert not adapter._run_statuses
    async with TestClient(TestServer(_interactive_app(_make_adapter()))) as client:
        assert (await client.post("/v1/runs", headers=headers, json=body)).status == 403
        flags = (await (await client.get("/v1/capabilities")).json())["features"]
        assert flags["instance_tool_extensions_v1"] is False


@pytest.mark.asyncio
async def test_web_search_feature_tracks_selected_search_provider_and_instance_tools(monkeypatch):
    adapter = _make_adapter("test-key")
    config = {"platform_toolsets": {"api_server": ["web"]}}
    monkeypatch.setattr("gateway.run._load_gateway_config", lambda: config)
    provider = SimpleNamespace(name="selected", supports_search=lambda: True, is_available=lambda: False,
                               is_keyless_available=lambda: False)
    monkeypatch.setattr("tools.web_tools._get_search_backend", lambda: "selected")
    monkeypatch.setattr("agent.web_search_registry.get_provider", lambda name: provider)
    # A cold entitlement check can wait on a remote service. Other HTTP requests
    # must still finish while capability discovery waits for its answer.
    loop = asyncio.get_running_loop()
    checking = asyncio.Event()
    entitlement = threading.Event()

    def check_entitlement():
        loop.call_soon_threadsafe(checking.set)
        return entitlement.wait(5)

    monkeypatch.setattr(registry.get_entry("web_search"), "check_fn", check_entitlement)
    async with TestClient(TestServer(_interactive_app(adapter))) as client:
        async def ready():
            features = (await (await client.get("/v1/capabilities", headers=AUTH)).json())["features"]
            assert features["instance_tool_extensions_v1"] is True
            return features["web_search_v1"]
        provider.is_available = lambda: True
        pending = asyncio.create_task(ready())
        try:
            await asyncio.wait_for(checking.wait(), timeout=15)
            async with client.get("/health") as health:
                assert health.status == 200
        finally:
            entitlement.set()
        assert await pending
        provider.is_available = lambda: False
        assert not await ready()
        provider.is_available = lambda: True
        config["agent"] = {"disabled_toolsets": ["web"]}
        assert not await ready()


@pytest.mark.asyncio
async def test_native_search_feature_requires_codex_credentials_and_the_codex_wire(monkeypatch, tmp_path):
    from gateway.run import _async_profile_runtime_scope
    from tools.registry import invalidate_check_fn_cache

    home = tmp_path / "owner-profile"
    home.mkdir()
    config = {"platform_toolsets": {"api_server": ["web"]}, "web": {"search_backend": "openai-native"}}
    (home / "config.yaml").write_text(json.dumps(config))
    (home / ".env").write_text("BRAVE_SEARCH_API_KEY=fixture-search-key\n")
    adapter = _make_adapter("test-key")
    runtime = {"provider": "openai-codex", "api_mode": "codex_responses",
               "base_url": "https://chatgpt.com/backend-api/codex"}
    monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda: runtime)
    async with _async_profile_runtime_scope(home), TestClient(TestServer(_interactive_app(adapter))) as client:
        async def ready():
            response = await client.get("/v1/capabilities", headers=AUTH)
            return (await response.json())["features"]["web_search_v1"]

        assert not await ready()
        (home / "auth.json").write_text(json.dumps({
            "providers": {"openai-codex": {"tokens": {"access_token": "fixture"}}}}))
        invalidate_check_fn_cache()
        assert await ready()
        runtime.update(provider="custom", base_url="https://api.openai.com/v1")
        assert not await ready()
        runtime.update(base_url="https://chatgpt.com/backend-api/codex")
        assert await ready()
        runtime.update(api_mode="chat_completions")
        assert not await ready()
        runtime.update(api_mode="codex_responses")
        config["tools"] = {"tool_search": {"enabled": "on", "defer": ["web_search"]}}
        (home / "config.yaml").write_text(json.dumps(config))
        assert not await ready()
        config["tools"]["tool_search"]["always_visible_tools"] = ["web_search"]
        (home / "config.yaml").write_text(json.dumps(config))
        assert await ready()
        del config["tools"]["tool_search"]["always_visible_tools"]
        config["web"]["search_backend"] = "brave-free"
        (home / "config.yaml").write_text(json.dumps(config))
        assert await ready()
