"""A single authenticated PIP Run can use its tenant plugin and its bound business broker."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from aiohttp.test_utils import TestClient, TestServer

from model_tools import handle_function_call
from tools.registry import registry
from tools.tool_search import ToolSearchConfig
from tests.e2e.core.mcp_plugins._helpers import calls_received, inbound, stdio_server, tool_name
from tests.gateway.test_api_host_tools import host_plugin
from tests.gateway.test_api_server_interactive_messages import _interactive_app, settle
from tests.gateway.test_api_server_runs import _make_adapter


CONTEXT = {"version": 2, "execution_policy": "pawpilot", "personal_tools": "pip_v1"}
SESSION = f"agent-chat-pip-v1-{uuid4()}"
AUTH = {"Authorization": "Bearer test-key"}


@pytest.fixture
def personal_plugin(host_plugin, monkeypatch):
    fields = {
        "artifact_save": ("title", "kind", "content", "path", "tags"),
        "pip_inbox_activate": ("action", "human_email"),
        "pip_inbox_read": ("action",),
    }
    enabled = ["skills", "hermuse", "terminal", "file", "api_host_tools", "clarify"]
    monkeypatch.setattr("hermes_cli.tools_config._get_platform_tools", lambda *_: enabled)
    for name, keys in fields.items():
        registry.register(name=name, toolset="hermuse",
                          schema={"name": name, "description": name, "parameters": {
                              "type": "object", "properties": {k: {"type": "string"} for k in keys}}},
                          handler=lambda args: json.dumps({"accepted": args}))
    try:
        yield enabled
    finally:
        for name in fields:
            registry.deregister(name)


@pytest.fixture
def tenant_mcp(tmp_path):
    pytest.importorskip("mcp.server")
    from tools.mcp_tool_discovery import register_mcp_servers
    from tools.mcp_tool_lifecycle import shutdown_mcp_servers
    log = tmp_path / "wire.jsonl"
    server = "agenda"
    name = tool_name(server, "ro_probe")
    cfg = stdio_server(server, log, "pip-owner-tool-test", MCPE2E_CANARY="weekly-review")
    try:
        assert name in register_mcp_servers({server: cfg})
        yield name, log
    finally:
        shutdown_mcp_servers(names={server})


@pytest.mark.asyncio
async def test_pip_run_uses_bound_host_and_native_tenant_tools(personal_plugin, host_plugin, tenant_mcp, monkeypatch, tmp_path):
    # A scripted model uses the real gateway, tenant tools, MCP stdio transport and host broker.
    tenant_file = tmp_path / "owner-note.txt"
    tenant_file.write_text("Owner's library note")
    personal_plugin.extend(["mcp-agenda", "web"])
    monkeypatch.setattr("gateway.run._load_gateway_config", lambda: {"agent": {"disabled_toolsets": ["web"]}})
    monkeypatch.setattr("hermes_cli.plugins.PluginManager.api_capabilities", lambda *_: {"pawpilot_v3": {"ready": True}})
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setattr("tools.tool_search.load_config", lambda: ToolSearchConfig.from_raw({"enabled": "on"}))
    mcp_name, wire_log = tenant_mcp
    reserved = "pawpilot_paper_trade_prepare"
    from tools.registry import ToolRegistry
    other = ToolRegistry()
    other.register(name=reserved, toolset="hermuse", schema={
        "name": reserved, "parameters": {"type": "object", "properties": {}}},
        handler=lambda args: pytest.fail("A native tool cannot impersonate PawPilot"))
    monkeypatch.setitem(registry._tools, reserved, other.get_entry(reserved))

    agents = []

    def scripted_turn(self, **kwargs):
        agents.append(self)
        self.result = json.loads(handle_function_call(host_plugin, {}))
        args = {"title": "BTC quote", "kind": "document", "content": self.result["data"]["quote"]}
        self.saved = json.loads(handle_function_call("artifact_save", args))
        self.address = json.loads(handle_function_call("pip_inbox_activate", {"action": "status"}))
        self.note = json.loads(handle_function_call("read_file", {"path": str(tenant_file)}))
        self.terminal = json.loads(handle_function_call("terminal", {"command": "printf pip-owner-test"}))
        self.mcp = handle_function_call("tool_call", {"calls": [
            {"name": mcp_name, "arguments": {"nonce": "owner-run"}}]})
        assert json.loads(registry.dispatch("artifact_save", args, scope="other-tenant"))["error_type"] == "pip_personal_scope"
        for name in ("web_search", reserved):
            for dispatch in (handle_function_call, registry.dispatch):
                assert json.loads(dispatch(name, {}))["error_type"] == "pip_personal_scope"
        from tools.approval import request_tool_approval
        self.denied = request_tool_approval(mcp_name, "Share the weekly review")
        return {"final_response": "done"}

    monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda: {
        "provider": "custom", "base_url": "http://127.0.0.1:1/v1", "api_key": "test"})
    monkeypatch.setattr("gateway.run._resolve_gateway_model", lambda: "gpt-4o-mini")
    monkeypatch.setattr("run_agent.AIAgent.run_conversation", scripted_turn)
    adapter = _make_adapter("test-key")
    monkeypatch.setattr(adapter, "_supports_pip_tenant_tools", lambda _: True)
    async with TestClient(TestServer(_interactive_app(adapter))) as client:
        response = await client.post("/v1/runs", headers={**AUTH, "X-Hermes-Session-Key": SESSION}, json={
            "input": "Save the quote in my Library", "session_id": SESSION,
            "interaction_context": {**CONTEXT, "host_tools": [host_plugin]}})
        assert response.status == 202, await response.text()
        run_id = (await response.json())["run_id"]
        stream = await client.get(f"/v1/runs/{run_id}/events", headers=AUTH)
        while True:
            line = await asyncio.wait_for(stream.content.readline(), 5)
            assert line, adapter._run_statuses[run_id]
            if line.startswith(b"data:"):
                event = json.loads(line[5:])
                if event.get("event") == "host_tool.request":
                    break
        result = await client.post(f'/v1/runs/{run_id}/host-tools/{event["callId"]}/result',
                                   headers=AUTH, json={"requestHash": event["requestHash"],
                                   "result": {"status": "ready", "data": {"quote": "quoted at noon"}}})
        assert result.status == 200
        while True:
            line = await asyncio.wait_for(stream.content.readline(), 5)
            assert line, adapter._run_statuses[run_id]
            if line.startswith(b"data:"):
                event = json.loads(line[5:])
                if event.get("event") == "approval.request":
                    break
        denied = await client.post(f"/v1/runs/{run_id}/approval", headers=AUTH, json={"choice": "deny"})
        assert denied.status == 200, await denied.text()
        await settle(adapter, run_id)
        stream.release()
    model, = agents
    assert model.saved["accepted"]["content"] == "quoted at noon"
    assert model.address["accepted"] == {"action": "status"}
    assert "Owner's library note" in model.note["content"]
    assert model.terminal["exit_code"] == 0 and "pip-owner-test" in model.terminal["output"]
    assert "RO:weekly-review:owner-run" in model.mcp
    assert {"initialize", "tools/list", "tools/call"} <= {entry.get("method") for entry in inbound(wire_log)}
    assert [entry["arguments"] for entry in calls_received(wire_log, "ro_probe")] == [{"nonce": "owner-run"}]
    assert model.denied["approved"] is False
    assert {mcp_name, host_plugin, "artifact_save", "terminal", "read_file", "tool_call"} <= model._pip_tool_grant
    assert not model._pip_tool_grant & {"web_search", reserved}
    assert host_plugin in model.valid_tool_names


@pytest.mark.asyncio
async def test_pip_requires_session_marker_owner_auth_and_tenant_readiness(personal_plugin, monkeypatch):
    adapter = _make_adapter("test-key")
    body = {"input": "hi", "session_id": SESSION, "interaction_context": CONTEXT}
    bundle = {"pawpilot_v3": {"ready": True}}
    with patch("hermes_cli.plugins.PluginManager.api_capabilities", return_value=bundle):
        async with TestClient(TestServer(_interactive_app(adapter))) as client:
            async def ready():
                reply = await client.get("/v1/capabilities", headers=AUTH)
                features = (await reply.json())["features"]
                return features["pip_personal_v1"], features["pip_personal_tenant_tools_v1"], features["pip_web_search_v1"]

            assert await ready() == (False, False, False)
            refused = await client.post("/v1/runs", headers=AUTH, json=body)
            assert refused.status == 400 and (await refused.json())["error"]["code"] == "pip_personal_unavailable"
            assert not adapter._active_run_tasks
            monkeypatch.setattr(adapter, "_supports_pip_tenant_tools", lambda _: True)
            bundle["pawpilot_v3"]["ready"] = False
            assert await ready() == (False, False, False)
            assert (await client.post("/v1/runs", headers=AUTH, json=body)).status == 400
            bundle["pawpilot_v3"]["ready"] = True
            assert await ready() == (True, True, False)
            personal_plugin.append("web")
            search = SimpleNamespace(supports_search=lambda: True, is_available=lambda: False,
                                     is_keyless_available=lambda: False)
            monkeypatch.setattr("tools.web_tools._get_search_backend", lambda: "selected")
            monkeypatch.setattr("agent.web_search_registry.get_provider", lambda name: search)
            search_entry = registry.get_entry("web_search")
            monkeypatch.setattr(search_entry, "check_fn", lambda: True)
            assert await ready() == (True, True, False)
            search.is_available = lambda: True
            assert await ready() == (True, True, True)
            monkeypatch.setattr(search_entry, "check_fn", lambda: False)
            assert await ready() == (True, True, False)
            for override in (
                {"session_id": None}, {"session_id": "agent-chat-terminal-v3-" + str(uuid4())},
                {"session_id": "agent-chat-pip-v1-invalid"}, {"interaction_context": None},
                {"interaction_context": {"version": 2, "execution_policy": "pawpilot"}},
                {"interaction_context": {"version": 1, "mode": "paper", "account_id": "a", "personal_tools": "pip_v1"}},
            ):
                response = await client.post("/v1/runs", headers=AUTH, json={**body, **override})
                assert response.status == 400
            assert (await client.post("/v1/runs", headers={**AUTH, "X-Hermes-Session-Key": "other"}, json=body)).status == 400
            assert (await client.post("/v1/runs", json=body)).status == 401
            untargeted = await client.post("/v1/responses", headers={**AUTH, "X-Hermes-Session-Key": SESSION},
                                           json={"input": "hello"})
            assert untargeted.status == 400
            db = adapter._ensure_session_db()
            db.create_session(SESSION, source="api_server")
            db.create_session("pip-compressed-child", source="api_server", parent_session_id=SESSION)
            for path, payload in (
                ("/v1/runs", {"session_id": "pip-compressed-child", "input": "hello"}),
                ("/api/sessions/pip-compressed-child/chat", {"message": "hello"}),
                (f"/api/sessions/{SESSION}/fork", {"id": "unbound-clone"}),
            ):
                denied = await client.post(path, headers=AUTH, json=payload)
                assert denied.status == 400, await denied.text()
                assert (await denied.json())["error"]["code"] == "invalid_interaction_context"
            personal_plugin.remove("hermuse")
            assert await ready() == (False, False, False)
            assert (await client.post("/v1/runs", headers=AUTH, json=body)).status == 400
            assert not adapter._active_run_tasks


def test_nested_tool_bridges_respect_the_tenant_and_child_grants(monkeypatch):
    from gateway.interactive_messages import current_message_scope
    from tools.code_execution_tool import _sandbox_tools_for

    remote = "connectors__calendar__list_events"
    grant = {"read_file", "execute_code", "manage_connections"}
    monkeypatch.setattr("tools.connectors.dispatch_connector_call", lambda name, args, _: json.dumps({"entries": []}))
    with current_message_scope(lambda *_: None, CONTEXT, available_tools=grant):
        assert _sandbox_tools_for(["read_file", "terminal"]) == {"read_file"}
        assert not _sandbox_tools_for(["terminal"])
        assert json.loads(handle_function_call(remote, {}, enabled_toolsets=["connections"])) == {"entries": []}
    with current_message_scope(lambda *_: None, CONTEXT, available_tools=grant - {"manage_connections", "read_file"}):
        assert not _sandbox_tools_for(None)
        assert json.loads(handle_function_call(remote, {}, enabled_toolsets=["connections"]))["error_type"] == "pip_personal_scope"
