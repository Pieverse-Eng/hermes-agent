"""A single authenticated PIP Run can use its tenant plugin and its bound business broker."""
import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from model_tools import get_tool_definitions, handle_function_call
from tools.registry import registry
from tests.gateway.test_api_host_tools import HostAgent, host_plugin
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


@pytest.mark.asyncio
async def test_pip_run_uses_only_bound_host_and_enabled_personal_tools(personal_plugin, host_plugin, monkeypatch):
    # Only the model and the two external services are doubles. The gateway,
    # toolset selection, definitions, dispatch and per-run broker are real.
    class Model(HostAgent):
        def run_conversation(self, **kwargs):
            reply = super().run_conversation(**kwargs)
            args = {"title": "BTC quote", "kind": "document", "content": self.result["data"]["quote"]}
            self.saved = json.loads(handle_function_call("artifact_save", args))
            self.address = json.loads(handle_function_call("pip_inbox_activate", {"action": "status"}))
            for name, bad in (
                ("terminal", {}), ("read_file", {}), ("web_search", {}), ("tool_call", {}),
                ("artifact_save", {**args, "source_path": "/private-file"}),
                ("artifact_save", {**args, "path": "/private-file"}),
                ("pip_inbox_activate", {"action": "attach_human", "human_email": "owner@example.org"}),
            ):
                for dispatch in (handle_function_call, registry.dispatch):
                    assert json.loads(dispatch(name, bad))["error_type"] == "pip_personal_scope"
            return reply

    model = Model()
    def construct(**kwargs):
        model.initial = {tool["function"]["name"] for tool in get_tool_definitions(
            enabled_toolsets=kwargs["enabled_toolsets"], quiet_mode=True)}
        return model

    monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda: {"provider": "test"})
    monkeypatch.setattr("gateway.run._resolve_gateway_model", lambda: "test/model")
    monkeypatch.setattr("run_agent.AIAgent", construct)
    adapter = _make_adapter("test-key")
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
        await settle(adapter, run_id)
        stream.release()
    assert model.saved["accepted"]["content"] == "quoted at noon"
    assert model.address["accepted"] == {"action": "status"}
    assert model.initial == model.valid_tool_names
    assert {"artifact_save", "pip_inbox_activate", "pip_inbox_read", host_plugin} <= model.valid_tool_names
    assert not model.valid_tool_names & {"tool_search", "terminal", "read_file", "web_search"}
    schemas = {tool["function"]["name"]: tool["function"]["parameters"] for tool in model.tools}
    assert "path" not in schemas["artifact_save"]["properties"]
    assert schemas["pip_inbox_activate"]["properties"]["action"]["enum"] == ["status"]
    ordinary = get_tool_definitions(enabled_toolsets=["hermuse"], quiet_mode=True, skip_tool_search_assembly=True)
    assert "path" in next(tool["function"]["parameters"]["properties"] for tool in ordinary
                          if tool["function"]["name"] == "artifact_save")


@pytest.mark.asyncio
async def test_pip_requires_session_marker_owner_auth_and_tenant_readiness(personal_plugin, monkeypatch):
    adapter = _make_adapter("test-key")
    body = {"input": "hi", "session_id": SESSION, "interaction_context": CONTEXT}
    with patch("hermes_cli.plugins.PluginManager.api_capabilities", return_value={"pawpilot_v3": {"ready": True}}):
        async with TestClient(TestServer(_interactive_app(adapter))) as client:
            async def ready():
                reply = await client.get("/v1/capabilities", headers=AUTH)
                features = (await reply.json())["features"]
                return features["pip_personal_v1"], features["pip_web_search_v1"]

            assert await ready() == (True, False)
            personal_plugin.append("web")
            search = SimpleNamespace(supports_search=lambda: True, is_available=lambda: False,
                                     is_keyless_available=lambda: False)
            monkeypatch.setattr("tools.web_tools._get_search_backend", lambda: "selected")
            monkeypatch.setattr("agent.web_search_registry.get_provider", lambda name: search)
            search_entry = registry.get_entry("web_search")
            monkeypatch.setattr(search_entry, "check_fn", lambda: True)
            assert await ready() == (True, False)
            search.is_available = lambda: True
            assert await ready() == (True, True)
            monkeypatch.setattr(search_entry, "check_fn", lambda: False)
            assert await ready() == (True, False)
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
            assert await ready() == (False, False)
            assert (await client.post("/v1/runs", headers=AUTH, json=body)).status == 400
            assert not adapter._active_run_tasks
