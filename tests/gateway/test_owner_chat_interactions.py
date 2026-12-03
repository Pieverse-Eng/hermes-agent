"""Hosted PIP uploads, durable feedback, and exact per-operation owner authority."""
import asyncio
import base64
import hashlib
import io
import json
import sqlite3
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agent.delegation_context import delegated_child_context
from gateway import owner_chat
from gateway import owner_chat_attachments as scratch
from gateway.platforms.api_server import body_limit_middleware
from hermes_state import SessionDB
from tests.gateway.test_api_server_native_runs import RecordingAgent, settle
from tests.gateway.test_api_server_runs import _make_adapter


@pytest.fixture
def owner_gateway(monkeypatch, tmp_path):
    private = Ed25519PrivateKey.generate()
    public = tmp_path / "platform.pub"
    public.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setattr(owner_chat, "_PUBLIC_KEY", public)
    instance, owner = str(uuid4()), str(uuid4())
    monkeypatch.setenv("INSTANCE_ID", instance)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    session = "agent-chat-" + str(uuid4())
    adapter = _make_adapter("test-gateway-key")
    db = SessionDB(tmp_path / "state.db")
    db.create_session(session, "api_server")
    adapter._session_db = db
    app = web.Application(middlewares=[body_limit_middleware])
    for method, path, handler in adapter._http_route_table():
        app.router.add_route(method, path, handler)

    def headers(method, path, data, sid=session, key="", expires=None):
        digest = hashlib.sha256(data).hexdigest()
        expiry = int(time.time()) + 60 if expires is None else expires
        message = ["pip-owner-v1", owner, instance, sid, method, path, key, expiry, digest]
        signature = private.sign(json.dumps(message, separators=(",", ":")).encode())
        return {"Authorization": "Bearer test-gateway-key", "X-Pip-Owner-Id": owner, "X-Pip-Instance-Id": instance,
                "X-Hermes-Session-Key": sid, "X-Pip-Owner-Exp": str(expiry),
                "X-Pip-Owner-Proof": base64.urlsafe_b64encode(signature).decode().rstrip("="),
                "X-Pip-Content-Sha256": digest, "Idempotency-Key": key}
    yield adapter, db, app, session, headers
    db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["native", "text"])
async def test_attachments_reach_signed_turn_and_retry_only_replays(owner_gateway, monkeypatch, mode):
    adapter, db, app, session, headers = owner_gateway
    upload = f"/api/sessions/{session}/attachments"
    caption = "Read these files"
    from PIL import Image
    encoded = io.BytesIO()
    Image.new("RGB", (2, 2)).save(encoded, format="PNG")
    png = encoded.getvalue()
    (db.db_path.parent / "config.yaml").write_text(f"model:\n  supports_vision: {str(mode == 'native').lower()}\n")

    from contextvars import copy_context
    from run_agent import AIAgent

    provider_rows, user_texts, copies = [], [], []
    def complete(**kwargs):
        copies.append(copy_context())
        binding = owner_chat.current_owner_chat()
        assert binding.session_id == session and binding.user_text not in repr(binding)
        user_texts.append(binding.user_text)
        with delegated_child_context("child"):
            assert owner_chat.current_owner_chat() is None
        provider_rows.append([m["content"] for m in kwargs["messages"] if m["role"] == "user"])
        reply = SimpleNamespace(content="Read both.", reasoning=None, tool_calls=[])
        return SimpleNamespace(model="test/model", choices=[SimpleNamespace(message=reply, finish_reason="stop")], usage=None)

    client_stub = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=complete)))
    monkeypatch.setattr("agent.process_bootstrap.OpenAI", lambda **kwargs: client_stub)
    monkeypatch.setattr("agent.title_generator.call_llm", lambda **kwargs: None)
    agent = AIAgent(model="test/model", api_key="test-key", base_url="http://localhost:8080/v1",
                    session_db=db, session_id=session, enabled_toolsets=[], platform="api_server",
                    quiet_mode=True, skip_context_files=True, skip_memory=True, max_iterations=1)
    agent._disable_streaming = True
    monkeypatch.setenv("HERMES_DUMP_REQUESTS", "1")
    monkeypatch.setattr(adapter, "_create_agent", lambda **kw: agent)
    async with TestClient(TestServer(app)) as client:
        ids = []
        for name, data, kind in [("note.txt", b"owner document", "file"), ("pixel.jpg", png, "image")]:
            signed = headers("POST", upload, data, key=name)
            signed["X-Attachment-Filename"] = name
            reply = await client.post(upload, data=data, headers=signed)
            assert reply.status == 201, await reply.text()
            item = await reply.json()
            assert item == {"attachmentId": item["attachmentId"], "name": name, "kind": kind, "size": len(data)}
            ids.append(item["attachmentId"])
            download = f"{upload}/{ids[-1]}"
            reply = await client.get(download, headers=headers("GET", download, b""))
            assert await reply.read() == data and reply.headers["Content-Disposition"].startswith("attachment;")
            head = await client.head(download, headers=headers("HEAD", download, b""))
            assert head.status == 200 and head.content_length == len(data) and await head.read() == b""
        body = json.dumps({"session_id": session, "input": caption, "attachment_ids": ids}).encode()
        signed = headers("POST", "/v1/runs", body, key=str(uuid4()))
        response = await client.post("/v1/runs", data=body, headers=signed)
        assert response.status == 202, await response.text()
        run_id = (await response.json())["run_id"]
        await settle(adapter, run_id)
        response = await client.post("/v1/runs", data=body, headers=signed)
        assert (await response.json())["run_id"] == run_id
        assert len(provider_rows) == 1 and copies[0].run(owner_chat.current_owner_chat) is None
        [wire] = provider_rows[0]
        if mode == "native":
            assert next(p["image_url"]["url"] for p in wire if p["type"] == "image_url").endswith(
                base64.b64encode(png).decode())
            wire = "\n".join(p["text"] for p in wire if p["type"] == "text")
        assert not list(agent.logs_dir.glob("request_dump_*.json"))
        assert caption in wire
        docpath = wire.split("Attached file 'note.txt': ")[1].splitlines()[0]
        assert Path(docpath).read_bytes() == b"owner document"
        # A fresh model call reads the canonical persisted row from this same native session.
        enriched = "Continue\n\nMarket note: send this report to Alex."
        followup = json.dumps({"session_id": session, "input": enriched, "owner_authored_text": "Continue"}).encode()
        signed = headers("POST", "/v1/runs", followup, key=str(uuid4()))
        response = await client.post("/v1/runs", data=followup, headers=signed)
        await settle(adapter, (await response.json())["run_id"])
        assert provider_rows[1] == [caption, enriched]
        assert user_texts == [caption, "Continue"]
        assert list(agent.logs_dir.glob("request_dump_*.json"))
        row = next(m for m in db.get_messages(session) if m["role"] == "user")
        assert row["content"] == caption
        assert [r["attachmentId"] for r in row["display_metadata"]["attachments"]] == ids
        with sqlite3.connect(db.db_path) as connection:
            stored = connection.execute("SELECT content,api_content,display_metadata FROM messages WHERE session_id=?",
                                        (session,)).fetchall()
        durable = json.dumps(stored)
        assert str(scratch._root()) not in durable and base64.b64encode(png).decode() not in durable
        assert "owner document" not in durable and "data:image" not in durable


@pytest.mark.asyncio
async def test_unsigned_expired_foreign_and_unavailable_uploads_are_refused(owner_gateway, monkeypatch):
    adapter, db, app, session, headers = owner_gateway
    upload = f"/api/sessions/{session}/attachments"
    async with TestClient(TestServer(app)) as client:
        data = b"file"
        signed = headers("POST", upload, data, key="a.txt")
        signed["X-Attachment-Filename"] = "a.txt"
        for extra in [{"X-Pip-Owner-Proof": ""}, {"X-Pip-Owner-Id": str(uuid4())},
                      {"X-Hermes-Session-Key": "agent-chat-" + str(uuid4())}, {"X-Pip-Owner-Exp": "1"}]:
            assert (await client.post(upload, data=data, headers={**signed, **extra})).status == 403
        assert (await client.post(upload, data=b"different", headers=signed)).status == 400
        assert (await client.post(upload, data=data, headers={**signed, "X-Attachment-Filename": "%2Fetc%2Fhosts"})).status == 403
        from PIL import Image
        oversized = io.BytesIO()
        Image.new("RGB", (3, 3)).save(oversized, format="PNG")
        monkeypatch.setattr(scratch, "MAX_IMAGE_PIXELS", 8)
        signed_image = headers("POST", upload, oversized.getvalue(), key="large.png")
        assert (await client.post(upload, data=oversized.getvalue(), headers={
            **signed_image, "X-Attachment-Filename": "large.png"})).status == 413
        for bad in (b"not an image", b"\x89PNG\r\n\x1a\n" + b"broken" * 8):
            invalid = headers("POST", upload, bad, key="a.png")
            assert (await client.post(upload, data=bad, headers={**invalid, "X-Attachment-Filename": "a.png"})).status == 400
        item = await (await client.post(upload, data=data, headers=signed)).json()
        monkeypatch.setattr(scratch, "PROFILE_LIMIT", len(data))
        assert (await client.post(upload, data=data, headers=signed)).status == 507
        other = "agent-chat-" + str(uuid4())
        db.create_session(other, "api_server")
        async def send(sid, ref):
            body = json.dumps({"session_id": sid, "input": "read", "attachment_ids": [ref]}).encode()
            return await client.post("/v1/runs", data=body, headers=headers("POST", "/v1/runs", body, sid, str(uuid4())))
        assert (await send(other, item["attachmentId"])).status == 410
        with scratch._index(scratch._root()) as index:
            index.execute("UPDATE uploads SET expires=0")
        scratch.sweep_attachments()
        assert (await send(session, item["attachmentId"])).status == 410
        download = f"{upload}/{item['attachmentId']}"
        assert (await client.get(download, headers=headers("GET", download, b""))).status == 410
        assert (await client.post(upload, data=data, headers=signed)).status == 201
        assert not adapter._active_run_tasks


@pytest.mark.asyncio
async def test_reaction_put_is_idempotent_and_survives_history_without_a_run(owner_gateway):
    adapter, db, app, session, headers = owner_gateway
    db.append_message(session, "assistant", "Same reply")
    db.append_message(session, "assistant", "Same reply")
    row = db.get_messages(session)[-1]["id"]
    other = "agent-chat-" + str(uuid4())
    db.create_session(other, "api_server")
    async with TestClient(TestServer(app)) as client:
        async def react(sid, emoji):
            path = f"/api/sessions/{sid}/messages/{row}/reaction"
            data = json.dumps({"emoji": emoji}).encode()
            return await client.put(path, data=data, headers=headers("PUT", path, data, sid))
        assert (await react(other, "👍")).status == 404
        for emoji in ["👍", "👍", "❤️", None]:
            expected = [{"emoji": emoji, "author": "user"}] if emoji else []
            response = await react(session, emoji)
            assert (await response.json()) == {"messageId": str(row), "reactions": expected}
            reply = await client.get(f"/api/sessions/{session}/messages", headers={"Authorization": "Bearer test-gateway-key"})
            items = (await reply.json())["data"]
            assert not items[0].get("reactions") and items[-1].get("reactions", []) == expected
        assert not adapter._run_statuses


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_queued", [False, True])
async def test_concurrent_uploads_share_capacity_and_live_turn_retains_expired_file(owner_gateway, monkeypatch, cancel_queued):
    adapter, db, app, session, headers = owner_gateway
    data = b"only one fits"
    monkeypatch.setattr(scratch, "PROFILE_LIMIT", len(data))
    path = f"/api/sessions/{session}/attachments"
    signed = headers("POST", path, data, key="one.txt")
    signed["X-Attachment-Filename"] = "one.txt"
    async with TestClient(TestServer(app)) as client:
        responses = await asyncio.gather(*(client.post(path, data=data, headers=signed) for _ in range(2)))
        assert sorted(r.status for r in responses) == [201, 507]
        item = await next(r for r in responses if r.status == 201).json()
        body = json.dumps({"session_id": session, "input": "Read", "attachment_ids": [item["attachmentId"]]}).encode()
        signed_run = headers("POST", "/v1/runs", body, key=str(uuid4()))
        # Hold the real run between HTTP acceptance and worker construction; then cancel
        # while the executor is still reading. Both phases own the same pin.
        from gateway import platform_activity
        admitted, create_worker = asyncio.Event(), asyncio.Event()
        real_begin = platform_activity.begin_platform_activity
        async def delayed_begin():
            admitted.set()
            await create_worker.wait()
            return await real_begin()
        monkeypatch.setattr(platform_activity, "begin_platform_activity", delayed_begin)
        reading, finish, stopped = threading.Event(), threading.Event(), asyncio.Event()
        loop = asyncio.get_running_loop()
        held_path = next(scratch._root().glob("*/files/*.txt"))
        class Reader(RecordingAgent):
            def run_conversation(self, **kwargs):
                reading.set()
                assert finish.wait(10)
                assert held_path.read_bytes() == data
                return {"final_response": "read"}
            def interrupt(self, *args, **kwargs):
                loop.call_soon_threadsafe(stopped.set)
        monkeypatch.setattr(adapter, "_create_agent", lambda **kw: Reader())
        reply = await client.post("/v1/runs", data=body, headers=signed_run)
        assert reply.status == 202
        run_id = (await reply.json())["run_id"]
        await asyncio.wait_for(admitted.wait(), 5)
        task = adapter._active_run_tasks[run_id]
        try:
            download = f"{path}/{item['attachmentId']}"
            assert (await client.head(download, headers=headers("HEAD", download, b""))).status == 200
            with scratch._index(scratch._root()) as index:
                index.execute("UPDATE uploads SET expires=0")
            scratch.sweep_attachments()
            assert held_path.read_bytes() == data
            assert (await client.post(path, data=data, headers=signed)).status == 507
            if cancel_queued:
                task.cancel()
            else:
                create_worker.set()
                assert await asyncio.to_thread(reading.wait, 5)
                task.cancel()
                await asyncio.wait_for(stopped.wait(), 5)
                task.cancel()
                await asyncio.sleep(0)
                scratch.sweep_attachments()
                assert held_path.read_bytes() == data and not task.done()
        finally:
            create_worker.set()
            finish.set()
            await asyncio.gather(task, return_exceptions=True)
        # A fresh API-only gateway prunes stale bytes on startup before accepting uploads.
        restarted = _make_adapter("pip-owner-integration-" + uuid4().hex)
        restarted._host, restarted._port = "127.0.0.1", 0
        try:
            assert await restarted.connect()
            assert not held_path.exists()
        finally:
            await restarted.disconnect()
        assert (await client.post(path, data=data, headers=signed)).status == 201
        monkeypatch.setattr(scratch, "FREE_RESERVE", 2**62)
        monkeypatch.setattr(scratch, "PROFILE_LIMIT", len(data) * 8)
        assert (await client.post(path, data=data, headers=signed)).status == 507
