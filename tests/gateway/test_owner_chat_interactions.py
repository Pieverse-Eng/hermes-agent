"""Hosted PIP uploads, durable feedback, and exact per-operation owner authority."""
import base64
import hashlib
import io
import json
import time
from pathlib import Path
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
async def test_attachments_reach_signed_turn_and_retry_only_replays(owner_gateway, monkeypatch):
    adapter, db, app, session, headers = owner_gateway
    upload = f"/api/sessions/{session}/attachments"
    caption = "Read these files"
    from PIL import Image
    encoded = io.BytesIO()
    Image.new("RGB", (2, 2)).save(encoded, format="PNG")
    png = encoded.getvalue()
    from agent import image_routing
    monkeypatch.setattr(image_routing, "decide_image_input_mode", lambda *args, **kwargs: "native")

    seen = []
    copies = []
    class Agent(RecordingAgent):
        def run_conversation(self, *, user_message, persist_user_message, persist_user_display_metadata, **kwargs):
            from contextvars import copy_context
            copies.append(copy_context())
            seen.append(owner_chat.current_owner_chat().session_id)
            with delegated_child_context("child"):
                assert owner_chat.current_owner_chat() is None
            assert user_message[1]["image_url"]["url"].endswith(base64.b64encode(png).decode())
            assert Path(user_message[0]["text"].split("Attached file 'note.txt': ")[1].split("\n")[0]).read_bytes() == b"owner document"
            db.append_message(session, "user", persist_user_message, display_metadata=persist_user_display_metadata)
            return {"final_response": "Read both."}
    monkeypatch.setattr(adapter, "_create_agent", lambda **kw: Agent())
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
        assert seen == [session] and copies[0].run(owner_chat.current_owner_chat) is None
        row = next(m for m in db.get_messages(session) if m["role"] == "user")
        assert row["content"] == caption
        assert [r["attachmentId"] for r in row["display_metadata"]["attachments"]] == ids
        assert "data:image" not in json.dumps(row) and str(scratch._root()) not in json.dumps(row)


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
async def test_concurrent_uploads_share_capacity_and_live_turn_retains_expired_file(owner_gateway, monkeypatch):
    import asyncio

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
        binding = owner_chat.verify_owner_request(signed, "POST", path, session, run_key="one.txt",
                                                  body_sha256=hashlib.sha256(data).hexdigest())
        files = scratch.stage_for_turn(binding, [item["attachmentId"]])
        with scratch.turn_message(None, "Read", files):
            with scratch._index(scratch._root()) as index:
                index.execute("UPDATE uploads SET expires=0")
            scratch.sweep_attachments()
            assert files[0].path.read_bytes() == data
            assert (await client.post(path, data=data, headers=signed)).status == 507
        # A fresh API-only gateway prunes stale bytes on startup before accepting uploads.
        restarted = _make_adapter("pip-owner-integration-" + uuid4().hex)
        restarted._host, restarted._port = "127.0.0.1", 0
        try:
            assert await restarted.connect()
            assert not files[0].path.exists()
        finally:
            await restarted.disconnect()
        assert (await client.post(path, data=data, headers=signed)).status == 201
        monkeypatch.setattr(scratch, "FREE_RESERVE", 2**62)
        monkeypatch.setattr(scratch, "PROFILE_LIMIT", len(data) * 8)
        assert (await client.post(path, data=data, headers=signed)).status == 507
