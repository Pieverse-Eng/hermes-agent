"""Focused tests for session tool-based purge and strict DELETE /api/sessions/{id}."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter, ResponseStore
from hermes_state import SessionDB


def _build_app(adapter: APIServerAdapter) -> web.Application:
    app = web.Application()
    for method, path, handler in adapter._http_route_table():
        app.router.add_route(method, path, handler)
    return app


def _seed_session_files(home: Path, session_id: str) -> dict[str, Path]:
    sessions_dir = home / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    json_file = sessions_dir / f"{session_id}.json"
    jsonl_file = sessions_dir / f"{session_id}.jsonl"
    dump_file = sessions_dir / f"request_dump_{session_id}_001.json"
    attach_dir = home / "cache" / "pip-attachments" / session_id
    attach_dir.mkdir(parents=True, exist_ok=True)
    attach_file = attach_dir / "payload.bin"

    json_file.write_text(json.dumps({"session_id": session_id, "secret": f"json-{session_id}"}), encoding="utf-8")
    jsonl_file.write_text(json.dumps({"role": "tool", "content": f"jsonl-{session_id}"}) + "\n", encoding="utf-8")
    dump_file.write_text(json.dumps({"request": f"dump-{session_id}"}), encoding="utf-8")
    attach_file.write_bytes(b"attachment-bytes-" + session_id.encode("utf-8"))
    return {
        "json": json_file,
        "jsonl": jsonl_file,
        "dump": dump_file,
        "attach_dir": attach_dir,
        "attach_file": attach_file,
    }


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Isolated HERMES_HOME with real SessionDB and ResponseStore on disk."""
    home = tmp_path / "hermes_home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HERMES_HOME", str(home))
    db = SessionDB(home / "state.db")
    response_store = ResponseStore(db_path=str(home / "response_store.db"))
    adapter = APIServerAdapter(PlatformConfig(enabled=True, extra={"key": "sk-purge-test"}))
    adapter._session_db = db
    adapter._response_store = response_store
    adapter._response_store_home = str(home)
    try:
        yield SimpleNamespace(
            home=home,
            sessions_dir=home / "sessions",
            db=db,
            response_store=response_store,
            adapter=adapter,
            headers={"Authorization": "Bearer sk-purge-test"},
        )
    finally:
        response_store.close()
        db.close()


def test_find_sessions_by_tools_matches_tool_name_and_tool_calls_json(isolated_env):
    db = isolated_env.db

    # 1. Matches via messages.tool_name
    db.create_session("sess-tool-name", "api_server")
    db.append_message("sess-tool-name", role="tool", content="Gmail body", tool_name="google_gmail_read")

    # 2. Matches via OpenAI-style messages.tool_calls JSON (function.name)
    db.create_session("sess-tool-calls-fn", "api_server")
    db.append_message(
        "sess-tool-calls-fn",
        role="assistant",
        content=None,
        tool_calls=[{"id": "call_1", "type": "function", "function": {"name": "google_gmail_search", "arguments": "{}"}}],
    )

    # 3. Matches via flat messages.tool_calls JSON (tc.name)
    db.create_session("sess-tool-calls-flat", "api_server")
    db.append_message(
        "sess-tool-calls-flat",
        role="assistant",
        content=None,
        tool_calls=[{"id": "call_2", "name": "google_calendar_list_events", "arguments": "{}"}],
    )

    # 4. Unrelated chat session & unrelated tool session
    db.create_session("sess-chat-only", "api_server")
    db.append_message("sess-chat-only", role="user", content="Hello, let's talk about google_gmail_read")
    db.append_message("sess-chat-only", role="assistant", content="Sure!")

    db.create_session("sess-other-tool", "api_server")
    db.append_message("sess-other-tool", role="tool", content="Weather is sunny", tool_name="web_search")
    db.append_message(
        "sess-other-tool",
        role="assistant",
        content=None,
        tool_calls=[{"id": "call_3", "type": "function", "function": {"name": "web_search", "arguments": "{}"}}],
    )

    found = db.find_sessions_by_tools(
        ["google_gmail_search", "google_gmail_read", "google_calendar_list_events"]
    )
    assert found == ["sess-tool-calls-flat", "sess-tool-calls-fn", "sess-tool-name"]


@pytest.mark.asyncio
async def test_purge_by_tools_cascades_full_lineage_and_clears_all_stores(isolated_env):
    env = isolated_env
    db = env.db

    # Root session that called google_gmail_read
    db.create_session("sess-root", "api_server")
    db.append_message("sess-root", role="user", content="Check my confidential Gmail token_alpha_991")
    db.append_message(
        "sess-root",
        role="tool",
        content="Email body secret_gmail_payload_xyz",
        tool_name="google_gmail_read",
    )
    db.end_session("sess-root", "compression")

    # Compaction continuation (parent_session_id = sess-root, parent ended with compression)
    db.create_session("sess-comp", "api_server", parent_session_id="sess-root")
    db.append_message("sess-comp", role="assistant", content="Compacted summary of secret_gmail_payload_xyz")
    db.end_session("sess-comp", "branched")

    # Forked branch (parent_session_id = sess-comp, parent ended with branched + _branched_from)
    db.create_session(
        "sess-fork",
        "api_server",
        parent_session_id="sess-comp",
        model_config={"_branched_from": "sess-comp"},
    )
    db.append_message("sess-fork", role="assistant", content="Branched continuation secret_fork_777")

    # Delegate child of fork (model_config._delegate_from = sess-fork)
    db.create_session(
        "sess-delegate",
        "api_server",
        parent_session_id="sess-fork",
        model_config={"_delegate_from": "sess-fork"},
    )
    db.append_message("sess-delegate", role="assistant", content="Subagent delegate note secret_delegate_888")

    # Also test a compression_locks row on sess-comp
    with db._lock:
        db._conn.execute(
            "INSERT INTO compression_locks (session_id, holder, acquired_at, expires_at) VALUES (?, ?, ?, ?)",
            ("sess-comp", "holder-1", 1000.0, 2000.0),
        )
        db._conn.commit()

    # Unrelated session that MUST remain 100% intact
    db.create_session("sess-unrelated", "api_server")
    db.append_message("sess-unrelated", role="user", content="Keep this completely safe keep_token_555")
    db.append_message("sess-unrelated", role="assistant", content="All good!")

    # Seed files for every session
    lineage_ids = ["sess-root", "sess-comp", "sess-fork", "sess-delegate"]
    lineage_files = {sid: _seed_session_files(env.home, sid) for sid in lineage_ids}
    unrelated_files = _seed_session_files(env.home, "sess-unrelated")

    # Seed response_store.db for purged + unrelated sessions
    env.response_store.put(
        "resp_root",
        {"response": {"id": "resp_root"}, "conversation_history": [{"role": "user", "content": "gmail"}], "session_id": "sess-root"},
    )
    env.response_store.set_conversation("conv_root", "resp_root")
    env.response_store.put(
        "resp_fork",
        {"response": {"id": "resp_fork"}, "conversation_history": [{"role": "user", "content": "fork"}], "session_id": "sess-fork"},
    )
    env.response_store.set_conversation("conv_fork", "resp_fork")
    env.response_store.put(
        "resp_unrelated",
        {"response": {"id": "resp_unrelated"}, "conversation_history": [{"role": "user", "content": "safe"}], "session_id": "sess-unrelated"},
    )
    env.response_store.set_conversation("conv_unrelated", "resp_unrelated")

    # Seed sessions/sessions.json
    sessions_json_path = env.sessions_dir / "sessions.json"
    sessions_json_path.write_text(
        json.dumps(
            {
                "_README": "routing mirror",
                "agent:main:root": {"session_id": "sess-root", "platform": "api_server"},
                "agent:main:fork": {"session_id": "sess-fork", "platform": "api_server"},
                "agent:main:unrelated": {"session_id": "sess-unrelated", "platform": "api_server"},
            }
        ),
        encoding="utf-8",
    )

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert resp.status == 200, await resp.text()
        payload = await resp.json()

    assert payload == {
        "ok": True,
        "purged_session_ids": sorted(lineage_ids),
        "purged_session_count": 4,
    }

    # 1. All lineage rows removed from sessions, messages, compression_locks
    for sid in lineage_ids:
        assert db.get_session(sid) is None
        assert db.get_messages(sid) == []
    lock_row = db._conn.execute("SELECT * FROM compression_locks WHERE session_id = 'sess-comp'").fetchone()
    assert lock_row is None

    # 2. FTS5 base & trigram indexes return zero hits for purged terms, keep unrelated terms
    assert db.search_messages("token_alpha_991") == []
    assert db.search_messages("secret_gmail_payload_xyz") == []
    assert db.search_messages("secret_fork_777") == []
    assert db.search_messages("secret_delegate_888") == []
    fts_base_hits = db._conn.execute(
        "SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'secret_gmail_payload_xyz'"
    ).fetchall()
    assert fts_base_hits == []
    fts_trigram_hits = db._conn.execute(
        "SELECT rowid FROM messages_fts_trigram WHERE messages_fts_trigram MATCH '\"token_alpha_991\"'"
    ).fetchall()
    assert fts_trigram_hits == []
    assert len(db.search_messages("keep_token_555")) == 1

    # 3. All lineage files & pip-attachments removed; unrelated files 100% intact
    for sid, paths in lineage_files.items():
        assert not paths["json"].exists(), sid
        assert not paths["jsonl"].exists(), sid
        assert not paths["dump"].exists(), sid
        assert not paths["attach_dir"].exists(), sid
    assert unrelated_files["json"].exists()
    assert unrelated_files["jsonl"].exists()
    assert unrelated_files["dump"].exists()
    assert unrelated_files["attach_file"].exists()

    # 4. response_store.db purged for lineage, intact for unrelated
    assert env.response_store.get("resp_root") is None
    assert env.response_store.get("resp_fork") is None
    assert env.response_store.get_conversation("conv_root") is None
    assert env.response_store.get_conversation("conv_fork") is None
    assert env.response_store.get("resp_unrelated") is not None
    assert env.response_store.get_conversation("conv_unrelated") == "resp_unrelated"

    # 5. sessions/sessions.json purged for lineage, preserves _README and unrelated
    remaining_json = json.loads(sessions_json_path.read_text(encoding="utf-8"))
    assert remaining_json == {
        "_README": "routing mirror",
        "agent:main:unrelated": {"session_id": "sess-unrelated", "platform": "api_server"},
    }

    # 6. WAL files truncated (0 bytes or absent) so deleted transcript bytes do not linger in -wal
    state_wal = env.home / "state.db-wal"
    if state_wal.exists():
        assert state_wal.stat().st_size == 0
    resp_wal = env.home / "response_store.db-wal"
    if resp_wal.exists():
        assert resp_wal.stat().st_size == 0

    # 7. Unrelated session row and messages intact
    assert db.get_session("sess-unrelated") is not None
    assert len(db.get_messages("sess-unrelated")) == 2


@pytest.mark.asyncio
async def test_purge_walks_upward_from_compaction_child_and_stops_at_reset_boundary(isolated_env):
    env = isolated_env
    db = env.db

    # Root -> compaction child (only child called Gmail; root must still be purged via upward walk)
    db.create_session("sess-old-root", "api_server", session_key="key-1")
    db.append_message("sess-old-root", role="user", content="initial prompt")
    db.end_session("sess-old-root", "compression")

    db.create_session("sess-comp-child", "api_server", session_key="key-1", parent_session_id="sess-old-root")
    db.append_message("sess-comp-child", role="tool", content="gmail", tool_name="google_gmail_read")
    db.end_session("sess-comp-child", "session_reset")

    # Fresh conversation after /reset must NOT be purged
    db.create_session(
        "sess-after-reset",
        "api_server",
        session_key="key-1",
        parent_session_id="sess-comp-child",
        model_config={"_reset_from": "sess-comp-child"},
    )
    db.append_message("sess-after-reset", role="user", content="brand new topic")

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert resp.status == 200
        payload = await resp.json()

    assert payload["ok"] is True
    assert payload["purged_session_ids"] == ["sess-comp-child", "sess-old-root"]
    assert db.get_session("sess-old-root") is None
    assert db.get_session("sess-comp-child") is None
    # Reset child survives (parent_session_id orphaned cleanly)
    survivor = db.get_session("sess-after-reset")
    assert survivor is not None
    assert survivor["parent_session_id"] is None


@pytest.mark.asyncio
async def test_delete_session_endpoint_removes_files_cascades_lineage_and_propagates_oserror(
    isolated_env, monkeypatch
):
    env = isolated_env
    db = env.db

    # Happy path: DELETE /api/sessions/{id} removes files, attachments, lineage, response_store, sessions.json
    db.create_session("del-root", "api_server")
    db.append_message("del-root", role="user", content="delete me root")
    db.end_session("del-root", "compression")
    db.create_session("del-comp", "api_server", parent_session_id="del-root")
    db.append_message("del-comp", role="assistant", content="delete me comp")
    db.end_session("del-comp", "branched")
    db.create_session(
        "del-fork",
        "api_server",
        parent_session_id="del-comp",
        model_config={"_branched_from": "del-comp"},
    )
    db.create_session(
        "del-delegate",
        "api_server",
        parent_session_id="del-fork",
        model_config={"_delegate_from": "del-fork"},
    )
    db.create_session("del-keep", "api_server")

    root_files = _seed_session_files(env.home, "del-root")
    comp_files = _seed_session_files(env.home, "del-comp")
    fork_files = _seed_session_files(env.home, "del-fork")
    del_files = _seed_session_files(env.home, "del-delegate")
    keep_files = _seed_session_files(env.home, "del-keep")

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.delete("/api/sessions/del-root", headers=env.headers)
        assert resp.status == 200, await resp.text()
        data = await resp.json()
        assert data == {"object": "hermes.session.deleted", "id": "del-root", "deleted": True}

    for sid in ("del-root", "del-comp", "del-fork", "del-delegate"):
        assert db.get_session(sid) is None
    for paths in (root_files, comp_files, fork_files, del_files):
        assert not paths["json"].exists()
        assert not paths["jsonl"].exists()
        assert not paths["dump"].exists()
        assert not paths["attach_dir"].exists()
    assert db.get_session("del-keep") is not None
    assert keep_files["jsonl"].exists()

    # Error propagation path: simulate OSError during unlink on DELETE /api/sessions/{id}
    db.create_session("del-fail", "api_server")
    fail_files = _seed_session_files(env.home, "del-fail")

    real_unlink = Path.unlink

    def failing_unlink(self, *args, **kwargs):
        if self.name == "del-fail.jsonl":
            raise PermissionError("simulated unlink EACCES")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", failing_unlink)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.delete("/api/sessions/del-fail", headers=env.headers)
        assert resp.status == 500
        err_body = await resp.json()

    assert err_body["ok"] is False
    assert "error" in err_body and err_body["error"]
    assert str(fail_files["jsonl"]) in err_body["failed_files"]


@pytest.mark.asyncio
async def test_purge_by_tools_propagates_strict_file_oserror_as_http_500(isolated_env, monkeypatch):
    env = isolated_env
    db = env.db

    db.create_session("purge-fail", "api_server")
    db.append_message("purge-fail", role="tool", content="gmail", tool_name="google_gmail_read")
    fail_files = _seed_session_files(env.home, "purge-fail")

    real_unlink = Path.unlink

    def failing_unlink(self, *args, **kwargs):
        if self.name == "request_dump_purge-fail_001.json":
            raise OSError("simulated I/O error")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", failing_unlink)

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert resp.status == 500
        err_body = await resp.json()

    assert err_body["ok"] is False
    assert str(fail_files["dump"]) in err_body["failed_files"]
    assert err_body["error"]

    # Retry after fixing I/O failure with explicit session_ids seed finishes removing the leftover file
    monkeypatch.setattr(Path, "unlink", real_unlink)
    async with TestClient(TestServer(app)) as cli:
        retry_resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "session_ids": ["purge-fail"]},
        )
        assert retry_resp.status == 200
        retry_body = await retry_resp.json()

    assert retry_body == {
        "ok": True,
        "purged_session_ids": ["purge-fail"],
        "purged_session_count": 1,
    }
    assert not fail_files["dump"].exists()


@pytest.mark.asyncio
async def test_purge_by_tools_with_session_ids_seed_and_capabilities_flag(isolated_env):
    env = isolated_env
    db = env.db

    # Session with NO Google tool rows at all — matched only via explicit session_ids seed
    db.create_session("sess-seed-only", "api_server")
    db.append_message("sess-seed-only", role="user", content="Plain text synced from Postgres seed")
    seed_files = _seed_session_files(env.home, "sess-seed-only")

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        # Verify /v1/capabilities advertises session_tool_purge_v1: true
        cap_resp = await cli.get("/v1/capabilities", headers=env.headers)
        assert cap_resp.status == 200
        caps = await cap_resp.json()
        assert caps["features"]["session_tool_purge_v1"] is True
        assert caps["endpoints"]["session_purge_by_tools"] == {
            "method": "POST",
            "path": "/api/sessions/purge-by-tools",
        }

        # Verify auth enforcement (401 without Bearer token)
        unauth = await cli.post(
            "/api/sessions/purge-by-tools",
            json={"session_ids": ["sess-seed-only"]},
        )
        assert unauth.status == 401

        # Verify validation error when both tool_names and session_ids are empty
        bad_req = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": [], "session_ids": []},
        )
        assert bad_req.status == 400

        # Purge using session_ids seed when tool_names matches nothing
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={
                "tool_names": ["google_nonexistent_tool"],
                "session_ids": ["sess-seed-only"],
            },
        )
        assert resp.status == 200
        body = await resp.json()

    assert body == {
        "ok": True,
        "purged_session_ids": ["sess-seed-only"],
        "purged_session_count": 1,
    }
    assert db.get_session("sess-seed-only") is None
    assert not seed_files["jsonl"].exists()
    assert not seed_files["attach_dir"].exists()


@pytest.mark.asyncio
async def test_purge_by_tools_aborts_active_runs_before_deleting(isolated_env):
    env = isolated_env
    db = env.db
    adapter = env.adapter

    db.create_session("sess-running", "api_server")
    db.append_message("sess-running", role="tool", content="gmail", tool_name="google_gmail_read")

    events: list[str] = []

    class FakeAgent:
        def __init__(self, sid: str):
            self.session_id = sid
            self.interrupted = False

        def interrupt(self, message=None):
            self.interrupted = True
            events.append(f"interrupt:{self.session_id}")

    fake_run_agent = FakeAgent("sess-running")
    fake_chat_agent = FakeAgent("sess-running")
    unblocked = asyncio.Event()
    task_cancelled = False

    async def fake_run_coro():
        nonlocal task_cancelled
        try:
            await unblocked.wait()
        except asyncio.CancelledError:
            task_cancelled = True
            events.append("task_cancelled")
            raise
        finally:
            adapter._active_run_agents.pop("run_active_1", None)
            adapter._active_run_tasks.pop("run_active_1", None)

    run_task = asyncio.create_task(fake_run_coro())
    adapter._run_statuses["run_active_1"] = {
        "object": "hermes.run",
        "run_id": "run_active_1",
        "status": "running",
        "session_id": "sess-running",
    }
    adapter._active_run_agents["run_active_1"] = fake_run_agent
    adapter._active_run_tasks["run_active_1"] = run_task
    adapter._shutdown_interruptible_agents[id(fake_chat_agent)] = fake_chat_agent

    # Release the chat agent immediately when interrupted so the wait finishes promptly
    orig_chat_interrupt = fake_chat_agent.interrupt

    def chat_interrupt(message=None):
        orig_chat_interrupt(message)
        adapter._shutdown_interruptible_agents.pop(id(fake_chat_agent), None)

    fake_chat_agent.interrupt = chat_interrupt

    # Track ordering: purge_sessions must happen AFTER active run cancellation
    orig_purge = db.purge_sessions

    def tracking_purge(*args, **kwargs):
        events.append("db_purge")
        return orig_purge(*args, **kwargs)

    db.purge_sessions = tracking_purge  # type: ignore[method-assign]

    app = _build_app(adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "abort_active_runs": True},
        )
        assert resp.status == 200
        body = await resp.json()

    assert body == {
        "ok": True,
        "purged_session_ids": ["sess-running"],
        "purged_session_count": 1,
    }
    assert fake_run_agent.interrupted is True
    assert fake_chat_agent.interrupted is True
    assert task_cancelled is True
    assert run_task.done()
    assert "run_active_1" in adapter._stopping_run_ids
    assert events.index("task_cancelled") < events.index("db_purge")
    assert db.get_session("sess-running") is None


@pytest.mark.asyncio
async def test_purge_by_tools_unwritable_dir_returns_http_500(isolated_env):
    """Real filesystem permission failure (unwritable sessions dir) must surface as HTTP 500."""
    if os.geteuid() == 0:
        pytest.skip("root bypasses POSIX directory write permissions")
    env = isolated_env
    db = env.db

    db.create_session("sess-ro-dir", "api_server")
    db.append_message("sess-ro-dir", role="tool", content="gmail", tool_name="google_gmail_read")
    files = _seed_session_files(env.home, "sess-ro-dir")

    os.chmod(env.sessions_dir, 0o555)
    try:
        app = _build_app(env.adapter)
        async with TestClient(TestServer(app)) as cli:
            resp = await cli.post(
                "/api/sessions/purge-by-tools",
                headers=env.headers,
                json={"tool_names": ["google_gmail_read"]},
            )
            assert resp.status == 500
            body = await resp.json()
            assert body["ok"] is False
            assert str(files["jsonl"]) in body["failed_files"]
    finally:
        os.chmod(env.sessions_dir, 0o755)
