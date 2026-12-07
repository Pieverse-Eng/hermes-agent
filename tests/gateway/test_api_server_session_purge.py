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


@pytest.mark.asyncio
async def test_purge_fails_closed_409_on_drain_timeout_and_fences_concurrent_writes(isolated_env):
    """If an active API run or GatewayRunner writer does not finish before drain timeout,
    purge MUST fail closed with HTTP 409 active_runs_still_draining without deleting DB rows,
    and concurrent writes on fenced sessions MUST be rejected with HTTP 409 session_purging."""
    from gateway.platforms.api_server import is_session_purging

    env = isolated_env
    db = env.db
    adapter = env.adapter
    adapter._purge_drain_timeout = 0.25

    db.create_session("sess-stuck", "api_server")
    db.append_message("sess-stuck", role="tool", content="gmail secret", tool_name="google_gmail_read")
    env.response_store.put(
        "resp_stuck",
        {"response": {"id": "resp_stuck"}, "conversation_history": [], "session_id": "sess-stuck"},
    )

    # Stubborn GatewayRunner agent that refuses to exit during the drain window
    class StubbornAgent:
        def __init__(self, sid: str):
            self.session_id = sid
            self.interrupt_calls = 0

        def interrupt(self, message=None):
            self.interrupt_calls += 1

    gw_agent = StubbornAgent("sess-stuck")
    adapter.gateway_runner = SimpleNamespace(
        _running_agents={"gw-key-stuck": gw_agent},
        _deferred_agent_workers={},
        session_store=SimpleNamespace(_entries={}, _inflight_sessions={}),
    )

    app = _build_app(adapter)
    async with TestClient(TestServer(app)) as cli:
        # Start purge in background; while it's draining, hit write endpoints on sess-stuck
        purge_task = asyncio.create_task(
            cli.post(
                "/api/sessions/purge-by-tools",
                headers=env.headers,
                json={"tool_names": ["google_gmail_read"]},
            )
        )
        # Wait until the session is fenced
        for _ in range(40):
            if "sess-stuck" in adapter._purging_sessions:
                break
            await asyncio.sleep(0.01)
        assert "sess-stuck" in adapter._purging_sessions
        assert is_session_purging("sess-stuck") is True

        # Concurrent writes on /v1/runs, /v1/responses, /v1/chat/completions, /api/sessions/{id}/chat -> 409 session_purging
        r_runs = await cli.post(
            "/v1/runs",
            headers=env.headers,
            json={"input": "write during purge", "session_id": "sess-stuck"},
        )
        assert r_runs.status == 409
        assert await r_runs.json() == {"ok": False, "error": "session_purging"}

        r_resp = await cli.post(
            "/v1/responses",
            headers=env.headers,
            json={"input": "write during purge", "previous_response_id": "resp_stuck"},
        )
        assert r_resp.status == 409
        assert await r_resp.json() == {"ok": False, "error": "session_purging"}

        r_chat = await cli.post(
            "/v1/chat/completions",
            headers={**env.headers, "X-Hermes-Session-Id": "sess-stuck"},
            json={"model": "hermes-agent", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_chat.status == 409
        assert await r_chat.json() == {"ok": False, "error": "session_purging"}

        r_sess_chat = await cli.post(
            "/api/sessions/sess-stuck/chat",
            headers=env.headers,
            json={"message": "hi"},
        )
        assert r_sess_chat.status == 409
        assert await r_sess_chat.json() == {"ok": False, "error": "session_purging"}

        purge_resp = await purge_task
        assert purge_resp.status == 409
        purge_body = await purge_resp.json()
        assert purge_body == {
            "ok": False,
            "error": "active_runs_still_draining",
            "active_session_ids": ["sess-stuck"],
        }

        # Fence MUST be released in finally, DB rows MUST NOT be deleted
        assert "sess-stuck" not in adapter._purging_sessions
        assert is_session_purging("sess-stuck") is False
        assert gw_agent.interrupt_calls >= 1
        assert db.get_session("sess-stuck") is not None
        assert len(db.get_messages("sess-stuck")) == 1

        # Same fail-closed 409 behavior for DELETE /api/sessions/{id}
        del_resp = await cli.delete("/api/sessions/sess-stuck", headers=env.headers)
        assert del_resp.status == 409
        assert await del_resp.json() == {
            "ok": False,
            "error": "active_runs_still_draining",
            "active_session_ids": ["sess-stuck"],
        }
        assert db.get_session("sess-stuck") is not None

        # Once the gateway writer exits, retry succeeds
        adapter.gateway_runner._running_agents.clear()
        ok_resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert ok_resp.status == 200
        assert (await ok_resp.json())["purged_session_ids"] == ["sess-stuck"]
        assert db.get_session("sess-stuck") is None


@pytest.mark.asyncio
async def test_pending_session_purges_retry_convergence_for_delete_and_purge(isolated_env, monkeypatch):
    """File deletion OSError on first call retains full lineage in pending_session_purges;
    retrying DELETE /api/sessions/{id} (no 404!) and POST /api/sessions/purge-by-tools
    finishes cleaning every child's files, response_store, and WAL, then clears pending_session_purges."""
    env = isolated_env
    db = env.db
    app = _build_app(env.adapter)

    # --- Case A: DELETE /api/sessions/{id} retry after mid-lineage file error ---
    db.create_session("ret-del-root", "api_server")
    db.append_message("ret-del-root", role="user", content="root msg")
    db.end_session("ret-del-root", "compression")
    db.create_session("ret-del-comp", "api_server", parent_session_id="ret-del-root")
    db.end_session("ret-del-comp", "branched")
    db.create_session(
        "ret-del-fork",
        "api_server",
        parent_session_id="ret-del-comp",
        model_config={"_branched_from": "ret-del-comp"},
    )
    del_lineage = ["ret-del-comp", "ret-del-fork", "ret-del-root"]
    del_files = {sid: _seed_session_files(env.home, sid) for sid in del_lineage}
    env.response_store.put(
        "resp_del_fork",
        {"response": {"id": "resp_del_fork"}, "conversation_history": [], "session_id": "ret-del-fork"},
    )

    real_unlink = Path.unlink

    def fail_comp_unlink(self, *args, **kwargs):
        if self.name == "ret-del-comp.jsonl":
            raise PermissionError("simulated failure on child transcript")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_comp_unlink)
    async with TestClient(TestServer(app)) as cli:
        first = await cli.delete("/api/sessions/ret-del-root", headers=env.headers)
        assert first.status == 500
        body = await first.json()
        assert body["ok"] is False
        assert str(del_files["ret-del-comp"]["jsonl"]) in body["failed_files"]

        # SQLite rows are gone, but pending_session_purges retains full lineage!
        for sid in del_lineage:
            assert db.get_session(sid) is None
        assert db.get_pending_session_purges(operation_id="delete:ret-del-root") == del_lineage

        # Retry DELETE /api/sessions/ret-del-root after fixing unlink -> HTTP 200 (NOT 404!)
        monkeypatch.setattr(Path, "unlink", real_unlink)
        second = await cli.delete("/api/sessions/ret-del-root", headers=env.headers)
        assert second.status == 200, await second.text()
        assert await second.json() == {
            "object": "hermes.session.deleted",
            "id": "ret-del-root",
            "deleted": True,
        }
        assert not del_files["ret-del-comp"]["jsonl"].exists()
        assert env.response_store.get("resp_del_fork") is None
        assert db.get_pending_session_purges(operation_id="delete:ret-del-root") == []

        # Third DELETE now returns 404 (absent from both sessions and pending_session_purges)
        third = await cli.delete("/api/sessions/ret-del-root", headers=env.headers)
        assert third.status == 404

    # --- Case B: POST /api/sessions/purge-by-tools retry with tool_names only ---
    db.create_session("ret-p-root", "api_server")
    db.append_message("ret-p-root", role="tool", content="gmail", tool_name="google_gmail_read")
    db.end_session("ret-p-root", "compression")
    db.create_session("ret-p-comp", "api_server", parent_session_id="ret-p-root")
    db.end_session("ret-p-comp", "branched")
    db.create_session(
        "ret-p-fork",
        "api_server",
        parent_session_id="ret-p-comp",
        model_config={"_branched_from": "ret-p-comp"},
    )
    p_lineage = ["ret-p-comp", "ret-p-fork", "ret-p-root"]
    p_files = {sid: _seed_session_files(env.home, sid) for sid in p_lineage}

    def fail_fork_unlink(self, *args, **kwargs):
        if self.name == "ret-p-fork.jsonl":
            raise OSError("simulated failure on fork transcript")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_fork_unlink)
    async with TestClient(TestServer(app)) as cli:
        first_p = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert first_p.status == 500
        assert db.get_pending_session_purges() == p_lineage
        # find_sessions_by_tools is now empty since messages were deleted
        assert db.find_sessions_by_tools(["google_gmail_read"]) == []

        # Retry with the exact same tool_names payload converges via pending_session_purges!
        monkeypatch.setattr(Path, "unlink", real_unlink)
        second_p = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert second_p.status == 200, await second_p.text()
        p_body = await second_p.json()
        assert p_body == {
            "ok": True,
            "purged_session_ids": p_lineage,
            "purged_session_count": 3,
        }
        assert not p_files["ret-p-fork"]["jsonl"].exists()
        assert db.get_pending_session_purges() == []


@pytest.mark.asyncio
async def test_wal_checkpoint_busy_returns_http_500_and_retains_pending_purges(isolated_env, monkeypatch):
    """PRAGMA wal_checkpoint(TRUNCATE) returning busy=1 on state.db OR response_store.db must
    return HTTP 500 wal_checkpoint_busy and retain pending_session_purges until retry succeeds."""
    from hermes_state_errors import WalCheckpointBusyError

    env = isolated_env
    db = env.db
    app = _build_app(env.adapter)

    # 1. state.db WAL checkpoint busy=1
    db.create_session("wal-busy-state", "api_server")
    db.append_message("wal-busy-state", role="tool", content="gmail", tool_name="google_gmail_read")

    orig_state_ckpt = db._checkpoint_wal_truncate

    def busy_state_ckpt():
        raise WalCheckpointBusyError("state.db", (1, 10, 5))

    monkeypatch.setattr(db, "_checkpoint_wal_truncate", busy_state_ckpt)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert resp.status == 500
        body = await resp.json()
        assert body["ok"] is False
        assert body["error"] == "wal_checkpoint_busy"
        assert "wal-busy-state" in db.get_pending_session_purges()

        # Retry after WAL unblocks
        monkeypatch.setattr(db, "_checkpoint_wal_truncate", orig_state_ckpt)
        retry = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert retry.status == 200
        assert (await retry.json())["purged_session_ids"] == ["wal-busy-state"]
        assert db.get_pending_session_purges() == []

    # 2. response_store.db WAL checkpoint busy=1 (via real conn wrapper returning (1, 5, 2))
    db.create_session("wal-busy-resp", "api_server")
    db.append_message("wal-busy-resp", role="tool", content="gmail", tool_name="google_gmail_read")
    env.response_store.put(
        "resp_wal_busy",
        {"response": {"id": "resp_wal_busy"}, "conversation_history": [], "session_id": "wal-busy-resp"},
    )

    real_conn = env.response_store._conn

    class BusyWalConnProxy:
        def __init__(self, inner):
            self._inner = inner

        def execute(self, sql, *args, **kwargs):
            if "wal_checkpoint(truncate)" in sql.lower():
                return SimpleNamespace(fetchone=lambda: (1, 5, 2))
            return self._inner.execute(sql, *args, **kwargs)

        def commit(self):
            return self._inner.commit()

        def __getattr__(self, name):
            return getattr(self._inner, name)

    env.response_store._conn = BusyWalConnProxy(real_conn)
    try:
        async with TestClient(TestServer(app)) as cli:
            resp2 = await cli.post(
                "/api/sessions/purge-by-tools",
                headers=env.headers,
                json={"tool_names": ["google_gmail_read"]},
            )
            assert resp2.status == 500
            body2 = await resp2.json()
            assert body2["ok"] is False
            assert body2["error"] == "wal_checkpoint_busy"
            assert "wal-busy-resp" in db.get_pending_session_purges()
    finally:
        env.response_store._conn = real_conn

    # Retry succeeds and clears pending_session_purges
    async with TestClient(TestServer(app)) as cli:
        retry2 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"]},
        )
        assert retry2.status == 200
        assert (await retry2.json())["purged_session_ids"] == ["wal-busy-resp"]
        assert db.get_pending_session_purges() == []


@pytest.mark.asyncio
async def test_exact_session_ids_without_tool_names_exclude_and_unattributed_audit(isolated_env):
    """Per-Google-account isolation:
    - Exact session_ids with tool_names=[] purges ONLY Account A's lineage, leaving Account B intact.
    - exclude_session_ids prevents tool_names discovery from touching Account B.
    - audit_unattributed_tool_names + known_session_ids reports unattributed sessions while
      ignoring known_session_ids (Account B)."""
    env = isolated_env
    db = env.db

    # Account A lineage (called google_gmail_read)
    db.create_session("sess-acct-a", "api_server")
    db.append_message("sess-acct-a", role="tool", content="acct A mail", tool_name="google_gmail_read")
    db.end_session("sess-acct-a", "compression")
    db.create_session("sess-acct-a-comp", "api_server", parent_session_id="sess-acct-a")
    a_files = _seed_session_files(env.home, "sess-acct-a")
    a_comp_files = _seed_session_files(env.home, "sess-acct-a-comp")

    # Account B session (also called google_gmail_read — MUST survive!)
    db.create_session("sess-acct-b", "api_server")
    db.append_message("sess-acct-b", role="tool", content="acct B mail", tool_name="google_gmail_read")
    b_files = _seed_session_files(env.home, "sess-acct-b")

    # Pre-migration unattributed session that also called google_gmail_read
    db.create_session("sess-unattributed", "api_server")
    db.append_message("sess-unattributed", role="tool", content="legacy mail", tool_name="google_gmail_read")

    # Plain non-Google session
    db.create_session("sess-plain", "api_server")
    db.append_message("sess-plain", role="user", content="hello")

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        # 1. Revoke Account A only (tool_names: []) + audit unattributed Gmail sessions
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={
                "tool_names": [],
                "session_ids": ["sess-acct-a"],
                "audit_unattributed_tool_names": ["google_gmail_read"],
                "known_session_ids": ["sess-acct-b"],
            },
        )
        assert resp.status == 200, await resp.text()
        body = await resp.json()

        assert body == {
            "ok": True,
            "purged_session_ids": ["sess-acct-a", "sess-acct-a-comp"],
            "purged_session_count": 2,
            "unattributed_session_ids": ["sess-unattributed"],
        }
        assert db.get_session("sess-acct-a") is None
        assert db.get_session("sess-acct-a-comp") is None
        assert not a_files["jsonl"].exists()
        assert not a_comp_files["jsonl"].exists()
        # Account B and its files are 100% intact
        assert db.get_session("sess-acct-b") is not None
        assert b_files["jsonl"].exists()
        assert db.get_session("sess-unattributed") is not None

        # 2. Legacy tool_names sweep with exclude_session_ids protects Account B
        resp2 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={
                "tool_names": ["google_gmail_read"],
                "exclude_session_ids": ["sess-acct-b"],
                "audit_unattributed_tool_names": ["google_gmail_read"],
                "known_session_ids": ["sess-acct-b"],
            },
        )
        assert resp2.status == 200, await resp2.text()
        body2 = await resp2.json()

        assert body2 == {
            "ok": True,
            "purged_session_ids": ["sess-unattributed"],
            "purged_session_count": 1,
            "unattributed_session_ids": [],
        }
        assert db.get_session("sess-unattributed") is None
        assert db.get_session("sess-acct-b") is not None
        assert b_files["jsonl"].exists()
        assert db.get_session("sess-plain") is not None


@pytest.mark.asyncio
async def test_runs_paused_mid_history_read_blocks_purge_even_with_abort_false(isolated_env, monkeypatch):
    """A /v1/runs request paused mid-history-read (BEFORE _active_run_tasks registration) holds
    an atomic writer reservation so concurrent purge sees it, waits/fails closed with HTTP 409
    active_runs_still_draining, and abort_active_runs=False STILL drains/409s."""
    import threading
    from gateway.platforms.api_server import active_session_writer_ids

    env = isolated_env
    db = env.db
    adapter = env.adapter
    adapter._purge_drain_timeout = 0.25

    db.create_session("sess-mid-read", "api_server")
    db.append_message("sess-mid-read", role="tool", content="gmail", tool_name="google_gmail_read")

    entered_history = threading.Event()
    release_history = threading.Event()
    orig_get_conv = db.get_messages_as_conversation

    def paused_get_conv(session_id):
        if session_id == "sess-mid-read":
            entered_history.set()
            release_history.wait(timeout=5.0)
        return orig_get_conv(session_id)

    monkeypatch.setattr(db, "get_messages_as_conversation", paused_get_conv)

    # Stub _create_agent so once history unblocks, the run completes swiftly without hitting any LLM.
    class QuickAgent:
        session_prompt_tokens = 0
        session_completion_tokens = 0
        session_total_tokens = 0

        def __init__(self, session_id: str):
            self.session_id = session_id

        def run_conversation(self, **_kwargs):
            return {"final_response": "done", "completed": True}

    monkeypatch.setattr(adapter, "_create_agent", lambda **kw: QuickAgent(kw.get("session_id") or "sess-mid-read"))

    app = _build_app(adapter)
    async with TestClient(TestServer(app)) as cli:
        run_req_task = asyncio.create_task(
            cli.post(
                "/v1/runs",
                headers=env.headers,
                json={"input": "follow up", "session_id": "sess-mid-read"},
            )
        )
        # Wait until /v1/runs is paused inside get_messages_as_conversation (BEFORE run registration)
        for _ in range(100):
            if entered_history.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered_history.is_set()
        assert adapter._active_run_tasks == {}
        assert active_session_writer_ids({"sess-mid-read"}) == {"sess-mid-read"}

        # 1. Purge with abort_active_runs=True sees the writer reservation and returns 409!
        p1 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "abort_active_runs": True},
        )
        assert p1.status == 409
        assert await p1.json() == {
            "ok": False,
            "error": "active_runs_still_draining",
            "active_session_ids": ["sess-mid-read"],
        }
        assert db.get_session("sess-mid-read") is not None

        # 2. Purge with abort_active_runs=False MUST STILL drain and return 409!
        p2 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "abort_active_runs": False},
        )
        assert p2.status == 409
        assert await p2.json() == {
            "ok": False,
            "error": "active_runs_still_draining",
            "active_session_ids": ["sess-mid-read"],
        }
        assert db.get_session("sess-mid-read") is not None

        # Release history read and let the spawned run task finish cleanly
        release_history.set()
        run_resp = await run_req_task
        assert run_resp.status == 202
        for _ in range(100):
            if not active_session_writer_ids({"sess-mid-read"}):
                break
            await asyncio.sleep(0.02)
        assert active_session_writer_ids({"sess-mid-read"}) == set()

        # Now purge succeeds cleanly!
        p3 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "abort_active_runs": False},
        )
        assert p3.status == 200
        assert (await p3.json())["purged_session_ids"] == ["sess-mid-read"]
        assert db.get_session("sess-mid-read") is None


@pytest.mark.asyncio
async def test_pending_purges_scoped_by_operation_id_and_purge_id(isolated_env, monkeypatch):
    """Pending rows from DELETE /api/sessions/other are NOT pulled in or cleared by an unrelated
    POST /api/sessions/purge-by-tools, while retrying with the same purge_id DOES recover and
    finish its own failed lineage."""
    env = isolated_env
    db = env.db
    app = _build_app(env.adapter)

    # 1. Trigger a failed DELETE /api/sessions/other-del so pending_session_purges holds delete:other-del
    db.create_session("other-del", "api_server")
    other_files = _seed_session_files(env.home, "other-del")

    # 2. Create a Gmail lineage for purge_id="op-gmail-1"
    db.create_session("gmail-op-root", "api_server")
    db.append_message("gmail-op-root", role="tool", content="mail", tool_name="google_gmail_read")
    db.end_session("gmail-op-root", "compression")
    db.create_session("gmail-op-comp", "api_server", parent_session_id="gmail-op-root")
    gmail_root_files = _seed_session_files(env.home, "gmail-op-root")
    gmail_comp_files = _seed_session_files(env.home, "gmail-op-comp")

    real_unlink = Path.unlink

    def fail_both(self, *args, **kwargs):
        if self.name in {"other-del.jsonl", "gmail-op-comp.jsonl"}:
            raise OSError("simulated unlink error")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_both)
    async with TestClient(TestServer(app)) as cli:
        r_del = await cli.delete("/api/sessions/other-del", headers=env.headers)
        assert r_del.status == 500
        assert db.get_pending_session_purges(operation_id="delete:other-del") == ["other-del"]

        r_p1 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "purge_id": "op-gmail-1"},
        )
        assert r_p1.status == 500
        assert db.get_pending_session_purges(operation_id="purge:op-gmail-1") == [
            "gmail-op-comp",
            "gmail-op-root",
        ]

        # Restore unlink and retry purge_id="op-gmail-1":
        # MUST finish gmail-op-* WITHOUT touching or clearing delete:other-del!
        monkeypatch.setattr(Path, "unlink", real_unlink)
        r_p2 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "purge_id": "op-gmail-1"},
        )
        assert r_p2.status == 200, await r_p2.text()
        body2 = await r_p2.json()
        assert body2 == {
            "ok": True,
            "purged_session_ids": ["gmail-op-comp", "gmail-op-root"],
            "purged_session_count": 2,
        }
        assert not gmail_root_files["jsonl"].exists()
        assert not gmail_comp_files["jsonl"].exists()
        assert db.get_pending_session_purges(operation_id="purge:op-gmail-1") == []

        # Unrelated DELETE pending row and leftover file are untouched until retried via DELETE!
        assert db.get_pending_session_purges(operation_id="delete:other-del") == ["other-del"]
        assert other_files["jsonl"].exists()

        # Retrying DELETE /api/sessions/other-del now finishes cleaning it up
        r_del2 = await cli.delete("/api/sessions/other-del", headers=env.headers)
        assert r_del2.status == 200
        assert not other_files["jsonl"].exists()
        assert db.get_pending_session_purges() == []


@pytest.mark.asyncio
async def test_audit_only_request_with_empty_tools_and_session_ids(isolated_env):
    """Audit-only call (session_ids=[], tool_names=[], audit_unattributed_tool_names=[...])
    returns HTTP 200 with purged_session_count=0, preserves known_session_ids, and reports
    unattributed sessions."""
    env = isolated_env
    db = env.db

    db.create_session("b_only", "api_server")
    db.append_message("b_only", role="tool", content="b mail", tool_name="google_gmail_read")
    b_files = _seed_session_files(env.home, "b_only")

    db.create_session("legacy_unattributed", "api_server")
    db.append_message(
        "legacy_unattributed", role="tool", content="legacy mail", tool_name="google_gmail_read"
    )

    app = _build_app(env.adapter)
    async with TestClient(TestServer(app)) as cli:
        resp = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={
                "session_ids": [],
                "tool_names": [],
                "audit_unattributed_tool_names": ["google_gmail_read"],
                "known_session_ids": ["b_only"],
            },
        )
        assert resp.status == 200, await resp.text()
        body = await resp.json()

    assert body == {
        "ok": True,
        "purged_session_ids": [],
        "purged_session_count": 0,
        "unattributed_session_ids": ["legacy_unattributed"],
    }
    assert db.get_session("b_only") is not None
    assert b_files["jsonl"].exists()
    assert db.get_session("legacy_unattributed") is not None


@pytest.mark.asyncio
async def test_fixpoint_recheck_purges_child_forked_during_drain_window(isolated_env, monkeypatch):
    """An already-admitted /fork creating a new child session during the drain window BEFORE
    releasing its writer reservation MUST be discovered, fenced, drained, and purged by the
    fixpoint lineage re-check."""
    import threading
    from gateway.platforms.api_server import active_session_writer_ids

    env = isolated_env
    db = env.db
    adapter = env.adapter

    db.create_session("fork-race-parent", "api_server")
    db.append_message(
        "fork-race-parent", role="tool", content="secret gmail", tool_name="google_gmail_read"
    )
    parent_files = _seed_session_files(env.home, "fork-race-parent")

    fork_started = threading.Event()
    allow_fork_finish = threading.Event()
    orig_create_session = db.create_session

    def paused_fork_create(session_id, *args, **kwargs):
        if session_id == "fork-race-child":
            fork_started.set()
            allow_fork_finish.wait(timeout=5.0)
        return orig_create_session(session_id, *args, **kwargs)

    monkeypatch.setattr(db, "create_session", paused_fork_create)

    app = _build_app(adapter)
    async with TestClient(TestServer(app)) as cli:
        # 1. Start /fork BEFORE purge begins (acquires writer reservation on fork-race-parent)
        fork_task = asyncio.create_task(
            cli.post(
                "/api/sessions/fork-race-parent/fork",
                headers=env.headers,
                json={"id": "fork-race-child"},
            )
        )
        for _ in range(100):
            if fork_started.is_set():
                break
            await asyncio.sleep(0.01)
        assert fork_started.is_set()
        assert active_session_writer_ids({"fork-race-parent"}) == {"fork-race-parent"}

        # 2. Start purge while /fork is mid-flight; initial lineage ONLY knows fork-race-parent
        purge_task = asyncio.create_task(
            cli.post(
                "/api/sessions/purge-by-tools",
                headers=env.headers,
                json={"tool_names": ["google_gmail_read"]},
            )
        )
        # Wait until purge has fenced fork-race-parent and is waiting on its writer reservation
        for _ in range(100):
            if "fork-race-parent" in adapter._purging_sessions:
                break
            await asyncio.sleep(0.01)
        assert "fork-race-parent" in adapter._purging_sessions

        # 3. Let /fork create fork-race-child (copying parent's messages) and finish
        allow_fork_finish.set()
        fork_resp = await fork_task
        assert fork_resp.status == 201

        # 4. Purge fixpoint re-check MUST discover, fence, drain, and purge BOTH parent AND child!
        purge_resp = await purge_task
        assert purge_resp.status == 200, await purge_resp.text()
        body = await purge_resp.json()

    assert body == {
        "ok": True,
        "purged_session_ids": ["fork-race-child", "fork-race-parent"],
        "purged_session_count": 2,
    }
    assert db.get_session("fork-race-parent") is None
    assert db.get_session("fork-race-child") is None
    assert not parent_files["jsonl"].exists()
    assert db.get_pending_session_purges() == []


@pytest.mark.asyncio
async def test_strict_operation_id_pending_recovery_never_crosses_operations(isolated_env, monkeypatch):
    """Operation A failing with pending rows (op_A, s1) and (op_A, s2):
    a new operation B passing [s1] with purge_id='op_B' (or DELETE /api/sessions/s1) MUST NOT
    pull in or clear (op_A, s2), while retrying purge_id='op_A' recovers and finishes both."""
    env = isolated_env
    db = env.db
    app = _build_app(env.adapter)

    db.create_session("cross-s1", "api_server")
    db.append_message("cross-s1", role="tool", content="mail 1", tool_name="google_gmail_read")
    db.create_session("cross-s2", "api_server")
    db.append_message("cross-s2", role="tool", content="mail 2", tool_name="google_gmail_read")
    s1_files = _seed_session_files(env.home, "cross-s1")
    s2_files = _seed_session_files(env.home, "cross-s2")

    real_unlink = Path.unlink

    def fail_both_jsonl(self, *args, **kwargs):
        if self.name in {"cross-s1.jsonl", "cross-s2.jsonl"}:
            raise OSError("simulated unlink error")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_both_jsonl)
    async with TestClient(TestServer(app)) as cli:
        # 1. Operation A fails -> pending_session_purges has (purge:op_A, cross-s1) and (purge:op_A, cross-s2)
        resp_a1 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "purge_id": "op_A"},
        )
        assert resp_a1.status == 500
        assert db.get_pending_session_purges(operation_id="purge:op_A") == ["cross-s1", "cross-s2"]

        # 2. Restore unlink and run unrelated operation B passing session_ids=["cross-s1"] with purge_id="op_B"
        monkeypatch.setattr(Path, "unlink", real_unlink)
        resp_b = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": [], "session_ids": ["cross-s1"], "purge_id": "op_B"},
        )
        assert resp_b.status == 200, await resp_b.text()
        body_b = await resp_b.json()
        # Operation B ONLY touched cross-s1 — did NOT pull in or delete cross-s2!
        assert body_b == {
            "ok": True,
            "purged_session_ids": ["cross-s1"],
            "purged_session_count": 1,
        }
        assert not s1_files["jsonl"].exists()
        assert s2_files["jsonl"].exists()
        # Operation A's pending batch is STILL intact (composite PK + operation_id-scoped clear!)
        assert db.get_pending_session_purges(operation_id="purge:op_A") == ["cross-s1", "cross-s2"]

        # Also verify DELETE /api/sessions/cross-s1 does NOT pull in (purge:op_A, cross-s2)
        resp_del = await cli.delete("/api/sessions/cross-s1", headers=env.headers)
        assert resp_del.status == 404
        assert s2_files["jsonl"].exists()
        assert db.get_pending_session_purges(operation_id="purge:op_A") == ["cross-s1", "cross-s2"]

        # 3. Retrying purge_id="op_A" recovers and finishes both cross-s1 and cross-s2!
        resp_a2 = await cli.post(
            "/api/sessions/purge-by-tools",
            headers=env.headers,
            json={"tool_names": ["google_gmail_read"], "purge_id": "op_A"},
        )
        assert resp_a2.status == 200, await resp_a2.text()
        body_a2 = await resp_a2.json()
        assert body_a2 == {
            "ok": True,
            "purged_session_ids": ["cross-s1", "cross-s2"],
            "purged_session_count": 2,
        }
        assert not s2_files["jsonl"].exists()
        assert db.get_pending_session_purges(operation_id="purge:op_A") == []
        assert db.get_pending_session_purges() == []
