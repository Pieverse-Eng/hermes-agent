"""A peer DM into a Bot Chat that a Desktop holds open is answered BY that open chat.

``hermes peer dm`` posts to ``/api/sessions/{id}/chat`` on the peer. When the peer's canonical Bot
Chat is open in its Desktop, the Desktop session holds the chat's single-writer lease; running the
turn in the API server beside it made a second writer the open chat never saw. The message now goes
through the owner's mailbox, like local and relayed DMs, and the owner's receipt carries the reply.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter
from hermes_cli.subcommands import peer as peer_mod
from hermes_state import SessionDB
from tools import bot_live_delivery as mailbox

AUTHOR = {"id": "bot:cto", "name": "cto", "is_bot": True}


def _app(adapter):
    app = web.Application()
    app.router.add_post("/api/sessions/{session_id}/chat", adapter._handle_session_chat)
    return app


def _owner_answers(home, reply):
    """What the Desktop's live session does: claim the delivery, run it as its next turn, settle it."""
    def _run():
        owner = mailbox.find_canonical_live_owner(home)
        for _ in range(200):
            claimed = mailbox.claim_pending_delivery(home, owner)
            if claimed is not None:
                mailbox.complete_delivery(home, claimed["delivery_id"], status="settled", reply=reply)
                return
            time.sleep(0.02)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return thread


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "open_in_desktop", "owner_replies", "status", "content", "turn_ran_here"),
    [
        ("bot-chat", True, True, 200, "pong", False),
        ("bot-chat", True, False, 202, None, False),
        ("scratch", True, True, 200, "ran here", True),
        ("bot-chat", False, False, 200, "ran here", True),
    ],
    ids=["open-bot-chat-answers", "open-bot-chat-still-running", "other-session", "bot-chat-not-open"],
)
async def test_a_peer_turn_into_an_open_bot_chat_is_answered_by_its_live_owner(
    tmp_path, monkeypatch, target, open_in_desktop, owner_replies, status, content, turn_ran_here
):
    """Only the canonical Bot Chat's live owner takes the turn; every other session, and a Bot Chat
    nobody holds, still runs here. A turn the owner has not finished inside the wait is reported as
    queued in that chat, never as a failure the sender would resend."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr("tools.bot_mode_dm._LIVE_WAIT_SECONDS", 1.0)
    db = SessionDB(home / "state.db")
    db.create_session("bot-chat", "desktop")
    db.set_session_title("bot-chat", "Bot Chat")
    db.create_session("scratch", "api_server")
    lease = None
    if open_in_desktop:
        from hermes_cli.active_sessions import try_acquire_active_session
        lease, refusal = try_acquire_active_session(
            session_id="bot-chat", surface="desktop", config={}, registry_home=home, track_liveness=True,
            metadata={"live_session_id": "live-1", "bot_live_delivery_consumer": True})
        assert lease is not None and refusal is None
    owner = _owner_answers(home, "pong") if owner_replies and target == "bot-chat" else None
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    try:
        with patch.object(adapter, "_run_agent", AsyncMock(return_value=({"final_response": "ran here"}, {}))) as run:
            async with TestClient(TestServer(_app(adapter))) as cli:
                resp = await cli.post(f"/api/sessions/{target}/chat", json={"message": "ping", "author": AUTHOR})
                body = await resp.json()
        if owner is not None:
            owner.join(5)
        assert resp.status == status, body
        assert run.called is turn_ran_here
        admitted = sorted((home / "runtime" / "bot_live_delivery").glob("*.json"))
        if turn_ran_here:
            assert body["message"]["content"] == content
            assert not admitted
            return
        [record] = [json.loads(path.read_text()) for path in admitted]
        assert (record["message"], record["author"], record["owner"]["live_session_id"]) == ("ping", AUTHOR, "live-1")
        assert body["delivery_id"] == record["delivery_id"]
        if status == 200:
            assert body["message"]["content"] == content
        else:
            assert (body["object"], body["status"]) == ("hermes.session.chat.queued", "queued")
    finally:
        if lease is not None:
            lease.release()
        db.close()


def _sse_events(raw: str) -> list[tuple[str, dict]]:
    events = []
    for frame in raw.split("\n\n"):
        lines = [line for line in frame.splitlines() if line and not line.startswith(":")]
        if lines and lines[0].startswith("event: "):
            events.append((lines[0][7:], json.loads(lines[1][6:])))
    return events


@pytest.mark.asyncio
@pytest.mark.parametrize(("owner_replies", "terminal"), [(True, "assistant.completed"), (False, "run.queued")],
                         ids=["open-bot-chat-answers", "open-bot-chat-still-running"])
async def test_a_streamed_peer_turn_into_an_open_bot_chat_is_answered_by_its_live_owner(
    tmp_path, monkeypatch, owner_replies, terminal
):
    """The SSE sibling of the chat route takes the same door: the owner's receipt arrives as the run's
    single assistant.completed event (or run.queued at the budget) and no turn runs here."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr("tools.bot_mode_dm._LIVE_WAIT_SECONDS", 1.0)
    db = SessionDB(home / "state.db")
    db.create_session("bot-chat", "desktop")
    db.set_session_title("bot-chat", "Bot Chat")
    from hermes_cli.active_sessions import try_acquire_active_session
    lease, refusal = try_acquire_active_session(
        session_id="bot-chat", surface="desktop", config={}, registry_home=home, track_liveness=True,
        metadata={"live_session_id": "live-1", "bot_live_delivery_consumer": True})
    assert lease is not None and refusal is None
    owner = _owner_answers(home, "pong") if owner_replies else None
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    app = web.Application()
    app.router.add_post("/api/sessions/{session_id}/chat/stream", adapter._handle_session_chat_stream)
    try:
        with patch.object(adapter, "_run_agent", AsyncMock(return_value=({"final_response": "ran here"}, {}))) as run:
            async with TestClient(TestServer(app)) as cli:
                resp = await cli.post("/api/sessions/bot-chat/chat/stream", json={"message": "ping", "author": AUTHOR})
                assert resp.status == 200 and resp.content_type == "text/event-stream"
                events = _sse_events(await resp.text())
        if owner is not None:
            owner.join(5)
        assert not run.called
        [record] = [json.loads(p.read_text()) for p in (home / "runtime" / "bot_live_delivery").glob("*.json")]
        assert (record["message"], record["author"]) == ("ping", AUTHOR)
        names = [name for name, _ in events]
        assert names[0] == "run.started" and names[-1] == "done" and terminal in names
        payload = dict(events)[terminal]
        assert payload["delivery_id"] == record["delivery_id"]
        if owner_replies:
            assert payload["content"] == "pong" and "run.completed" in names
        else:
            assert payload["status"] == "queued"
    finally:
        lease.release()
        db.close()


def _runs_app(adapter):
    app = web.Application()
    app.router.add_post("/v1/runs", adapter._handle_runs)
    app.router.add_get("/v1/runs/{run_id}", adapter._handle_get_run)
    app.router.add_post("/v1/runs/{run_id}/stop", adapter._handle_stop_run)
    return app


def _owner_settles(home, *, status, reply="", error="", reason="", after=0.05):
    """The Desktop's live session: claim the delivery, run it, write the receipt."""
    def _run():
        owner = mailbox.find_canonical_live_owner(home)
        for _ in range(200):
            claimed = mailbox.claim_pending_delivery(home, owner)
            if claimed is not None:
                time.sleep(after)
                mailbox.complete_delivery(home, claimed["delivery_id"], status=status, reply=reply,
                                          error=error, reason=reason)
                return
            time.sleep(0.02)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return thread


async def _poll_terminal(cli, run_id, *, until=("completed", "failed", "cancelled"), tries=100):
    status = {}
    for _ in range(tries):
        status = await (await cli.get(f"/v1/runs/{run_id}")).json()
        if status.get("status") in until:
            break
        await asyncio.sleep(0.05)
    return status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "receipt", "stop", "expected", "turn_ran_here"),
    [
        ("bot-chat", ("settled", "pong", "", ""), False, ("completed", "pong"), False),
        ("bot-chat", ("failed", "", "provider said 429", "provider_rate_limit"), False, ("failed", "provider_rate_limit"), False),
        ("bot-chat", None, True, ("cancelled", None), False),
        ("scratch", None, False, ("completed", "ran here"), True),
    ],
    ids=["owner-settles", "owner-fails-with-reason", "stopped-while-queued", "other-session-runs-here"],
)
async def test_a_peer_run_into_an_open_bot_chat_is_driven_by_its_owners_receipt(
    tmp_path, monkeypatch, target, receipt, stop, expected, turn_ran_here
):
    """`peer run` keeps its run_id and `peer status` keeps working, but the turn is the open
    chat's: the owner's receipt is the run's status — reply, classified failure, or a stop that
    ends the run without pretending it reached a turn this process never ran."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HERMES_HOME", str(home))
    db = SessionDB(home / "state.db")
    db.create_session("bot-chat", "desktop")
    db.set_session_title("bot-chat", "Bot Chat")
    db.create_session("scratch", "api_server")
    from hermes_cli.active_sessions import try_acquire_active_session
    lease, refusal = try_acquire_active_session(
        session_id="bot-chat", surface="desktop", config={}, registry_home=home, track_liveness=True,
        metadata={"live_session_id": "live-1", "bot_live_delivery_consumer": True})
    assert lease is not None and refusal is None
    owner = _owner_settles(home, status=receipt[0], reply=receipt[1], error=receipt[2], reason=receipt[3]) if receipt else None
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    ran_here = []

    def _create_agent(**kwargs):
        agent = type("Agent", (), {})()
        agent.run_conversation = lambda *a, **k: (ran_here.append(k.get("task_id")), {"final_response": "ran here"})[1]
        agent.session_prompt_tokens = agent.session_completion_tokens = agent.session_total_tokens = 0
        return agent

    try:
        with patch.object(adapter, "_create_agent", side_effect=_create_agent):
            async with TestClient(TestServer(_runs_app(adapter))) as cli:
                resp = await cli.post("/v1/runs", json={"input": "ping", "session_id": target, "author": AUTHOR})
                body = await resp.json()
                assert resp.status == 202, body
                run_id = body["run_id"]
                if stop:
                    status = await _poll_terminal(cli, run_id, until=("running",))
                    assert status["status"] == "running"
                    assert (await cli.post(f"/v1/runs/{run_id}/stop")).status == 200
                status = await _poll_terminal(cli, run_id)
        if owner is not None:
            owner.join(5)
        assert status["status"] == expected[0], status
        assert bool(ran_here) is turn_ran_here
        admitted = sorted((home / "runtime" / "bot_live_delivery").glob("*.json"))
        if turn_ran_here:
            assert status["output"] == expected[1] and not admitted
            return
        [record] = [json.loads(path.read_text()) for path in admitted]
        assert (record["message"], record["author"], record["owner"]["live_session_id"]) == ("ping", AUTHOR, "live-1")
        assert status["delivery_id"] == record["delivery_id"]
        if expected[0] == "completed":
            assert status["output"] == expected[1] and status["completed"] is True
        elif expected[0] == "failed":
            assert status["reason"] == expected[1] and "429" in status["error"]
        else:
            assert status["interrupted"] is True and status["completed"] is False
            # The stop took the unclaimed turn back: the open chat can no longer pick it up.
            assert (record["status"], record["reason"]) == ("cancelled", "withdrawn")
            assert mailbox.claim_pending_delivery(home, mailbox.find_canonical_live_owner(home)) is None
        assert run_id not in adapter._active_run_tasks, "the run retired like an executor-backed one"
    finally:
        lease.release()
        db.close()



def _open_bot_chat(tmp_path, monkeypatch):
    """A canonical Bot Chat that a Desktop holds open as an advertised delivery consumer."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HERMES_HOME", str(home))
    db = SessionDB(home / "state.db")
    db.create_session("bot-chat", "desktop")
    db.set_session_title("bot-chat", "Bot Chat")
    from hermes_cli.active_sessions import try_acquire_active_session
    lease, refusal = try_acquire_active_session(
        session_id="bot-chat", surface="desktop", config={}, registry_home=home, track_liveness=True,
        metadata={"live_session_id": "live-1", "bot_live_delivery_consumer": True})
    assert lease is not None and refusal is None
    return home, db, lease


def _no_agent(**_kwargs):
    raise AssertionError("a turn aimed at the open Bot Chat must not also run here")


@pytest.mark.asyncio
@pytest.mark.parametrize(("ending", "terminal"), [("stop", "cancelled"), ("shutdown", "interrupted")])
async def test_a_stop_before_the_mailbox_write_keeps_the_turn_from_the_open_bot_chat(
    tmp_path, monkeypatch, ending, terminal
):
    """Pieverse: /stop, or shutdown with its task cancel, lands while the handoff is still looking up
    the live owner. The stop goes first, so the turn is never written and the Desktop has nothing to
    claim, however late the handoff's worker thread resumes."""
    from gateway.platforms import api_server_runs as runs_mod

    home, db, lease = _open_bot_chat(tmp_path, monkeypatch)
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    looking_up, resume, decided = threading.Event(), threading.Event(), threading.Event()
    real_lookup, real_deliver = mailbox.find_canonical_live_owner, runs_mod._LiveHandoff.deliver

    def _held_lookup(profile_home):
        looking_up.set()
        resume.wait(5)
        return real_lookup(profile_home)

    def _deliver(gate, *args):
        try:
            return real_deliver(gate, *args)
        finally:
            decided.set()

    monkeypatch.setattr(mailbox, "find_canonical_live_owner", _held_lookup)
    monkeypatch.setattr(runs_mod._LiveHandoff, "deliver", _deliver)
    try:
        with patch.object(adapter, "_create_agent", side_effect=_no_agent):
            async with TestClient(TestServer(_runs_app(adapter))) as cli:
                resp = await cli.post("/v1/runs", json={"input": "ping", "session_id": "bot-chat", "author": AUTHOR})
                assert resp.status == 202
                run_id = (await resp.json())["run_id"]
                assert await asyncio.to_thread(looking_up.wait, 5)
                task = adapter._active_run_tasks[run_id]
                if ending == "stop":
                    stopped = await cli.post(f"/v1/runs/{run_id}/stop")
                    assert stopped.status == 200 and (await stopped.json())["status"] == "stopping"
                else:
                    adapter.interrupt_active_runs("gateway shutdown")
                    task.cancel()
                resume.set()
                assert await asyncio.to_thread(decided.wait, 5), "the handoff thread never reached the write"
                done, _ = await asyncio.wait({task}, timeout=5)
                assert task in done
                status = await _poll_terminal(cli, run_id, until=(terminal,))
        assert status["status"] == terminal, status
        assert "delivered" not in status
        assert not list((home / "runtime" / "bot_live_delivery").glob("*.json")), "the turn reached the mailbox"
        assert mailbox.claim_pending_delivery(home, real_lookup(home)) is None
        assert run_id not in adapter._active_run_tasks and run_id not in adapter._run_live_handoffs
    finally:
        resume.set()
        lease.release()
        db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["stop", "shutdown"])
async def test_a_turn_the_open_bot_chat_already_claimed_is_reported_as_delivered(tmp_path, monkeypatch, ending):
    """Pieverse: once the Desktop claimed the turn the mailbox cannot recall it. /stop is refused and
    the run keeps following the owner's receipt to its reply; shutdown still ends the run
    ``interrupted``, but its status says the turn was delivered and names the receipt."""
    home, db, lease = _open_bot_chat(tmp_path, monkeypatch)
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    claimed, settle = threading.Event(), threading.Event()

    def _desktop():
        owner = mailbox.find_canonical_live_owner(home)
        for _ in range(250):
            record = mailbox.claim_pending_delivery(home, owner)
            if record is not None:
                claimed.set()
                settle.wait(10)
                mailbox.complete_delivery(home, record["delivery_id"], status="settled", reply="pong")
                return
            time.sleep(0.02)

    desktop = threading.Thread(target=_desktop, daemon=True)
    desktop.start()
    try:
        with patch.object(adapter, "_create_agent", side_effect=_no_agent):
            async with TestClient(TestServer(_runs_app(adapter))) as cli:
                resp = await cli.post("/v1/runs", json={"input": "ping", "session_id": "bot-chat", "author": AUTHOR})
                assert resp.status == 202
                run_id = (await resp.json())["run_id"]
                assert await asyncio.to_thread(claimed.wait, 5)
                assert (await _poll_terminal(cli, run_id, until=("running",)))["status"] == "running"
                [ticket] = (home / "runtime" / "bot_live_delivery").glob("*.json")
                delivered = (True, ticket.stem, "claimed")
                if ending == "stop":
                    refused = await cli.post(f"/v1/runs/{run_id}/stop")
                    assert refused.status == 409
                    assert (await refused.json())["error"]["code"] == "run_delivered_to_live_owner"
                    running = await (await cli.get(f"/v1/runs/{run_id}")).json()
                    assert running["status"] == "running"
                    assert (running["delivered"], running["delivery_id"], running["delivery_status"]) == delivered
                    settle.set()
                    status = await _poll_terminal(cli, run_id)
                    assert (status["status"], status["output"]) == ("completed", "pong")
                else:
                    task = adapter._active_run_tasks[run_id]
                    adapter.interrupt_active_runs("gateway shutdown")
                    task.cancel()
                    done, _ = await asyncio.wait({task}, timeout=5)
                    assert task in done
                    status = adapter._run_statuses[run_id]
                    assert status["status"] == "interrupted", status
                    assert (status["delivered"], status["delivery_id"], status["delivery_status"]) == delivered
                    settle.set()
        desktop.join(5)
        assert mailbox.read_delivery_result(home, ticket.stem)["status"] == "settled"
        assert run_id not in adapter._active_run_tasks and run_id not in adapter._run_live_handoffs
    finally:
        settle.set()
        lease.release()
        db.close()


async def _until(predicate, what):
    for _ in range(500):
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"timed out waiting for {what}")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "settled"),
    [("during-owner-lookup", (False, "not_written")), ("after-the-write", (False, "withdrawn")),
     ("claimed-before-the-worker-frees", (True, "claimed"))],
    ids=["during-owner-lookup", "after-the-write", "claimed-before-the-worker-frees"],
)
async def test_a_second_cancel_while_the_withdrawal_waits_for_a_worker_leaks_no_turn(tmp_path, monkeypatch, case, settled):
    """Pieverse: shutdown cancels the handoff task twice while the only worker thread is busy, so its
    withdrawal is still queued at the second cancel and the run retires (clearing the shutdown mark)
    first. Its durable receipt then says the delivery is ``unconfirmed`` and names it. Once the worker
    frees up, a write that had not happened never happens, one that had is withdrawn, and one the
    Desktop claimed meanwhile stays with it; the receipt is settled to match."""
    from concurrent.futures import ThreadPoolExecutor
    from gateway.platforms import api_server as api_server_mod
    from gateway.platforms import api_server_runs as runs_mod

    home, db, lease = _open_bot_chat(tmp_path, monkeypatch)
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    adapter._session_db = db
    persisted = []
    adapter._run_idempotency_store.close()
    adapter._run_idempotency_store = SimpleNamespace(
        update_status=lambda run_id, status: persisted.append(json.loads(json.dumps(status))), close=lambda: None)
    adapter._run_idempotency_ids.add("run-1")
    loop = asyncio.get_running_loop()
    pool = ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(pool)
    busy, free = threading.Event(), threading.Event()
    real_lookup = mailbox.find_canonical_live_owner

    def _hold_the_worker(*_args):
        busy.set()
        free.wait(5)

    if case == "during-owner-lookup":
        def _held_lookup(profile_home):
            _hold_the_worker()
            return real_lookup(profile_home)
        monkeypatch.setattr(mailbox, "find_canonical_live_owner", _held_lookup)
    queue: asyncio.Queue = asyncio.Queue()
    adapter._run_streams["run-1"] = queue
    launch = runs_mod._RunLaunch(
        adapter, "run-1", queue, "bot-chat", None, True, "ping", [], False, agent_kwargs={},
        request_profile=None, browser_control_principal=None, browser_control_transport_family=None,
        turn_author=AUTHOR)
    try:
        task = asyncio.create_task(runs_mod._execute_run_after_live_handoff(
            adapter, launch, _api_server=api_server_mod))
        adapter._active_run_tasks["run-1"] = task
        if case != "during-owner-lookup":
            await _until(lambda: adapter._run_statuses.get("run-1", {}).get("status") == "running",
                         "the run to follow its mailbox record")
            loop.run_in_executor(None, _hold_the_worker)
        await _until(busy.is_set, "the only worker to be busy")
        queued = pool._work_queue.qsize()
        runs_mod._mark_shutdown_interrupted_runs(adapter, ["run-1"])
        task.cancel()
        await _until(lambda: pool._work_queue.qsize() > queued, "the withdrawal to queue behind the busy worker")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert "run-1" not in adapter._shutdown_interrupted_run_ids, "the run retired before the worker freed up"
        receipt = persisted[-1]
        assert (receipt["status"], receipt["delivery_status"]) == ("interrupted", "unconfirmed")
        assert "delivered" not in receipt
        if case == "claimed-before-the-worker-frees":
            # The Desktop is another process: its claim needs none of this gateway's workers.
            claimed = mailbox.claim_pending_delivery(home, real_lookup(home))
            assert claimed["delivery_id"] == receipt["delivery_id"]
        free.set()
        await loop.run_in_executor(None, lambda: None)  # one worker, FIFO: everything queued before has run
        await _until(lambda: "delivered" in persisted[-1], "the withdrawal to settle the receipt")
        tickets = {path.stem: json.loads(path.read_text()) for path in (home / "runtime" / "bot_live_delivery").glob("*.json")}
        if case == "during-owner-lookup":
            assert tickets == {}, "the late handoff wrote the turn after the run ended"
        else:
            assert list(tickets) == [receipt["delivery_id"]]
            expected = ("claimed", None) if settled[0] else ("cancelled", "withdrawn")
            assert (tickets[receipt["delivery_id"]]["status"], tickets[receipt["delivery_id"]].get("reason")) == expected
        assert mailbox.claim_pending_delivery(home, real_lookup(home)) is None
        final = persisted[-1]
        assert final["status"] == "interrupted" and final["delivery_id"] == receipt["delivery_id"]
        assert (final["delivered"], final["delivery_status"]) == settled
        assert adapter._run_statuses["run-1"] == final
    finally:
        free.set()
        pool.shutdown(wait=True)
        lease.release()
        db.close()

@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_peer_dm_reports_a_turn_queued_in_the_open_bot_chat_as_delivered(monkeypatch, capsys, as_json):
    """The queued answer means the message IS in the peer's open Bot Chat: say so, succeed, and tell
    the sender not to resend, instead of printing ``(no reply)`` as if the turn were empty."""
    monkeypatch.setattr(peer_mod, "_ensure_bot_chat", lambda base, key: "bot-chat")
    monkeypatch.setattr(peer_mod, "_request", lambda url, key, **kw: {
        "object": "hermes.session.chat.queued", "session_id": "bot-chat", "status": "claimed", "delivery_id": "d" * 32})

    code = peer_mod._peer_dm(SimpleNamespace(json=as_json), "hello", "mini", None, "http://peer:8642", "key")
    out = capsys.readouterr().out

    assert code == 0
    assert "(no reply)" not in out
    if as_json:
        assert json.loads(out) == {"peer": "mini", "profile": None, "session_id": "bot-chat",
                                   "status": "claimed", "delivery_id": "d" * 32}
    else:
        assert "went into that chat (session bot-chat)" in out and "Do NOT resend" in out


@pytest.mark.asyncio
async def test_gateway_shutdown_reports_a_live_owned_run_as_interrupted(tmp_path):
    """A `peer run` whose turn is a live Bot Chat's is still a run of THIS gateway: shutdown publishes
    ``interrupted`` and the task cancel that follows must not rewrite it as a bare ``cancelled``."""
    from gateway.platforms import api_server_runs as runs_mod

    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    queue: asyncio.Queue = asyncio.Queue()
    adapter._run_streams["run-1"] = queue
    launch = runs_mod._RunLaunch(
        adapter, "run-1", queue, "bot-chat", None, True, "ping", [], False, agent_kwargs={},
        request_profile=None, browser_control_principal=None, browser_control_transport_family=None)
    waiting = asyncio.Event()

    async def _receipt_never_arrives(*_a, **_k):
        waiting.set()
        await asyncio.sleep(3600)

    with patch("tools.bot_live_delivery.await_delivery_async", _receipt_never_arrives):
        task = asyncio.create_task(runs_mod._execute_run_via_live_owner(
            adapter, launch, tmp_path, {"delivery_id": "d" * 32, "status": "queued"}, _api_server=None))
        adapter._active_run_tasks["run-1"] = task
        await asyncio.wait_for(waiting.wait(), 5)
        runs_mod._mark_shutdown_interrupted_runs(adapter, ["run-1"])
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    status = adapter._run_statuses["run-1"]
    assert status["status"] == "interrupted"
    assert status["error"] == "Gateway shutdown interrupted the run."
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert [e["event"] for e in events if e] == ["run.interrupted"]
