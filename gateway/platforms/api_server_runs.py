"""Durable ``/v1/runs`` admission, status, events, and control handlers."""

import asyncio
import hashlib
import json
import logging
import os
import threading
import time
import uuid
from collections import deque
from contextlib import ExitStack, suppress
from contextvars import copy_context
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from aiohttp import web
except ImportError:
    web = None  # type: ignore[assignment]
try:
    from aiohttp.web_request import RequestKey
except ImportError:
    # Separate block: aiohttp < 3.14 lacks RequestKey, and a shared except
    # would reset the already-imported ``web`` to None (500 on POST /v1/runs).
    RequestKey = None  # type: ignore[assignment,misc]

from gateway.owner_chat import OwnerChatBinding, owner_chat_scope, verify_owner_request
from gateway.owner_chat_attachments import Attachment, AttachmentError, inference_attachment_prefix, pin_attachments
from gateway.platforms.api_server_room_grants import _json_error, _room_grant_error_response
from gateway.platforms.api_server_run_idempotency import TERMINAL_STATUSES
from gateway.platforms.api_server_tool_payloads import safe_tool_value as _safe_tool_value


logger = logging.getLogger("gateway.platforms.api_server")

# Executor-thread lifetime for API-server agent turns (#116535). The handler-side
# ``_inflight_agent_runs`` count in api_server.py drops in the handler's ``finally`` when the
# handler task is cancelled (disconnect/shutdown) while the executor thread behind
# ``run_in_executor`` keeps running -- so the shutdown close gate cannot rely on it. This
# module-level count is taken on the submitting thread before ``run_in_executor`` and released
# in the worker thread's own ``finally``, which also keeps it visible past ``adapters.clear()``.
_API_WORKER_LOCK = threading.Lock()
_API_WORKER_LIVE = 0


def api_worker_live_count() -> int:
    """Executor threads still inside an API-server agent turn (``_run_agent`` and ``/v1/runs``)."""
    with _API_WORKER_LOCK:
        return _API_WORKER_LIVE


def _submit_api_worker(loop, fn):
    """``loop.run_in_executor(None, fn)`` with the worker-lifetime count held for the submission.

    Increment on the submitting (handler) thread so the count is live before the worker can
    exit; decrement in the worker thread's own ``finally`` so handler cancellation cannot drop
    it early. When submission itself fails (default executor already shut down during quiesce
    -> RuntimeError) the worker never runs, so the count is released here instead — a leaked
    count would make the shutdown close gate skip the SessionDB close for the process lifetime.
    """
    global _API_WORKER_LIVE
    with _API_WORKER_LOCK:
        _API_WORKER_LIVE += 1

    def _counted():
        try:
            return fn()
        finally:
            global _API_WORKER_LIVE
            with _API_WORKER_LOCK:
                _API_WORKER_LIVE -= 1

    try:
        return loop.run_in_executor(None, _counted)
    except BaseException:
        with _API_WORKER_LOCK:
            _API_WORKER_LIVE -= 1
        raise


async def _await_executor_completion(future: "asyncio.Future[Any]", on_cancel: Optional[Callable[[], None]] = None) -> Any:
    """Preserve worker residency until executor work has actually stopped."""
    cancelled = False
    while not future.done():
        try:
            await asyncio.shield(future)
        except asyncio.CancelledError:
            # Repeated cancellation must not punch through this wait. Cancelling
            # an executor Future does not stop its thread, and residency belongs
            # to that real worker rather than to its request wrapper.
            first_cancel = not cancelled
            cancelled = True
            if first_cancel and on_cancel is not None:
                try:
                    on_cancel()
                except Exception:
                    logger.exception("Executor cancellation notification failed; preserving worker residency")
        except Exception:
            if cancelled:
                raise asyncio.CancelledError
            raise
    if cancelled:
        # Retrieve a worker exception before preserving the caller's cancellation.
        try:
            future.result()
        except Exception:
            pass
        raise asyncio.CancelledError
    return future.result()


_RUN_STREAM_SUBSCRIBER_OVERFLOW = object()
_RUN_STREAM_WRITE_TIMEOUT = 5.0


class _RunStream:
    """Sequence and retain one run's events while fanning out to SSE clients."""

    BACKLOG_LIMIT = 1000
    SUBSCRIBER_QUEUE_LIMIT = 256

    def __init__(self) -> None:
        self.subscribers: set[asyncio.Queue] = set()
        self.backlog: deque[tuple[int, Optional[Dict[str, Any]]]] = deque(
            maxlen=self.BACKLOG_LIMIT
        )
        self.next_seq = 0
        self.terminal = False

    def put_nowait(self, event: Optional[Dict[str, Any]]) -> None:
        if self.terminal:
            return
        seq = self.next_seq
        self.next_seq += 1
        self.backlog.append((seq, event))
        if event is None:
            self.terminal = True
        for queue in list(self.subscribers):
            try:
                queue.put_nowait((seq, event))
            except asyncio.QueueFull:
                self.detach(queue)
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait((seq, _RUN_STREAM_SUBSCRIBER_OVERFLOW))

    def attach(
        self, last_seq: int = -1
    ) -> tuple[asyncio.Queue, list[tuple[int, Optional[Dict[str, Any]]]]]:
        replay = [(seq, event) for seq, event in self.backlog if seq > last_seq]
        # Headroom for events produced while the replay is still being written.
        queue: asyncio.Queue = asyncio.Queue(maxsize=self.SUBSCRIBER_QUEUE_LIMIT + len(replay))
        self.subscribers.add(queue)
        return queue, replay

    def detach(self, queue: asyncio.Queue) -> None:
        self.subscribers.discard(queue)


_ROOM_RETENTION_REQUEST_KEY = (
    RequestKey("hermes.room_run_retention_until", float) if RequestKey is not None
    else "hermes.room_run_retention_until")
# Forwarded subagent lifecycle fields; free-text ones are secret-redacted.
_SUBAGENT_EVENT_KEYS = (
    "goal", "task_count", "task_index", "subagent_id", "child_session_id", "delegation_id", "parent_id",
    "depth", "model", "tool_count", "status", "summary", "duration_seconds", "input_tokens",
    "output_tokens", "reasoning_tokens", "api_calls", "cost_usd", "files_read", "files_written",
    "output_tail")
_SUBAGENT_TEXT_KEYS = ("goal", "summary", "output_tail")
# Terminal usage payload: (wire key, agent attribute), in wire order. Cache reads ride along so a
# cost poller does not book them as full-price input (#102101).
_USAGE_FIELDS = (
    ("input_tokens", "session_prompt_tokens"), ("output_tokens", "session_completion_tokens"),
    ("total_tokens", "session_total_tokens"), ("cache_read_tokens", "session_cache_read_tokens"),
    ("cache_write_tokens", "session_cache_write_tokens"))
# Tool-progress event -> SSE payload fields (tool_name, preview, kwargs); key order is wire format.
_FIXED_EVENT_FIELDS = {
    "tool.started": lambda tool, preview, kw: {"tool": tool, "preview": preview},
    "tool.completed": lambda tool, preview, kw: {
        "tool": tool, "duration": round(kw.get("duration", 0), 3), "error": kw.get("is_error", False)},
    "reasoning.available": lambda tool, preview, kw: {"text": preview or ""}}
_TOOL_COMPLETED_PREVIEW_MAX_CHARS = 500


def _tool_completed_preview(result: Any, redact_sensitive_text: Callable[..., str]) -> str:
    """Bounded, secret-redacted result summary for the public run stream — redacted BEFORE
    truncation so a cut never leaves a secret's prefix on the wire."""
    if result is None:
        return ""
    text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
    preview = redact_sensitive_text(text, force=True)
    limit = _TOOL_COMPLETED_PREVIEW_MAX_CHARS
    return preview if len(preview) <= limit else preview[: limit - 3] + "..."


def _remember_room_retention(request: "web.Request", claims: dict[str, Any]) -> None:
    value = float(claims.get("status_expires_at") or claims.get("expires_at") or 0)
    try:
        request[_ROOM_RETENTION_REQUEST_KEY] = value
    except (AttributeError, TypeError):
        setattr(request, "_hermes_room_run_retention_until", value)


def _room_retention_until(request: "web.Request") -> float:
    try:
        value = request.get(_ROOM_RETENTION_REQUEST_KEY, 0)
    except AttributeError:
        value = getattr(request, "_hermes_room_run_retention_until", 0)
    return max(0.0, float(value or 0))


def _run_event(run_id: str, name: str, **fields: Any) -> Dict[str, Any]:
    """Build one SSE event payload (key order is part of the wire format)."""
    return {"event": name, "run_id": run_id, "timestamp": time.time(), **fields}


def terminal_run_status(result: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Map a ``run_conversation`` result to its terminal run status and the wire fields every
    terminal event/status carries. An interrupted turn is ``cancelled``; a turn that ended
    without finishing (``failed``, ``partial``, or ``completed=False`` such as the iteration
    budget) is ``failed``, so ``completed: true`` never rides next to ``partial: true``."""
    interrupted = bool(result.get("interrupted"))
    finished = (
        not interrupted and not result.get("failed") and not result.get("partial")
        and result.get("completed") is not False
    )
    status = "cancelled" if interrupted else "completed" if finished else "failed"
    fields: Dict[str, Any] = {
        "completed": finished, "partial": bool(result.get("partial")), "interrupted": interrupted,
    }
    if not finished and result.get("turn_exit_reason"):
        fields["turn_exit_reason"] = str(result["turn_exit_reason"])
    if result.get("pending_steer"):
        # Undelivered steer text rides on every terminal event/status for client replay.
        fields["pending_steer"] = result["pending_steer"]
    return status, fields


def _run_not_found(_openai_error, run_id: str) -> "web.Response":
    return _json_error(_openai_error, f"Run not found: {run_id}", code="run_not_found", status=404)


def _uses_room_run_auth(self, request: "web.Request") -> bool:
    return request.path.endswith("/v1/runs") and bool(self._room_grant_token(request))


def _initialize_run_state(self, *, store_factory) -> None:
    """Initialize adapter-owned durable and live ``/v1/runs`` state."""
    self._run_idempotency_store = store_factory()
    self._run_owner_pid = os.getpid()
    try:
        from gateway.status import get_process_start_time
        self._run_owner_started = int(get_process_start_time(self._run_owner_pid) or 0)
    except Exception:
        self._run_owner_started = 0
    # All keyed by run_id: SSE queues (+creation time for the TTL sweep), connected
    # subscribers, live agent/task refs for cooperative stop (the executor thread may
    # outlive the request, hence the separate stopping set), pollable statuses, and
    # approval session keys (approval core resolves by session key, clients by run_id).
    self._run_idempotency_ids: set[str] = set()
    self._run_stream_subscribers: set[str] = set()
    self._stopping_run_ids: set[str] = set()
    self._shutdown_interrupted_run_ids: set[str] = set()
    self._run_shutdown_requested_at: Optional[float] = None
    # Pieverse: live host-tool brokers of authenticated runs (run_id -> HostToolBroker).
    self._run_host_tools: Dict[str, Any] = {}
    # Pieverse: handoff gates of runs offered to a live Bot Chat owner (run_id -> _LiveHandoff).
    self._run_live_handoffs: Dict[str, "_LiveHandoff"] = {}
    (
        self._run_owners, self._run_streams, self._run_streams_created, self._active_run_agents,
        self._active_run_tasks, self._run_statuses, self._run_approval_sessions,
    ) = ({} for _ in range(7))


def _http_routes(self) -> list[tuple[str, str, Any]]:
    return [
        ("POST", "/v1/runs", self._handle_runs),
        ("POST", "/v1/room-runs", self._handle_room_runs),
        ("GET", "/v1/room-memory/{squad_id}/{seat_id}", self._handle_room_memory_read),
        ("DELETE", "/v1/room-memory/{squad_id}/{seat_id}", self._handle_room_memory_delete),
        ("POST", "/v1/runs/lookup", self._handle_run_lookup),
        ("GET", "/v1/runs/{run_id}", self._handle_get_run),
        ("GET", "/v1/runs/{run_id}/events", self._handle_run_events),
        ("POST", "/v1/runs/{run_id}/approval", self._handle_run_approval),
        ("POST", "/v1/runs/{run_id}/clarify", self._handle_run_clarify),
        ("POST", "/v1/runs/{run_id}/host-tools/{call_id}/result", self._handle_host_tool_result),
        ("POST", "/v1/runs/{run_id}/steer", self._handle_steer_run),
        ("POST", "/v1/runs/{run_id}/stop", self._handle_stop_run)]


def _idempotency_capabilities(self, *, store_type) -> dict[str, Any]:
    return {
        "supported": True,
        "durable": self._run_idempotency_store.durable,
        "retention_seconds": store_type.RETENTION_SECONDS}


def _close_run_state(self) -> None:
    try:
        if getattr(self, "_run_idempotency_store", None) is not None:
            self._run_idempotency_store.close()
    except Exception:
        logger.debug("Failed to close run idempotency store for %s", self.name, exc_info=True)


def _set_run_status(self, run_id: str, status: str, **fields: Any) -> Dict[str, Any]:
    """Update pollable run status without exposing private agent objects."""
    now = time.time()
    current = self._run_statuses.get(run_id, {})
    previous_status = str(current.get("status") or "")
    field_names = set(fields)
    current.update({"object": "hermes.run", "run_id": run_id, "status": status, "updated_at": now})
    current.setdefault("created_at", fields.pop("created_at", now))
    current.update(fields)
    shutdown_requested_at = getattr(self, "_run_shutdown_requested_at", None)
    if shutdown_requested_at is not None and status not in TERMINAL_STATUSES:
        current.setdefault("shutdown_requested_at", shutdown_requested_at)
    if status != "waiting_for_approval":
        current.pop("approval", None)
    self._run_statuses[run_id] = current
    should_persist = (
        status != previous_status
        or status in TERMINAL_STATUSES
        or bool(field_names & {
            "output", "error", "usage", "pending_steer", "session_id", "shutdown_requested_at"}))
    if run_id in self._run_idempotency_ids and should_persist:
        try:
            self._run_idempotency_store.update_status(run_id, current)
        except Exception:
            logger.exception("[api_server] failed to persist idempotent run status %s", run_id)
    return current


def _mark_shutdown_interrupted_runs(self, run_ids) -> None:
    """Publish the shutdown outcome before cooperative interruption can race teardown."""
    for run_id in run_ids:
        self._shutdown_interrupted_run_ids.add(run_id)
        self._set_run_status(
            run_id,
            "interrupted",
            error="Gateway shutdown interrupted the run.",
            last_event="run.interrupted",
        )


def _mark_shutdown_requested(self) -> int:
    """Persist when gateway shutdown began without changing the run state vocabulary."""
    shutdown_requested_at = getattr(self, "_run_shutdown_requested_at", None)
    if shutdown_requested_at is None:
        shutdown_requested_at = time.time()
        self._run_shutdown_requested_at = shutdown_requested_at
    marked = 0
    for run_id, current in list(self._run_statuses.items()):
        if current.get("status") in TERMINAL_STATUSES or "shutdown_requested_at" in current:
            continue
        self._set_run_status(
            run_id, str(current.get("status") or "running"),
            shutdown_requested_at=shutdown_requested_at)
        marked += 1
    return marked


def _make_run_event_callback(self, run_id: str, loop: "asyncio.AbstractEventLoop", *, _api_server):
    """Return a callback that pushes structured events to the run SSE queue."""
    redact_sensitive_text = _api_server.redact_sensitive_text

    def _push(event: Dict[str, Any]) -> None:
        self._set_run_status(
            run_id, self._run_statuses.get(run_id, {}).get("status", "running"), last_event=event.get("event"))
        q = self._run_streams.get(run_id)
        if q is not None:
            with suppress(Exception):
                loop.call_soon_threadsafe(q.put_nowait, event)

    def _callback(event_type: str, tool_name: str = None, preview: str = None, args=None, **kwargs):
        # _thinking / subagent.tool / subagent_progress are deliberately dropped (UI noise);
        # lifecycle boundaries must land so clients can observe delegate_task failures.
        fields = _FIXED_EVENT_FIELDS.get(event_type)
        if fields is not None:
            event_fields = fields(tool_name, preview, kwargs)
            if event_type == "tool.completed":
                event_fields["preview"] = _tool_completed_preview(
                    kwargs.get("result"), redact_sensitive_text)
            if event_type in {"tool.started", "tool.completed"} and kwargs.get("tool_call_id"):
                # Pieverse: exact native tool identity, sanitized args and (on completion) the
                # sanitized result, so overlapping same-name calls stay correlated.
                event_fields.update(tool_call_id=kwargs["tool_call_id"], args=args)
                if event_type == "tool.completed":
                    event_fields["result"] = kwargs.get("result")
            _push(_run_event(run_id, event_type, **event_fields))
        elif event_type in {"subagent.start", "subagent.complete"}:
            event = _run_event(run_id, event_type)
            if preview is not None:
                event["preview"] = redact_sensitive_text(str(preview), force=True)
            for key in _SUBAGENT_EVENT_KEYS:
                value = kwargs.get(key)
                if value is not None:
                    # Free text may carry child tool output: force secret redaction on this public stream.
                    redact = key in _SUBAGENT_TEXT_KEYS and isinstance(value, str)
                    event[key] = redact_sensitive_text(value, force=True) if redact else value
            _push(event)

    return _callback


def _room_permission_for(request: "web.Request") -> str:
    if request.path.endswith("/stop"):
        return "stop"
    if request.path.endswith("/approval"):
        return "approve"
    return "status" if request.method == "GET" else "dispatch"


def _run_idempotency_scope(self, request: "web.Request", *, _api_server) -> str:
    """Opaque auth/profile namespace; never persist bearer credentials."""
    if self._room_grant_token(request):
        claims = self._room_grant_claims(request, permission=_room_permission_for(request))
        _remember_room_retention(request, claims)
        parts = (claims[k] for k in (
            "room_id", "home_install_id", "authority_gateway_id", "authority_epoch",
            "member_id", "target_install_id", "target_profile"))
    else:
        parts = (_api_server._api_request_profile.get() or "default",
                 self._expected_api_key() or "unauthenticated-test-listener")
    return hashlib.sha256("\0".join(map(str, parts)).encode()).hexdigest()


def _check_run_auth(self, request: "web.Request", *, permission: str, _api_server) -> "web.Response | None":
    if not self._room_grant_token(request):
        return self._check_auth(request)
    try:
        self._room_grant_claims(request, permission=permission)
    except Exception as exc:
        return _room_grant_error_response(exc, _openai_error=_api_server._openai_error)
    return None


def _owner_alive(owner_pid: int, owner_started: int) -> bool:
    """True when the recorded owner pid still exists and is the same process incarnation."""
    try:
        from gateway.status import _pid_exists, get_process_start_time, start_time_fingerprints_match
        return owner_pid > 0 and bool(_pid_exists(owner_pid)) and (
            not owner_started
            or start_time_fingerprints_match(owner_started, get_process_start_time(owner_pid) or 0))
    except Exception:
        return False


def _local_run_status(self, run_id: str) -> Dict[str, Any] | None:
    """Return authoritative local state, excluding another worker's snapshot.

    A status hydrated from another worker is only a snapshot: refresh it from storage until
    terminal so completion and owner death cannot stay cached away."""
    status = self._run_statuses.get(run_id)
    if status is not None and (
        run_id in self._active_run_tasks
        or run_id not in self._run_idempotency_ids
        or status.get("status") in TERMINAL_STATUSES
    ):
        return status
    return None


def _load_durable_run_status(self, scope: str, run_id: str, retention_until: float = 0) -> Dict[str, Any] | None:
    """Read and reconcile storage without accessing event-loop-owned caches."""
    record = self._run_idempotency_store.status_for_run(scope, run_id, retention_until=retention_until)
    if record is None:
        return None
    status = dict(record["status"])
    if status.get("status") not in TERMINAL_STATUSES and not _owner_alive(
        int(record.get("owner_pid") or 0), int(record.get("owner_started") or 0)):
        # Re-read under the write lock: an owner that saved its final result before exiting wins.
        status = self._run_idempotency_store.interrupt_if_unsettled(
            scope, run_id, "The gateway restarted before this run settled.")
    return status


def _cache_durable_run_status(self, scope: str, run_id: str, status: Dict[str, Any] | None) -> Dict[str, Any] | None:
    owner = self._run_owners.get(run_id)
    if owner is not None and owner != scope:
        return None
    # A local run may have completed while a durable read was in flight.
    local = _local_run_status(self, run_id)
    if local is not None:
        return local
    if status is not None:
        self._run_statuses[run_id] = status
        self._run_owners[run_id] = scope
        self._run_idempotency_ids.add(run_id)
    return status


def _durable_run_status(self, request: "web.Request", run_id: str) -> Dict[str, Any] | None:
    """Hydrate a scoped run status and fail stale owners closed."""
    # The scope (a room-grant decode) is derived only when it is needed, as upstream does:
    # an ownerless, non-durable local status is returned without it.
    scope = None
    owner = self._run_owners.get(run_id)
    if owner is not None:
        scope = self._run_idempotency_scope(request)
        if owner != scope:
            return None
    local = _local_run_status(self, run_id)
    if local is not None:
        if run_id in self._run_idempotency_ids:
            scope = scope or self._run_idempotency_scope(request)
            self._run_idempotency_store.extend_retention(scope, run_id, _room_retention_until(request))
        return local
    scope = scope or self._run_idempotency_scope(request)
    return _cache_durable_run_status(
        self, scope, run_id, _load_durable_run_status(self, scope, run_id, _room_retention_until(request)))


async def _durable_run_status_async(self, request: "web.Request", run_id: str) -> Dict[str, Any] | None:
    """``_durable_run_status`` with the storage read (and owner reconciliation) off the event loop."""
    scope = self._run_idempotency_scope(request)
    owner = self._run_owners.get(run_id)
    if owner is not None and owner != scope:
        return None
    local = _local_run_status(self, run_id)
    if local is not None:
        return local
    status = await asyncio.to_thread(
        _load_durable_run_status, self, scope, run_id, _room_retention_until(request))
    return _cache_durable_run_status(self, scope, run_id, status)


def _resolve_conversation_history(
    self, body: dict, raw_input: Any, *, _openai_error
) -> "tuple[List[Dict[str, str]], Any, Any, web.Response | None]":
    """Return ``(history, instructions, stored_session_id, error)``; precedence:
    ``conversation_history`` > ``previous_response_id`` chain > all-but-last ``input`` messages."""
    instructions = body.get("instructions")
    previous_response_id = body.get("previous_response_id")
    conversation_history: List[Dict[str, str]] = []
    raw_history = body.get("conversation_history")
    if raw_history:
        if not isinstance(raw_history, list):
            return [], instructions, None, _json_error(
                _openai_error, "'conversation_history' must be an array of message objects", status=400)
        for i, entry in enumerate(raw_history):
            if not isinstance(entry, dict) or {"role", "content"} - set(entry):
                return [], instructions, None, _json_error(
                    _openai_error, f"conversation_history[{i}] must have 'role' and 'content' fields",
                    status=400)
            conversation_history.append({"role": str(entry["role"]), "content": str(entry["content"])})
        if previous_response_id:
            logger.debug("Both conversation_history and previous_response_id provided; using conversation_history")
    stored_session_id = None
    if not conversation_history and previous_response_id:
        stored = self._current_response_store().get(previous_response_id)
        if stored:
            conversation_history = list(stored.get("conversation_history", []))
            stored_session_id = stored.get("session_id")
            if instructions is None:
                instructions = stored.get("instructions")
    if not conversation_history and isinstance(raw_input, list) and len(raw_input) > 1:
        for msg in raw_input[:-1]:
            if isinstance(msg, dict) and msg.get("role") and msg.get("content"):
                content = msg["content"]
                if isinstance(content, list):  # flatten multi-part content blocks to text
                    content = " ".join(p.get("text", "") for p in content
                                       if isinstance(p, dict) and p.get("type") == "text")
                conversation_history.append({"role": msg["role"], "content": str(content)})
    return conversation_history, instructions, stored_session_id, None


def _accepted_response(run_id: str, status: str, gateway_session_key, *, replayed: bool) -> "web.Response":
    """202 admission response; replays are flagged via ``Idempotency-Replayed``."""
    headers = {"Idempotency-Replayed": "true"} if replayed else {}
    if gateway_session_key:
        headers["X-Hermes-Session-Key"] = gateway_session_key
    return web.json_response(
        {"run_id": run_id, "status": status, "replayed": replayed}, status=202, headers=headers)


def _replay_or_conflict(self, request, outcome, record, gateway_session_key, _openai_error) -> "web.Response":
    """409 for a fingerprint conflict, else a 202 replay of the already-admitted run."""
    if outcome == "conflict":
        return _json_error(
            _openai_error, "Idempotency-Key was already used with a different request payload",
            code="idempotency_key_conflict", status=409)
    original_id = str(record["run_id"])
    status = self._durable_run_status(request, original_id) or record["status"]
    return _accepted_response(original_id, status.get("status", "queued"), gateway_session_key, replayed=True)


@dataclass(slots=True)
class _RunLaunch:
    """State for an admitted run's background task; contextvars are captured here
    because the task outlives the request (and its middleware profile scope)."""

    owner: Any
    run_id: str
    queue: "_RunStream"
    session_id: str
    gateway_session_key: Optional[str]
    declared_selected: bool
    user_message: str
    conversation_history: List[Dict[str, str]]
    # #98619: only continuation paths that reload session history may grant wake authority —
    # a previous_response_id continuation consumes its ResponseStore snapshot instead, and a
    # caller-supplied conversation_history is authoritative for the turn; neither consumes a
    # SessionDB delivery row, so both stay default-denied.
    session_history_delivery: bool
    agent_kwargs: dict  # ``_create_agent`` keyword arguments (prompt, model overrides, route, room policy)
    request_profile: Any
    browser_control_principal: Any
    browser_control_transport_family: Any
    turn_author: Optional[Dict[str, Any]] = None  # memory-attribution label only; grants nothing
    # Pieverse hosted-run bindings, all validated at admission from the request body.
    idempotency_key: str = ""
    # A named session continued without caller history reloads it after lease admission.
    native_session_continuation: bool = False
    interaction_context: Optional[Dict[str, Any]] = None
    publication_ack: bool = False
    host_tool_names: Tuple[str, ...] = ()
    room_memory_ids: Optional[Tuple[str, str]] = None
    owner_binding: Optional[OwnerChatBinding] = None
    attachments: tuple[Attachment, ...] = ()

    @property
    def approval_session_key(self) -> str:
        # Isolated per run: session ids are conversation scopes, not authorization namespaces.
        return self.run_id

    def put_event(self, event: Optional[Dict]) -> None:
        """Enqueue only while this run still owns live transport state."""
        if self.owner._run_streams.get(self.run_id) is self.queue:
            self.queue.put_nowait(event)


def _forget_run(self, run_id: str, *tables) -> None:
    """Drop *run_id* from the given run-keyed dicts/sets, then release its owner stamp."""
    for table in tables:
        (table.discard if isinstance(table, set) else lambda k: table.pop(k, None))(run_id)
    self._release_run_owner_if_forgotten(run_id)


def _retire_live_run(self, run_id: str) -> None:
    """Retire agent/task/approval control state once the executor-backed task is done."""
    _forget_run(self, run_id, self._active_run_agents, self._active_run_tasks, self._run_approval_sessions,
                self._stopping_run_ids, self._shutdown_interrupted_run_ids, self._run_live_handoffs)


def _drop_run_transport(self, run_id: str) -> None:
    _forget_run(self, run_id, self._run_streams, self._run_streams_created)


async def _resolve_live_session_id(self, session_id: str, *, strict: bool = False) -> str:
    """Adopt the live compression-continuation tip for a client-addressed session (#98619):
    a /v1/runs run bound to a pre-rotation id would otherwise load a stale history slice and
    write its turn into the closed parent (CompressionSessionClosedError). Same canonical
    resolution ``/api/sessions/{id}/messages`` reads use; fails open to the original id.

    Pieverse: ``strict`` re-raises a resolver failure instead. A native continuation would
    otherwise load and extend the pre-compression session whenever its rows are still readable;
    its caller answers ``503 session_db_unavailable`` before any run or idempotency key exists."""
    db = await self._ensure_session_db_async()
    resolver = getattr(db, "resolve_resume_session_id", None) if db is not None else None
    if not callable(resolver):
        return session_id
    try:
        resolved = await asyncio.to_thread(resolver, session_id)
    except Exception:
        if strict:
            raise
        logger.debug("/v1/runs live-session resolve failed for %s", session_id, exc_info=True)
        return session_id
    return str(resolved) if resolved else session_id


async def run_internal_session_turn(self, *, session_id: str, text: str, profile: str,
                                notification_category: str = "result", _api_server) -> None:
    """Run one background wake turn against a raw session id IN-PROCESS (no HTTP, no API key).

    The HTTP wake self-post cannot serve a multiplexed *served* profile: ``/p/<profile>/`` on
    the shared listener authenticates with that profile's own ``API_SERVER_KEY`` — which a
    route-only profile legitimately does not have — while an unprefixed self-post would resume
    the session in the DEFAULT profile's store. ``gateway.wake`` therefore runs the turn here,
    inside the owner profile's runtime scope (the session DB, model resolution and tool policy
    all follow the ambient scope), with ``profile`` naming the profile the caller proved owns
    the session — never derived here, so a missing proof cannot silently become the default.
    Raises on failure so the caller can rewind its cursor: a draining gateway fails at once
    (the HTTP self-post's 503) while a saturated concurrent-run cap is retried with the same
    backoff the HTTP self-post uses for a 429.
    """
    from gateway.wake import _RETRY_DELAYS_SECONDS
    profile = (profile or "").strip()
    if not profile:
        raise ValueError("run_internal_session_turn requires the owning profile")
    token = _api_server._api_request_profile.set(profile)
    attempts = 1 + len(_RETRY_DELAYS_SECONDS)
    last_err: Optional[BaseException] = None
    try:
        for attempt in range(attempts):
            if attempt:
                await asyncio.sleep(_RETRY_DELAYS_SECONDS[attempt - 1])
            if self._draining_response() is not None:
                raise RuntimeError(
                    f"internal wake refused for session {session_id}: the gateway is draining")
            # Transient: the cap clears on its own, exactly as the HTTP self-post's 429 does.
            if self._concurrency_limited_response() is not None:
                last_err = RuntimeError(
                    "internal wake deferred: the API server is at its concurrent-run cap")
                logger.warning("%s; attempt %d/%d", last_err, attempt + 1, attempts)
                continue
            # #98619/#13437: adopt the live continuation tip first, the same canonical
            # resolution the HTTP self-post consumes — a compressed origin must be woken on the
            # transcript that is actually live, never the retired parent slice.
            resolved = await _resolve_live_session_id(self, session_id)
            session, err = await self._get_existing_session_or_404(resolved)
            if err is not None or not session:
                raise RuntimeError(
                    f"internal wake target session {resolved!r} is not in the active profile store")
            if await self._room_session_refusal(resolved) is not None:
                raise RuntimeError("Room sessions require their authenticated run policy")
            history = await self._conversation_history_for_session(resolved)
            # Same route resolution as the HTTP self-post (/v1/chat/completions): a model_routes
            # alias for the virtual model applies to the wake turn too.
            route, overrides, err = self._select_request_route(
                {"model": self._model_name}, session_id=resolved, gateway_session_key=None,
                model_alias=self._model_name)
            if err is not None:
                raise RuntimeError(f"internal wake route conflict for session {resolved!r}")
            await self._run_agent(
                user_message=text, conversation_history=history, session_id=resolved,
                gateway_session_key=None, **overrides, route=route, requested_runtime={},
                route_source="global", session_history_delivery="1",
                notification_category=notification_category,
            )
            return
        raise RuntimeError(
            f"internal wake gave up for session {session_id} after {attempts} attempts: {last_err}")
    finally:
        if token is not None:
            _api_server._api_request_profile.reset(token)


async def _pin_request_attachments(pins, binding, ids):
    # File acquisition may still run in the executor after the HTTP request is cancelled.
    # Join it before the request exits its stack, including on repeated cancellation.
    return await _await_executor_completion(asyncio.create_task(asyncio.to_thread(pin_attachments, pins, binding, ids)))


async def _handle_runs(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs — start an agent run, return run_id immediately."""
    with ExitStack() as pins:
        return await _admit_run(self, request, pins, _api_server=_api_server)


async def _admit_run(self, request, pins, *, _api_server):
    _openai_error = _api_server._openai_error
    # Long-term memory scope header (see chat_completions for details).
    gateway_session_key, key_err = self._parse_session_key_header(request)
    if key_err is not None:
        return key_err
    try:
        body = await request.json()
    except Exception:
        return _json_error(_openai_error, "Invalid JSON", status=400)
    # Preserve the actual caller text before any route normalization or inference enrichment.
    submitted_text = body.get("input") if isinstance(body, dict) else None
    body, room_error = await self._normalize_room_dispatch(request, body)
    if room_error is not None:
        return room_error
    if not isinstance(body, dict):
        return _json_error(_openai_error, "Request body must be a JSON object", status=400)
    # Pieverse hosted bindings, validated before any idempotency lookup or Agent.
    from gateway.public_room import (
        PUBLIC_ROOM_PROMPT, room_history_binding, room_memory_binding, validate_room_request)
    from tools.execution_scope import PUBLIC_ROOM_POLICY
    try:
        public_room = validate_room_request(body, authenticated=bool(self._expected_api_key()))
    except ValueError:
        return _json_error(_openai_error, "Invalid isolated room request", code="invalid_room_policy", status=400)
    # The validated, server-owned policy id. It is part of the request body
    # and therefore of the durable idempotency fingerprint.
    room_policy = body["room_policy"] if public_room else None
    if public_room:
        auth_error = self._check_auth(request)
        if auth_error is not None:
            return auth_error
        if self._room_moa_requested(body):
            # Before the Run exists: no Agent and no model request.
            from gateway.public_room import ROOM_MOA_ERROR
            return _json_error(_openai_error, ROOM_MOA_ERROR, code="invalid_room_policy", status=400)
        if not self._room_policy_supported(room_policy):
            return _json_error(_openai_error, "Room runtime is unsupported", code="invalid_room_policy", status=400)
    # The squad and the seat of a memory room. The platform names them in
    # the request body, so they are part of the idempotency fingerprint.
    # Nothing of the model or of the room input selects a store.
    room_memory_ids = room_memory_binding(body) if public_room else None
    # The history grant of this Run, `(grant, path)`, or None: also from the
    # body only. The fingerprint holds it as a hash; nothing logs it.
    room_history = room_history_binding(body) if public_room else None
    from gateway.interactive_messages import InteractionContext, is_proposal_context, validate_instance_tool_binding
    interaction_context = None
    instance_tools = False
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if body.get("interaction_context") is not None:
        try:
            interaction_context = InteractionContext.model_validate(
                body["interaction_context"]
            ).model_dump(exclude_none=True, exclude_defaults=True)
            instance_tools = interaction_context.get("execution_policy") == "instance_tools"
            if instance_tools:
                if not self._expected_api_key() or self._room_grant_token(request):
                    return self._auth_failed_response()
                validate_instance_tool_binding(body, gateway_session_key, idempotency_key)
        except (ValueError, TypeError):
            return _json_error(
                _openai_error, "Invalid interaction_context", code="invalid_interaction_context", status=400)
    owner_binding = None
    if "X-Pip-Owner-Proof" in request.headers or "attachment_ids" in body:
        if (not self._expected_api_key() or public_room or self._room_grant_token(request)
                or not idempotency_key or body.get("session_id") != gateway_session_key
                or not isinstance(submitted_text, str) or body.get("input") != submitted_text
                or (interaction_context and interaction_context.get("context_id") != idempotency_key)
                or any(k in body for k in ("conversation_history", "previous_response_id", "hosted_room_dispatch", "_room_execution_policy"))):
            return _json_error(_openai_error, "Invalid owner chat scope", code="invalid_owner_proof", status=403)
        try:
            owner_binding = verify_owner_request(request.headers, request.method, request.raw_path, gateway_session_key,
                                                  run_key=idempotency_key, body_sha256=hashlib.sha256(await request.read()).hexdigest())
            # The signed host can append market context for inference. Tools that act
            # on the owner's instructions must see only what the owner actually wrote.
            authored = body.get("owner_authored_text", submitted_text)
            if not isinstance(authored, str) or not authored or not (
                    authored == submitted_text or submitted_text.startswith(authored + "\n\n")):
                raise ValueError
            owner_binding = replace(owner_binding, user_text=authored)
        except ValueError:
            return _json_error(_openai_error, "Owner authorization required", code="invalid_owner_proof", status=403)
    publication_ack = body.get("publication_ack", False)
    if not isinstance(publication_ack, bool) or (publication_ack and not self._expected_api_key()):
        return _json_error(_openai_error, "Publication acknowledgements require an authenticated Run",
                           code="publication_ack_unavailable", status=400)
    host_tool_names = tuple((interaction_context or {}).get("host_tools", ()))
    if host_tool_names:
        try:
            self._validate_host_tools(host_tool_names)
        except ValueError:
            return _json_error(_openai_error, "Host tools unavailable for this authenticated Run",
                               code="host_tools_unavailable", status=400)
    room_dispatch, room_execution_policy = (
        v if isinstance(v, dict) else None for v in (
            (body.get("hosted_room_dispatch"), body.get("_room_execution_policy"))
            if isinstance(body, dict) else (None, None)))
    if len(idempotency_key) > 255 or any(ord(ch) < 33 or ord(ch) > 126 for ch in idempotency_key):
        return _json_error(
            _openai_error, "Idempotency-Key must be 1-255 visible ASCII characters",
            code="invalid_idempotency_key", status=400)
    idempotency_scope = idempotency_fingerprint = ""
    if idempotency_key:
        idempotency_scope = self._run_idempotency_scope(request)
        idempotency_fingerprint = hashlib.sha256(json.dumps(
            {"body": body, "gateway_session_key": gateway_session_key or "",
             **({"owner_chat": [owner_binding.owner_id, owner_binding.instance_id]} if owner_binding else {})},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()).hexdigest()
    raw_input = body.get("input")
    if not raw_input:
        return _json_error(_openai_error, "Missing 'input' field", status=400)
    if isinstance(raw_input, str):
        user_message = raw_input
    else:
        user_message = raw_input[-1].get("content", "") if isinstance(raw_input, list) else ""
    if not user_message:
        return _json_error(_openai_error, "No user message found in input", status=400)
    try:
        turn_author = _api_server._request_turn_author(body)
    except ValueError as exc:
        return _json_error(_openai_error, str(exc), code="invalid_author", status=400)
    conversation_history, instructions, stored_session_id, history_err = (
        _resolve_conversation_history(self, body, raw_input, _openai_error=_openai_error))
    if history_err is not None:
        return history_err
    previous_response_id = body.get("previous_response_id")
    session_id = body.get("session_id") or stored_session_id
    route = self._resolve_route(body.get("model"))
    agent_overrides = _api_server._request_agent_overrides(body, virtual_model=self._model_name)
    selection_error = self._request_route_conflict_error(
        session_id=session_id, gateway_session_key=gateway_session_key,
        requested_model=agent_overrides.get("requested_model"),
        requested_provider=agent_overrides.get("requested_provider"), route=route)
    if selection_error:
        return _json_error(_openai_error, selection_error, status=400)
    # A lost-acceptance replay must resolve even while the original run holds the last
    # concurrency slot; this read reserves nothing (the atomic reserve below closes the race).
    if idempotency_key:
        outcome, record = self._run_idempotency_store.lookup(
            idempotency_scope, idempotency_key, idempotency_fingerprint,
            retention_until=_room_retention_until(request))
        if outcome == "conflict" or (outcome == "reused" and record is not None):
            return _replay_or_conflict(self, request, outcome, record, gateway_session_key, _openai_error)
    if owner_binding:
        existing, session_err = await self._get_existing_session_or_404(owner_binding.session_id)
        if session_err is not None:
            return session_err
        if existing.get("source") != "api_server":
            return _json_error(_openai_error, "Private chat session required", code="invalid_owner_session", status=403)
    # Enforce concurrency only for a genuinely new run.
    limited = self._concurrency_limited_response()
    if limited is not None:
        return limited
    # The id alone was checked above (validate_room_request). The Run writes its turn under this
    # id whatever the source of its history, also when the request brings its own history: a
    # session that continues a room session (a fork, a compression child) is refused here, before
    # any history or Agent. A Run without a room policy never writes into a room session.
    if not public_room and session_id:
        writer_res, purging_err = self._acquire_session_writer(session_id)
        if purging_err is not None:
            return purging_err
        pins.callback(_api_server.release_session_writer, writer_res)
        room_refusal = await self._room_session_refusal(session_id)
        if room_refusal is not None:
            return room_refusal
    run_id = f"run_{uuid.uuid4().hex}"
    self._run_owners[run_id] = self._run_idempotency_scope(request)
    # Same precedence as /v1/responses: body session_id > response chain > X-Hermes-Session-Key
    # conversation > run_id (which would otherwise re-key every affinity surface per run).
    # An explicit or chained session owns its routing key and is never rebound to the header.
    _declared_selected = not session_id and bool(gateway_session_key)
    selected_session_id = session_id or (
        await asyncio.to_thread(self._declared_conversation_session, gateway_session_key)
        if _declared_selected else None)
    # Pieverse: a native continuation (no caller history of any kind, not a room) loads through one
    # fail-closed path, and the agent reloads the tip again after its session lease is admitted.
    # An explicit (even empty) caller history stays authoritative.
    native_session_continuation = bool(
        not public_room and selected_session_id and not conversation_history and not previous_response_id
        and "conversation_history" not in body)
    # A client-addressed id from before a compression rotation must adopt the live tip (#98619):
    # history loads from it, the turn writes to it, and a detached delivery row persisted to it
    # is what the next same-id run consumes below.
    # Pieverse: a room Run never opens the private session DB, so it resolves no continuation tip.
    # A native continuation fails closed when the tip cannot be resolved (as on main): 503 before
    # any run state or idempotency key exists, never a turn on the pre-compression session.
    if selected_session_id and not public_room:
        try:
            selected_session_id = await _resolve_live_session_id(
                self, str(selected_session_id), strict=native_session_continuation)
        except Exception:
            logger.exception("Native run session could not be resolved")
            self._run_owners.pop(run_id, None)
            return _json_error(
                _openai_error, "Session history unavailable", code="session_db_unavailable", status=503)
    session_id = selected_session_id or run_id
    writer_res2, purging_err = self._acquire_session_writer(session_id, selected_session_id)
    if purging_err is not None:
        self._run_owners.pop(run_id, None)
        return purging_err
    pins.callback(_api_server.release_session_writer, writer_res2)
    # History loads for the session the request actually selected — including one resolved from
    # a declared X-Hermes-Session-Key, whose persisted delivery rows must reach the next
    # same-key run's context (#98619).  previous_response_id continuations keep their
    # ResponseStore snapshot as history (they cannot consume a SessionDB delivery row and are
    # accordingly denied wake capability in _run_agent_sync); the fresh run_id fallback has
    # nothing persisted to load yet.  Wake authority is fixed here, before the load can
    # overwrite ``conversation_history``: a caller-supplied history is authoritative for this
    # turn, never consumes the SessionDB delivery row, and is denied on the same contract.
    session_history_delivery = not previous_response_id and not conversation_history
    if native_session_continuation:
        db = await self._ensure_session_db_async()
        if db is None:
            self._run_owners.pop(run_id, None)
            return _json_error(
                _openai_error, "Session database unavailable", code="session_db_unavailable", status=503)
        try:
            # The named session was checked above. The session that this Run resumes is the tip
            # of its compression chain: check it too.
            from gateway.public_room import is_room_session
            continues_room = await asyncio.to_thread(is_room_session, session_id, db)
            if not continues_room:
                conversation_history = await asyncio.to_thread(db.get_messages_as_conversation, session_id)
        except Exception:
            logger.exception("Native run history could not be loaded")
            self._run_owners.pop(run_id, None)
            return _json_error(
                _openai_error, "Session history unavailable", code="session_db_unavailable", status=503)
        if continues_room:
            self._run_owners.pop(run_id, None)
            return _json_error(_openai_error, "Invalid isolated room request", code="invalid_room_policy", status=400)
    attachments = ()
    if "attachment_ids" in body:
        try:
            attachments = await _pin_request_attachments(pins, owner_binding, body["attachment_ids"])
        except AttachmentError as exc:
            self._run_owners.pop(run_id, None)
            return _json_error(_openai_error, str(exc), code=exc.code, status=exc.status)
    q = self._run_streams[run_id] = _RunStream()
    created_at = self._run_streams_created[run_id] = time.time()
    self._run_approval_sessions[run_id] = run_id  # approval session key (see _RunLaunch)
    initial_status = self._set_run_status(
        run_id, "queued", created_at=created_at, session_id=session_id, model=body.get("model", self._model_name))
    if idempotency_key:
        outcome, record = self._run_idempotency_store.reserve(
            idempotency_scope, idempotency_key, idempotency_fingerprint, run_id, initial_status,
            owner_pid=self._run_owner_pid, owner_started=self._run_owner_started,
            retention_until=_room_retention_until(request))
        if outcome != "created":
            _forget_run(
                self, run_id, self._run_streams, self._run_streams_created, self._run_approval_sessions,
                self._run_statuses, self._run_owners)
            return _replay_or_conflict(self, request, outcome, record, gateway_session_key, _openai_error)
        self._run_idempotency_ids.add(run_id)
    # A room never takes the caller's instructions. The Agent's fixed room prompt is its whole
    # system prompt; v1 also repeats it here. Without instructions an ordinary Run uses the
    # configured global system prompt, as messaging channels do.
    ephemeral_system_prompt = (
        (PUBLIC_ROOM_PROMPT if room_policy == PUBLIC_ROOM_POLICY else None) if public_room else
        instructions if instructions is not None else self._configured_system_prompt())
    launch = _RunLaunch(
        self, run_id, q, session_id, gateway_session_key, _declared_selected, user_message,
        conversation_history, session_history_delivery,
        agent_kwargs=dict(
            ephemeral_system_prompt=ephemeral_system_prompt, session_id=session_id,
            gateway_session_key=gateway_session_key,
            route=route, room_dispatch=room_dispatch, room_execution_policy=room_execution_policy,
            **{k: agent_overrides.get(k) for k in ("requested_model", "requested_provider", "model_options")},
            interactive_messages=True, public_room=public_room, room_policy=room_policy,
            room_history=room_history, host_tool_names=host_tool_names,
            proposal_only=is_proposal_context(interaction_context),
            instance_tools=instance_tools,
            bound_business_tools=(interaction_context or {}).get("version") == 2,
            tool_disclosure=(interaction_context or {}).get("tool_disclosure") or "full"),
        request_profile=_api_server._api_request_profile.get(),
        browser_control_principal=_api_server._api_request_browser_control_principal.get(),
        browser_control_transport_family=_api_server._api_request_browser_control_transport_family.get(),
        turn_author=turn_author, idempotency_key=idempotency_key,
        native_session_continuation=native_session_continuation,
        interaction_context=interaction_context, publication_ack=publication_ack,
        host_tool_names=host_tool_names, room_memory_ids=room_memory_ids, owner_binding=owner_binding,
        attachments=attachments)
    # A canonical Bot Chat that a Desktop holds live is that Desktop's to run: executing here would
    # be a second writer beside its lease (#114959). The owner's mailbox takes the turn and its
    # receipt drives this run's status, so `peer run` keeps its run_id and `peer status` still works.
    # Pieverse: a room Run is never a Bot Chat turn and never opens the private session DB.
    # The pending-request reservation passes to the run's tracked task with no await in between
    # (as on main): the handoff wait runs inside that task, so the drain and the concurrency cap
    # count it, and /stop, shutdown and handoff failures terminalize the run.
    run_coro = (_execute_run_after_live_handoff(self, launch, _api_server=_api_server)
                if selected_session_id and not public_room and not owner_binding else
                _execute_run(self, launch, _api_server=_api_server))
    self._activate_admitted_request()
    task = self._active_run_tasks[run_id] = asyncio.create_task(run_coro)
    if hasattr(task, "add_done_callback"):
        # Transfer attachment pins AND session writer reservations to the run task's lifetime
        # (even if cancelled before its coroutine starts). Once a worker is submitted,
        # _execute_run stays resident until its thread actually exits.
        held = pins.pop_all()
        task.add_done_callback(lambda _: held.close())
    with suppress(TypeError):
        self._background_tasks.add(task)  # tracked for shutdown drain
    if hasattr(task, "add_done_callback"):
        task.add_done_callback(self._background_tasks.discard)
    return _accepted_response(run_id, "started", gateway_session_key, replayed=False)


def _run_usage(agent) -> Dict[str, int]:
    """Terminal ``usage`` payload from the agent's session counters; a missing or non-numeric
    counter (test doubles, agents without cache accounting) reads as ``0``."""
    usage = {}
    for key, attr in _USAGE_FIELDS:
        value = getattr(agent, attr, 0)
        usage[key] = int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0
    return usage


def _served_runtime(agent) -> Dict[str, str]:
    """The ``{provider, model}`` pair that actually served the turn. After a ``fallback_providers``
    switch the agent keeps the fallback runtime until the NEXT turn restores the primary, so when
    ``run_conversation()`` returns these attributes name the served pair — the run record's
    ``model`` field only echoes the request (#102101). Non-string attributes read as ``""``."""
    pair = {}
    for key in ("provider", "model"):
        value = getattr(agent, key, "")
        pair[key] = value if isinstance(value, str) else ""
    return pair


def _run_agent_sync(self, run: _RunLaunch, agent, approval_notify, *, _api_server,
                    deliver_current=None, host_broker=None, room_memory=None):
    """Executor-thread body of one run; returns ``(result, usage, served_runtime)``.

    Pieverse: the turn runs inside its current-conversation delivery, host-tool broker and
    public-room scopes (contextvars, so they must be entered on this worker thread)."""
    from gateway.session_context import clear_session_vars
    from gateway.host_tools import host_tool_scope
    from gateway.interactive_messages import current_message_scope, load_workflow_skill_context
    from tools.execution_scope import public_room_scope
    from gateway.hosted_room_execution_policy import (
        RoomExecutionPolicy, bind_room_execution_policy, reset_room_execution_policy)
    # No eager slash-worker pre-warm: slash.exec spawns one on demand (its error path already relies on that
    # respawn to recover from a dead worker). Each worker child runs its own MCP discovery (#61891), so
    # pre-warming one per session forks the full stdio MCP fleet — ~20 OS processes per retained session on
    # a config with a few stdio servers — even for sessions that never run a worker-routed command. Sessions
    # held by a live transport are never reaped, so with the desktop app open for days those fleets
    # accumulate until the OS refuses new process spawns.
    from tools.approval import register_gateway_notify, unregister_gateway_notify
    from tools.approval_context import reset_current_session_key, set_current_session_key
    session_id = run.session_id
    effective_task_id = session_id or run.run_id
    # (token, reset) pairs unwound in the finally block; bound only once each step succeeds.
    resets: list[tuple[Any, Callable]] = []
    agent_kwargs = run.agent_kwargs
    with self._profile_scope(run.request_profile), current_message_scope(
        deliver_current, run.interaction_context,
        available_tools=getattr(agent, "valid_tool_names", None),
    ), host_tool_scope(host_broker), public_room_scope(
        bool(agent_kwargs.get("public_room")), policy=agent_kwargs.get("room_policy"),
        memory=room_memory, history=agent_kwargs.get("room_history"),
    ):
        try:
            # Contextvars, not process env: concurrent runs must not share identity.
            resets.append((set_current_session_key(run.approval_session_key), reset_current_session_key))
            # chat_id carries the raw session id like _run_agent() does; without it
            # tools.async_delegation sees no HERMES_SESSION_CHAT_ID and forces delegations sync.
            # Plugins see the validated, rotation-stable owner conversation. The
            # approval ContextVar above still routes each decision to its exact Run.
            tool_session_key = run.gateway_session_key if agent_kwargs.get("instance_tools") else run.approval_session_key
            session_tokens = self._bind_api_server_session(
                chat_id=session_id or "", session_key=tool_session_key, session_id=session_id or "",
                profile=run.request_profile or "",
                browser_control_principal=run.browser_control_principal,
                browser_control_transport_family=run.browser_control_transport_family,
                # #98619 audited opt-in: the /v1/runs session id is wake-capable only when its
                # own continuation path reloads session history — an explicit body/chained
                # session id or a declared X-Hermes-Session-Key conversation (both load
                # SessionDB in _handle_runs), or the run_id fallback the client can post back
                # as body.session_id.  A previous_response_id continuation consumes its
                # ResponseStore snapshot instead and can never see a SessionDB delivery row,
                # so it stays default-denied until a merge contract exists for that chain;
                # likewise a caller-supplied conversation_history is authoritative for the
                # turn and never reads the delivery row, so it is denied the same way.
                session_history_delivery="1" if run.session_history_delivery else "")
            if session_tokens:
                resets.append((session_tokens, clear_session_vars))
            if run.agent_kwargs["room_dispatch"] is not None:
                policy = RoomExecutionPolicy.from_mapping(run.agent_kwargs["room_execution_policy"] or {})
                resets.append((bind_room_execution_policy(policy), reset_room_execution_policy))
            register_gateway_notify(run.approval_session_key, approval_notify)
            # /v1/runs owns its agent lifecycle (no TurnRunner): record process ownership
            # so stop/cancel reaps only the background processes this run created.
            _api_server._publish_turn_process_ownership(agent, effective_task_id)
            workflow_notes = load_workflow_skill_context(
                run.interaction_context, getattr(agent, "valid_tool_names", set()), effective_task_id)
            if workflow_notes:
                previous_notes = getattr(agent, "_gateway_turn_context_notes", "") or ""
                agent._gateway_turn_context_notes = "\n\n".join(
                    note for note in (previous_notes, workflow_notes) if note)
            turn_kwargs: Dict[str, Any] = {}
            if room_memory is not None:
                # The notes of this squad, as data of the user turn of each model request of this
                # Run. The Agent stores the room input alone: the line of notes enters no session
                # row, so a clear of the room memory leaves no copy in the history. The system
                # prompt stays the fixed text.
                from gateway.room_memory import memory_line
                turn_kwargs["inference_only_user_prefix"] = memory_line(room_memory)
            if run.idempotency_key:
                # Durable native run provenance on the persisted user row.
                turn_kwargs["persist_user_display_metadata"] = {"api_run": {
                    "id": run.run_id, "idempotency_key": run.idempotency_key}}
            if run.native_session_continuation:
                turn_kwargs["reload_session_history"] = True
            # Passed only when set: a human turn keeps today's call shape.
            if run.turn_author is not None:
                turn_kwargs["turn_author"] = run.turn_author
            if run.attachments:
                turn_kwargs["inference_only_user_prefix"] = inference_attachment_prefix(agent, run.attachments)
                turn_kwargs["persist_user_display_metadata"]["attachments"] = [a.receipt() for a in run.attachments]
            with owner_chat_scope(run.owner_binding):
                r = agent.run_conversation(
                    user_message=run.user_message, conversation_history=run.conversation_history,
                    task_id=effective_task_id, **turn_kwargs)
        finally:
            # Clear ownership now so a later stop can't reap work this run left running.
            _api_server._clear_turn_process_ownership(agent)
            self._memory_sessions.checkin(agent)
            # Declared-conversation binding, same precedence gate as _run_agent.
            if run.declared_selected:
                self._bind_declared_conversation(
                    getattr(agent, "session_id", None) or session_id, run.gateway_session_key)
            try:
                unregister_gateway_notify(run.approval_session_key)
            finally:
                for token, reset in resets:
                    with suppress(Exception):
                        reset(token)
        return r, _run_usage(agent), _served_runtime(agent)


def _make_approval_notify(self, run: _RunLaunch, *, _api_server) -> Callable[[Dict[str, Any]], None]:
    """Approval-request bridge: redact, stamp the event envelope, park the run status, enqueue."""
    run_id, q, loop = run.run_id, run.queue, asyncio.get_running_loop()

    def _approval_notify(approval_data: Dict[str, Any]) -> None:
        # Clients must never receive the raw flagged command (#48456): the shared builder redacts.
        event = _api_server._approval_request_event(run_id, approval_data)
        self._set_run_status(run_id, "waiting_for_approval", last_event="approval.request", approval=event)
        with suppress(Exception):
            loop.call_soon_threadsafe(q.put_nowait, event)

    return _approval_notify


class _LiveHandoff:
    """Orders one run's live Bot Chat mailbox write against its /stop, task cancel and shutdown.

    Pieverse: the write (``deliver``, on the admission's worker thread) and the stop side
    (``withdraw``) each hold ``lock`` for their whole step, so exactly one goes first. Stop first:
    the turn is never written, so no Desktop can claim it. Write first: the stop takes a record
    that is still ``queued`` back as a ``cancelled`` receipt; a record the owner already claimed
    stays delivered, and the run reports that delivery instead of a cancellation.

    A task cancel cannot wait for a worker thread before it acts, so it first sets ``forbidden``
    (``forbid``) on this object, which the admission thread keeps until it exits: no write starts
    after it, and a write already under way takes itself back.
    """

    def __init__(self, aborted: Callable[[], bool]):
        self.lock = threading.Lock()
        self._aborted = aborted  # shutdown marks: written without the lock, read under it
        self.forbidden = False  # set once, never cleared; written without the lock
        self.state = "pending"  # -> "withdrawn" | "local" | "delivered"
        # Chosen before any write, so a receipt can name the delivery while its outcome is open.
        self.delivery_id = uuid.uuid4().hex
        self.home: Any = None
        self.record: Optional[Dict[str, Any]] = None

    def forbid(self) -> None:
        """Event-loop side, never blocks: no mailbox write starts from here on."""
        self.forbidden = True

    def run_here(self) -> None:
        """No live owner takes the turn: the run executes in this process unless already withdrawn."""
        with self.lock:
            if self.state == "pending":
                self.state = "local"

    def deliver(self, home: Any, write: Callable[[], Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Write the turn to the owner's mailbox unless a stop or shutdown went first (then None)."""
        from tools.bot_live_delivery import withdraw_queued_delivery
        with self.lock:
            if self.forbidden or self.state == "withdrawn" or self._aborted():
                self.forbidden, self.state = True, "withdrawn"
                return None
            record = write()
            self.state, self.home, self.record = "delivered", home, record
            if self.forbidden:
                # A cancel forbade delivery while this write ran: take it back before the owner can.
                self.record = withdraw_queued_delivery(home, record["delivery_id"]) or record
            return self.record

    def withdraw(self) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Stop side, on a worker thread: ``(state, mailbox record)`` once this stop is ordered.
        A pending write never happens; a delivered record comes back withdrawn if it was still
        queued, else unchanged (claimed or terminal: the owner has the turn)."""
        from tools.bot_live_delivery import withdraw_queued_delivery
        with self.lock:
            self.forbidden = True
            if self.state == "pending":
                self.state = "withdrawn"
            if self.state != "delivered":
                return self.state, None
            return self.state, withdraw_queued_delivery(self.home, self.record["delivery_id"]) or self.record


def _owner_has_turn(record: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The mailbox record when a live owner holds (or finished) the run's turn, else None."""
    return record if record is not None and record["status"] not in ("queued", "cancelled") else None


async def _withdraw_after_cancel(
    self, run_id: str, delivery_id: str, withdraw: Callable[[], Optional[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Run a cancelled run's mailbox withdrawal and return the run-status delivery fields.

    The job is submitted to the worker pool at once and shielded, so a second cancel cannot
    unschedule it. When it has not reported by then (second cancel, or a failure), the run ends
    with its delivery ``unconfirmed`` under ``delivery_id``, and a job that reports later settles
    the same receipt: ``delivered`` true if the owner claimed the turn first, false otherwise."""
    job = asyncio.get_running_loop().run_in_executor(None, withdraw)
    try:
        return _delivery_facts(_owner_has_turn(await asyncio.shield(job)))
    except (Exception, asyncio.CancelledError):
        logger.warning("[api_server] live Bot Chat withdrawal did not report back", exc_info=True)

    def _settle(done: "asyncio.Future") -> None:
        if done.cancelled() or done.exception() is not None:
            return  # the receipt stays unconfirmed
        current = self._run_statuses.get(run_id)
        if current is not None:
            self._set_run_status(run_id, str(current.get("status")), **_settled_delivery(done.result()))

    job.add_done_callback(_settle)
    return {"delivery_id": delivery_id, "delivery_status": "unconfirmed"}


def _delivery_facts(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Run-status fields saying a live owner took the turn; it finishes in that chat."""
    if record is None:
        return {}
    return {"delivered": True, "delivery_id": record["delivery_id"], "delivery_status": record["status"]}


def _settled_delivery(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Final delivery fields for a receipt that ended ``unconfirmed``."""
    if _owner_has_turn(record) is not None:
        return _delivery_facts(record)
    if record is None:
        return {"delivered": False, "delivery_status": "not_written"}
    return {"delivered": False, "delivery_status": "withdrawn" if record.get("reason") == "withdrawn" else record["status"]}


def _finish_undispatched_run(self, run: _RunLaunch, status: str, *, delivery: Optional[Dict[str, Any]] = None,
                             **fields: Any) -> None:
    """Terminal status/event for a run that ended before an executor took it, then the SSE
    sentinel and live-state retirement that executor's ``finally`` would have done."""
    run_id = run.run_id
    if run_id in self._shutdown_interrupted_run_ids:
        # Shutdown already published "interrupted"; the cancel that follows keeps it.
        status, fields = "interrupted", {"error": "Gateway shutdown interrupted the run."}
    fields.update(delivery or {})
    self._set_run_status(run_id, status, **fields, last_event=f"run.{status}")
    with suppress(Exception):
        run.put_event(_run_event(run_id, f"run.{status}", **fields))
    with suppress(Exception):
        run.put_event(None)  # sentinel: close the SSE stream
    _retire_live_run(self, run_id)


async def _execute_run_after_live_handoff(self, run: _RunLaunch, *, _api_server) -> None:
    """Offer a selected session's turn to the Desktop that holds its Bot Chat live, then drive
    the run through that owner's receipt or execute it here.

    Pieverse: this is the run's own tracked task, so the handoff wait is active work for the
    shutdown drain and the concurrency cap, and a run whose handoff is cancelled (shutdown) or
    fails ends terminal instead of staying ``queued`` with no task to finish it. The run's
    ``_LiveHandoff`` orders the mailbox write against /stop and shutdown."""
    run_id = run.run_id
    gate = self._run_live_handoffs[run_id] = _LiveHandoff(
        lambda: run_id in self._stopping_run_ids or run_id in self._shutdown_interrupted_run_ids)
    try:
        admitted = await self._admit_to_live_bot_chat(
            run.session_id, run.user_message, run.turn_author, gate=gate)
    except asyncio.CancelledError:
        # The admission's worker thread outlives the cancel. Forbid delivery before waiting on any
        # worker, so it writes nothing afterwards, then take back a record it already wrote.
        gate.forbid()
        delivery = await _withdraw_after_cancel(self, run_id, gate.delivery_id, lambda: gate.withdraw()[1])
        _finish_undispatched_run(self, run, "cancelled", delivery=delivery)
        raise
    except Exception as exc:
        logger.exception("[api_server] run %s live Bot Chat handoff failed", run_id)
        _finish_undispatched_run(self, run, "failed", error=_api_server._redact_api_error_text(exc))
        return
    if admitted is not None:
        await _execute_run_via_live_owner(self, run, *admitted, _api_server=_api_server)
    elif gate.state == "withdrawn":
        # A stop or shutdown went first: nothing reached the mailbox and nothing runs here.
        _finish_undispatched_run(self, run, "cancelled")
    else:
        await _execute_run(self, run, _api_server=_api_server)


async def _execute_run_via_live_owner(self, run: _RunLaunch, home, record: Dict[str, Any], *, _api_server) -> None:
    """Drive a run whose turn a live Bot Chat owner is executing, from that owner's mailbox receipt.

    The receipt is the only truth about the turn: ``settled`` completes the run with the owner's
    reply, a failed receipt fails it with the owner's classified reason.

    Pieverse: ``/stop`` withdraws a record no owner has claimed yet (the run ends ``cancelled``)
    and refuses one the owner already claimed, since the mailbox has no recall; the run keeps
    following that receipt. A cancel or shutdown withdraws the same way, and when the owner
    already had the turn the terminal status says it was delivered.
    """
    from tools.bot_live_delivery import await_delivery_async, withdraw_queued_delivery

    run_id = run.run_id
    delivery_id = record["delivery_id"]

    def _finish(status: str, *, delivery: Optional[Dict[str, Any]] = None, **fields: Any) -> None:
        if run_id in self._shutdown_interrupted_run_ids:
            # Shutdown already published "interrupted"; the cancel that follows must not
            # rewrite it as a plain "cancelled" (same guard as the native _execute_run).
            status, fields = "interrupted", {"error": "Gateway shutdown interrupted the run."}
        fields.update(delivery or {})
        self._set_run_status(run_id, status, **fields, last_event=f"run.{status}")
        with suppress(Exception):
            run.put_event(_run_event(run_id, f"run.{status}", **fields))

    try:
        self._set_run_status(run_id, "running", delivery_id=delivery_id)
        record = await await_delivery_async(
            home, delivery_id, None, should_stop=lambda: run_id in self._stopping_run_ids) or record
        if record["status"] in ("queued", "claimed"):
            _finish("cancelled", completed=False, partial=False, interrupted=True)
            return
        if record["status"] == "settled":
            _finish("completed", completed=True, partial=False, interrupted=False,
                    output=record.get("reply") or "", usage={})
        elif record["status"] == "cancelled":
            _finish("cancelled", completed=False, partial=False, interrupted=True)
        else:
            _finish("failed", completed=False, partial=False, interrupted=False,
                    error=record.get("error") or f"Bot Chat delivery {record['status']}",
                    **({"reason": record["reason"]} if record.get("reason") else {}))
    except asyncio.CancelledError:
        delivery = await _withdraw_after_cancel(
            self, run_id, delivery_id, lambda: withdraw_queued_delivery(home, delivery_id))
        _finish("cancelled", delivery=delivery, completed=False, partial=False, interrupted=True)
        raise
    except Exception as exc:
        logger.exception("[api_server] run %s (live Bot Chat) failed", run_id)
        _finish("failed", completed=False, partial=False, interrupted=False, error=str(exc))
    finally:
        with suppress(Exception):
            run.put_event(None)  # sentinel: close the SSE stream
        _retire_live_run(self, run_id)


async def _execute_run(self, run: _RunLaunch, *, _api_server) -> None:
    """Drive one admitted run, publish its terminal event/status, release live state."""
    _redact_api_error_text = _api_server._redact_api_error_text
    run_id, loop = run.run_id, asyncio.get_running_loop()
    q = run.queue

    def _text_cb(delta: Optional[str]) -> None:
        if delta is None or run_id not in self._run_streams:
            return
        with suppress(Exception):
            loop.call_soon_threadsafe(run.put_event, _run_event(run_id, "message.delta", delta=delta))

    def _interim_cb(text: str, *, already_streamed: bool = False) -> None:
        # Mid-turn assistant commentary (Codex ``phase="commentary"``, text beside tool calls),
        # same ``message.interim`` contract as the TUI gateway; reasoning never reaches this
        # callback and the final answer still arrives via ``run.completed`` (#67580).
        if not isinstance(text, str) or not text.strip() or run_id not in self._run_streams:
            return
        with suppress(Exception):
            loop.call_soon_threadsafe(run.put_event, _run_event(
                run_id, "message.interim", text=text, already_streamed=bool(already_streamed)))

    def _finish(status: str, extra: Optional[dict] = None, **fields: Any) -> None:
        """Terminal status, then best-effort ``run.<status>`` event; key order is wire shape."""
        extra = extra or {}
        if run_id in self._shutdown_interrupted_run_ids:
            status = "interrupted"
            fields = {"error": "Gateway shutdown interrupted the run."}
            extra = {}
        agent = self._active_run_agents.get(run_id)
        if agent is not None and status != "cancelled":
            # The worker drains steer input before running its final hooks. An API
            # steer can still arrive during those hooks. Drain again on the gateway
            # loop, with no await between this drain and publishing terminal status.
            trailing = agent._drain_pending_steer()
            if isinstance(trailing, str) and trailing:
                pending = extra.get("pending_steer")
                extra = {**extra, "pending_steer": f"{pending}\n{trailing}" if pending else trailing}
        self._set_run_status(run_id, status, **fields, last_event=f"run.{status}", **extra)
        with suppress(Exception):
            run.put_event(_run_event(run_id, f"run.{status}", **fields, **extra))

    event_cb = self._make_run_event_callback(run_id, loop)
    # Exact callbacks own tool lifecycle events. The engine also fires its legacy progress
    # callback for each call; forwarding both duplicates activity and loses identity when
    # same-name calls overlap.
    tool_started_at: Dict[str, float] = {}
    tool_event_lock = threading.Lock()
    native_tool_progress = threading.local()

    def _tool_progress(event_type, tool_name=None, preview=None, args=None, **kwargs):
        if event_type == "tool.completed":
            # Native emitters report progress then exact completion on the same dispatch
            # thread. Keep their failure/duration metadata without matching overlapping calls
            # by tool name globally.
            native_tool_progress.completed = (
                tool_name, kwargs.get("result"), kwargs.get("is_error"), kwargs.get("duration"))
        elif event_type == "tool.started":
            native_tool_progress.completed = None
        else:
            event_cb(event_type, tool_name, preview, args, **kwargs)

    def _tool_start(tool_call_id, function_name, function_args):
        if not tool_call_id or function_name.startswith("_"):
            return
        with tool_event_lock:
            if tool_call_id in tool_started_at:
                return
            tool_started_at[tool_call_id] = time.monotonic()
        from agent.display import build_tool_preview
        args = _safe_tool_value(function_args or {})
        event_cb("tool.started", function_name, build_tool_preview(function_name, args),
                 args=args, tool_call_id=tool_call_id)

    def _tool_complete(tool_call_id, function_name, function_args, function_result):
        metadata = getattr(native_tool_progress, "completed", None)
        native_tool_progress.completed = None
        if not tool_call_id or function_name.startswith("_"):
            return
        with tool_event_lock:
            started_at = tool_started_at.pop(tool_call_id, None)
        from agent.display import _detect_tool_failure
        result_text = function_result if isinstance(function_result, str) else json.dumps(function_result)
        is_error, _ = _detect_tool_failure(function_name, result_text)
        duration = time.monotonic() - started_at if started_at is not None else 0.0
        if metadata is not None and metadata[0] == function_name and metadata[1] == function_result:
            if isinstance(metadata[2], bool):
                is_error = metadata[2]
            if isinstance(metadata[3], (int, float)) and metadata[3] >= 0:
                duration = metadata[3]
        event_cb("tool.completed", function_name,
                 args=_safe_tool_value(function_args or {}),
                 tool_call_id=tool_call_id, result=_safe_tool_value(function_result),
                 duration=duration, is_error=is_error)

    from gateway.platform_activity import begin_platform_activity, platform_activity_scope
    platform_activity_lease = host_broker = room_memory = None
    try:
        # Shutdown landed between admission and the task's first tick: nothing to
        # interrupt yet, and starting a turn now would outlive the gateway.
        if run_id in self._shutdown_interrupted_run_ids:
            _finish("interrupted")
            return
        # `/v1/runs` owns a separate executor lifecycle and does not call `_run_agent`; acquire
        # the supervisor's platform lease before it creates its first agent.
        platform_activity_lease = await begin_platform_activity()
        self._set_run_status(run_id, "running")
        if run_id in self._stopping_run_ids:
            _finish("cancelled")
            return
        with self._profile_scope(run.request_profile):
            if run.room_memory_ids is not None:
                from gateway.room_memory import RoomMemory
                room_memory = RoomMemory(*run.room_memory_ids)
            agent = self._create_agent(
                stream_delta_callback=_text_cb, tool_progress_callback=_tool_progress,
                tool_start_callback=_tool_start, tool_complete_callback=_tool_complete,
                interim_assistant_callback=_interim_cb, room_memory=room_memory, **run.agent_kwargs)
        self._active_run_agents[run_id] = agent

        def _publish_interactive(event):
            async def publish():
                if self._run_streams.get(run_id) is not q or q.terminal or run_id in self._stopping_run_ids:
                    raise RuntimeError("Current conversation delivery is unavailable")
                q.put_nowait(event)
            future = asyncio.run_coroutine_threadsafe(publish(), loop)
            try:
                future.result(timeout=10)
            except Exception:
                future.cancel()
                raise RuntimeError("Current conversation delivery is unavailable") from None

        from gateway.host_tools import HostToolBroker
        from gateway.publication_receipts import PUBLICATION_OPERATION, AcknowledgedPublisher
        interaction_context = run.interaction_context
        # Transport capability only. Keep it out of model schemas and the proposal-only
        # manifest, including child-agent discovery.
        broker_names = (*run.host_tool_names, PUBLICATION_OPERATION) if run.publication_ack else run.host_tool_names
        host_broker = HostToolBroker(
            run_id, broker_names, _publish_interactive,
            serial_tools=(interaction_context or {}).get("serial_host_tools", ()),
            recovery_run_id=(interaction_context or {}).get("context_id") if run.host_tool_names else None)
        self._run_host_tools[run_id] = host_broker

        def _clarify(question, choices=None, multi_select=False):
            from tools import clarify_gateway
            if run_id in self._stopping_run_ids:
                return ""
            if not isinstance(question, str) or not question.strip() or len(question) > 4096:
                raise ValueError("Clarification question must contain 1–4096 characters")
            if choices is not None and (not isinstance(choices, list) or len(choices) > 63 or any(
                not isinstance(choice, str) or not 1 <= len(choice) <= 256 for choice in choices
            )):
                raise ValueError("Clarification supports up to 63 bounded choices")
            clarify_id = uuid.uuid4().hex
            clarify_gateway.register(clarify_id, run_id, question, choices, multi_select=multi_select)
            message = {"text": question}
            if choices:
                buttons = [{"text": choice, "callback_data": f"cl:{clarify_id}:{index}"}
                           for index, choice in enumerate(choices)]
                message["reply_markup"] = {"inline_keyboard": [
                    buttons[index:index + 8] for index in range(0, len(buttons), 8)
                ] + [[{"text": "Type an answer", "callback_data": f"cl:{clarify_id}:other"}]]}
            if run_id in self._stopping_run_ids:
                clarify_gateway.clear_session(run_id)
                return ""
            try:
                _publish_interactive({
                    "event": "message.interactive", "run_id": run_id,
                    "timestamp": time.time(), "message_id": f"clarify_{clarify_id}",
                    "message": message, "context": interaction_context,
                    "clarify_id": clarify_id, "multi_select": bool(multi_select),
                })
            except Exception:
                clarify_gateway.clear_session(run_id)
                if run_id in self._stopping_run_ids:
                    return ""
                raise
            response = clarify_gateway.wait_for_response(clarify_id, clarify_gateway.get_clarify_timeout())
            if run_id in self._stopping_run_ids:
                return ""
            try:
                _publish_interactive({
                    "event": "message.clarify_resolved", "run_id": run_id,
                    "timestamp": time.time(), "clarify_id": clarify_id,
                    "reason": "answered" if response else "expired",
                })
            except Exception:
                # A detached UI cannot discard an already accepted answer.
                logger.debug("Clarification resolution UI delivery unavailable for %s", run_id)
            if run_id in self._stopping_run_ids:
                return ""
            if response is None or response == "":
                raise RuntimeError("The clarification expired or the run stopped")
            return response

        agent.clarify_callback = _clarify

        def _deliver_current(message, message_id, context, metadata=None, *, presentation=None):
            # Only the host-registered presentation subset reaches the visible message; the
            # opaque `registered` acknowledgement stays in the tool result.
            shown = ({key: presentation[key] for key in ("coachCard", "callbackScope", "context")
                      if key in presentation} if presentation is not None else {})
            _publish_interactive({
                "event": "message.interactive", "run_id": run_id,
                "timestamp": time.time(), "message_id": message_id,
                "message": message,
                "context": shown.get("context") if presentation is not None else context,
                **shown,
                **({"metadata": metadata} if metadata is not None else {}),
            })
        deliver_current = (
            AcknowledgedPublisher(host_broker, _deliver_current) if run.publication_ack else _deliver_current)
        approval_notify = _make_approval_notify(self, run, _api_server=_api_server)
        with platform_activity_scope(platform_activity_lease):
            context = copy_context()
            executor_future = _submit_api_worker(loop, lambda: context.run(
                _run_agent_sync, self, run, agent, approval_notify, _api_server=_api_server,
                deliver_current=deliver_current, host_broker=host_broker, room_memory=room_memory))
        if platform_activity_lease.active or run.attachments:
            def cancel_interaction():
                # Shutdown cancels background tasks without calling /stop. Release the wait
                # before awaiting the real worker's residency.
                self._stopping_run_ids.add(run_id)
                host_broker.close()
                from tools.clarify_gateway import clear_session
                clear_session(run_id)
                _unregister_approval_notify(run.approval_session_key)
                with suppress(Exception):
                    _api_server.request_hard_interrupt(agent, "API background task cancelled")
            result, usage, served_runtime = await _await_executor_completion(executor_future, cancel_interaction)
        else:
            result, usage, served_runtime = await executor_future
        if not isinstance(result, dict):
            result = {}
        status, fields = terminal_run_status(result)
        if status == "cancelled" and run_id not in self._stopping_run_ids:
            # Pieverse: an interruption nobody requested through /stop (e.g. a lost session
            # turn lease) is reported as interrupted with its reason, not as a user cancel.
            reason = _redact_api_error_text(
                result.get("interrupt_message") or result.get("error") or "Agent run interrupted")
            _finish("interrupted", {**fields, "usage": usage}, error=reason)
        elif status == "cancelled":
            _finish("cancelled", fields)
        elif result.get("failed"):
            # Non-retryable client errors (401/400) return failed=True rather than raising.
            _finish("failed", fields, error=_redact_api_error_text(result.get("error") or "agent run failed"))
        else:
            # ``runtime`` rides on both the pollable status and the run.completed event via _finish, in the
            # canonical shape every other api_server surface emits (route_source/requested, cleaned ids).
            requested = {k: run.agent_kwargs.get(f"requested_{k}") for k in ("provider", "model")}
            served_runtime = self._sanitize_runtime_metadata(
                runtime=served_runtime, requested_runtime=requested if any(requested.values()) else None,
                route_source=("model_routes" if run.agent_kwargs.get("route")
                              else "raw_request" if any(requested.values()) else "global"))
            _finish(status, fields, output=result.get("final_response", ""), usage=usage, runtime=served_runtime)
    except asyncio.CancelledError:
        _finish("cancelled")
        raise
    except _api_server._ProviderAuthResolutionError as exc:
        # Same controlled provider-auth message the _run_agent() endpoints give.
        logger.warning("Provider resolution failed for run=%s: %s", run_id, exc)
        _finish("failed", error=exc.user_text())
    except Exception as exc:
        logger.exception("[api_server] run %s failed", run_id)
        _finish("failed", error=_redact_api_error_text(exc))
    finally:
        if host_broker is not None:
            host_broker.close()
        self._run_host_tools.pop(run_id, None)
        # On cancellation (/stop) the executor thread may still block on an approval
        # Event; unregistering releases it. Idempotent on normal completion.
        _unregister_approval_notify(run.approval_session_key)
        with suppress(Exception):
            from tools.clarify_gateway import clear_session
            clear_session(run_id)
        with suppress(Exception):
            run.put_event(None)  # sentinel: close the SSE stream
        _retire_live_run(self, run_id)
        if platform_activity_lease is not None:
            try:
                await platform_activity_lease.finish()
            except Exception as exc:
                logger.warning("Failed to finish platform run activity lease: %s", exc)


def _unregister_approval_notify(approval_session_key: Optional[str]) -> None:
    """Best-effort release of a run's approval waiter (no-op without a key)."""
    with suppress(Exception):
        from tools.approval import unregister_gateway_notify
        if approval_session_key:
            unregister_gateway_notify(approval_session_key)


def _release_run_owner_if_forgotten(self, run_id: str) -> None:
    """Drop the owner stamp only once nothing keyed by *run_id* survives: ownership must
    outlive every surface it protects (retired on different clocks); ownerless = fail-closed."""
    live = (self._run_statuses, self._active_run_agents, self._active_run_tasks, self._run_streams,
            self._run_approval_sessions)
    if not any(run_id in table for table in live):
        self._run_owners.pop(run_id, None)


def _request_owns_run(self, request: "web.Request", run_id: str) -> bool:
    scope = self._run_idempotency_scope(request)
    owner = self._run_owners.get(run_id)
    if owner is not None:
        return owner == scope
    # No in-memory owner: only a durable record under the caller's scope admits it.
    # Under multiplex_profiles every profile holds a valid key, so ownerless = allow-all.
    # Run state that exists without an owner stamp is an unanswered authorization question, not a run anyone
    # may control — under gateway.multiplex_profiles every served profile holds a valid key, so admitting it
    # would make the boundary allow-all (#93689).
    return self._run_idempotency_store.owns_run(scope, run_id)


def _load_owned_run(self, request, *, _api_server, permission: Optional[str], active_fallback: bool):
    """Authenticate (*permission* -> room-grant aware; ``None`` -> API key only) and resolve
    ``(run_id, status, agent, task, error)``; *active_fallback* reports a live in-process run
    without pollable status as ``running`` instead of 404."""
    auth_err = self._check_run_auth(request, permission=permission) if permission else self._check_auth(request)
    if auth_err:
        return None, None, None, None, auth_err
    _openai_error = _api_server._openai_error
    run_id = request.match_info["run_id"]
    if not self._request_owns_run(request, run_id):
        return run_id, None, None, None, _run_not_found(_openai_error, run_id)
    agent = self._active_run_agents.get(run_id)
    task = self._active_run_tasks.get(run_id)
    status = self._durable_run_status(request, run_id)
    if status is None and active_fallback and (agent is not None or task is not None):
        status = self._set_run_status(run_id, "running")
    if status is None:
        return run_id, None, agent, task, _run_not_found(_openai_error, run_id)
    return run_id, status, agent, task, None


async def _handle_get_run(self, request: "web.Request", *, _api_server) -> "web.Response":
    """GET /v1/runs/{run_id} — return pollable run status for external UIs."""
    run_id, status, _, _, err = _load_owned_run(
        self, request, _api_server=_api_server, permission="status", active_fallback=True)
    if err is not None:
        return err
    # Pieverse: expose only this run's exact pending question for POST .../clarify.
    from tools.clarify_gateway import get_pending_for_session
    pending = get_pending_for_session(run_id, include_choice_prompts=True)
    return web.json_response({**status, "pending_clarify_id":
        pending.clarify_id if pending is not None and not pending.event.is_set() else None})


async def _handle_run_lookup(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs/lookup — recover a native run ID under the same profile/bearer scope as
    submit. Content-free and read-only: it never resubmits input or extends retention."""
    _openai_error = _api_server._openai_error
    auth_err = self._check_auth(request)
    if auth_err:
        return auth_err
    body, err = await self._read_json_body(request)
    if err:
        return err
    key = body.get("idempotency_key")
    if (set(body) != {"idempotency_key"} or not isinstance(key, str)
            or not key or len(key) > 255
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in key)):
        return _json_error(_openai_error, "Invalid idempotency key", code="invalid_idempotency_key", status=400)
    run_id = await asyncio.to_thread(
        self._run_idempotency_store.run_for_key, self._run_idempotency_scope(request), key)
    status = await _durable_run_status_async(self, request, run_id) if run_id else None
    if status is None:
        return _json_error(_openai_error, "Run not found", code="run_not_found", status=404)
    # Content-free recovery: do not expose a saved input/output/fingerprint.
    return web.json_response({"run_id": run_id, "status": status["status"]})


async def _handle_room_runs(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/room-runs — a dedicated route makes an older/mixed-version pod refuse before inference."""
    from tools.execution_scope import PUBLIC_ROOM_POLICIES
    try:
        body = await request.json()
    except Exception:
        body = None
    policy = body.get("room_policy") if isinstance(body, dict) else None
    if not isinstance(policy, str) or policy not in PUBLIC_ROOM_POLICIES:
        return _json_error(_api_server._openai_error, "Isolated room policy required",
                           code="invalid_room_policy", status=400)
    return await self._handle_runs(request)


async def _handle_run_events(self, request: "web.Request", *, _api_server) -> "web.StreamResponse":
    """GET /v1/runs/{run_id}/events — stream structured agent lifecycle events.

    Pieverse: events carry a ``seq`` (also the SSE ``id``); ``Last-Event-ID`` (or ``last_seq``)
    resumes the bounded in-process backlog, and a detaching subscriber leaves it for the next."""
    auth_err = self._check_auth(request)
    if auth_err:
        return auth_err
    run_id = request.match_info["run_id"]
    if not self._request_owns_run(request, run_id):
        return _run_not_found(_api_server._openai_error, run_id)
    # Allow subscribing slightly before the run is registered (race window).
    for _ in range(20):
        if run_id in self._run_streams:
            break
        await asyncio.sleep(0.05)
    else:
        return _run_not_found(_api_server._openai_error, run_id)
    stream = self._run_streams[run_id]
    raw_last_seq = request.headers.get("Last-Event-ID") or request.query.get("last_seq")
    try:
        last_seq = max(-1, int(str(raw_last_seq).strip())) if raw_last_seq is not None else -1
    except (TypeError, ValueError):
        last_seq = -1
    q, replay = stream.attach(last_seq)
    self._run_stream_subscribers.add(run_id)
    response = web.StreamResponse(status=200, headers={
        "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    async def _write(data: bytes) -> None:
        try:
            async with asyncio.timeout(_RUN_STREAM_WRITE_TIMEOUT):
                await response.write(data)
        except TimeoutError:
            with suppress(Exception):
                response.force_close()
            raise

    async def _write_event(seq: int, event: Dict[str, Any]) -> None:
        payload = dict(event)
        payload["seq"] = seq
        await _write(_api_server._sse_frame(payload, id=seq))

    prepared = False
    try:
        await response.prepare(request)
        prepared = True
        # Flush the response head before waiting on the queue: aiohttp holds the headers until the
        # first body write, so a subscriber that connects before the run's first event sees no
        # bytes. A comment frame is ignored by every conforming SSE consumer.
        await _write(b": open\n\n")
        if replay and replay[0][0] > last_seq + 1:
            truncation = {"run_id": run_id, "event": "replay.truncated", "oldest_retained_seq": replay[0][0]}
            if raw_last_seq is not None:
                truncation["requested_seq"] = last_seq
            await _write(_api_server._sse_frame(truncation))
        for seq, event in replay:
            if event is None:
                await _write(b": stream closed\n\n")
                return response
            await _write_event(seq, event)
        if stream.terminal and q.empty():
            await _write(b": stream closed\n\n")
            return response
        while True:
            try:
                seq, event = await asyncio.wait_for(
                    q.get(), timeout=_api_server.CHAT_COMPLETIONS_SSE_KEEPALIVE_SECONDS)
            except asyncio.TimeoutError:
                await _write(b": keepalive\n\n")
                continue
            if event is _RUN_STREAM_SUBSCRIBER_OVERFLOW:
                logger.debug("[api_server] closing slow SSE subscriber for run %s", run_id)
                break
            if event is None:  # run finished
                await _write(b": stream closed\n\n")
                break
            await _write_event(seq, event)
    except Exception as exc:
        if not prepared:
            raise
        logger.debug("[api_server] SSE stream error for run %s: %s", run_id, exc)
    finally:
        stream.detach(q)
        if not stream.subscribers:
            self._run_stream_subscribers.discard(run_id)
    return response


async def _handle_run_clarify(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs/{run_id}/clarify — resolve only this authenticated run's exact pending question."""
    _openai_error = _api_server._openai_error
    run_id, status, _, _, err = _load_owned_run(
        self, request, _api_server=_api_server, permission=None, active_fallback=False)
    if err is not None:
        return err
    try:
        body = await request.json()
    except Exception:
        return _json_error(_openai_error, "Invalid JSON", status=400)
    if (not isinstance(body, dict) or set(body) != {"clarify_id", "response"}
            or not isinstance(body.get("response"), str) or not 1 <= len(body["response"].strip()) <= 4096):
        return _json_error(_openai_error, "Invalid clarification response", status=400)
    from tools.clarify_gateway import get_pending_for_session, resolve_gateway_clarify
    entry = get_pending_for_session(run_id, include_choice_prompts=True)
    if (status.get("status") not in {"running", "waiting_for_approval"} or entry is None
            or entry.clarify_id != body.get("clarify_id") or entry.event.is_set()):
        return _json_error(_openai_error, "Question is no longer active", code="clarify_not_active", status=409)
    if not resolve_gateway_clarify(entry.clarify_id, body["response"]):
        return _json_error(_openai_error, "Question is no longer active", code="clarify_not_active", status=409)
    return web.json_response({"resolved": True, "clarify_id": entry.clarify_id})


def _mark_run_event(self, run_id: str, name: str, **fields: Any) -> None:
    """Record a control-plane event on the run status and (best effort) its SSE stream."""
    self._set_run_status(run_id, "running", last_event=name)
    q = self._run_streams.get(run_id)
    if q is not None:
        with suppress(Exception):
            q.put_nowait(_run_event(run_id, name, **fields))


_APPROVAL_CHOICE_ALIASES = {"approve": "once", "approved": "once", "allow": "once"}


async def _handle_run_approval(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs/{run_id}/approval — resolve a pending run approval."""
    _openai_error = _api_server._openai_error
    run_id, _, _, _, err = _load_owned_run(
        self, request, _api_server=_api_server, permission="approve", active_fallback=False)
    if err is not None:
        return err
    try:
        body = await request.json()
    except Exception:
        return _json_error(_openai_error, "Invalid JSON", status=400)
    raw_choice = str(body.get("choice", "")).strip().lower()
    choice = _APPROVAL_CHOICE_ALIASES.get(raw_choice, raw_choice)
    room_scoped = bool(self._room_grant_token(request))
    raw_request_id = body.get("request_id")
    request_id = raw_request_id.strip() if isinstance(raw_request_id, str) else ""
    # Room grants may resolve exactly one request and never widen to session/always.
    allowed = {"once", "deny"} if room_scoped else {"once", "session", "always", "deny"}
    resolve_all = any(_api_server._coerce_request_bool(body.get(k), default=False) for k in ("all", "resolve_all"))
    approval_session_key = self._run_approval_sessions.get(run_id)
    for failed, message, code, status in (
        (raw_request_id is not None and (not request_id or len(request_id) > 256),
         "Approval request_id is invalid.", "invalid_approval_request", 400),
        (choice not in allowed,
         "Invalid approval choice; expected one of: " + ", ".join(sorted(allowed)),
         "invalid_approval_choice", 400),
        (room_scoped and resolve_all,
         "Room approvals can resolve only one exact request", "invalid_approval_scope", 400),
        (room_scoped and not request_id,
         "Room approvals require the exact request_id.", "approval_request_required", 400),
        (not approval_session_key,
         f"Run has no active approval session: {run_id}", "approval_not_active", 409)):
        if failed:
            return _json_error(_openai_error, message, code=code, status=status)
    try:
        from tools.approval import resolve_gateway_approval
        resolved = resolve_gateway_approval(
            approval_session_key, choice, resolve_all=resolve_all, request_id=request_id or None)
    except Exception as exc:
        logger.exception("[api_server] approval resolution failed for run %s", run_id)
        return _json_error(_openai_error, str(exc), status=500)
    if resolved <= 0:
        return _json_error(
            _openai_error, f"Run has no pending approval: {run_id}", code="approval_not_pending", status=409)
    request_id_field = {"request_id": request_id} if request_id else {}
    _mark_run_event(self, run_id, "approval.responded", choice=choice, **request_id_field, resolved=resolved)
    return web.json_response({
        "object": "hermes.run.approval_response", "run_id": run_id, "choice": choice, **request_id_field,
        "resolved": resolved})


async def _handle_steer_run(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs/{run_id}/steer — inject guidance into a running agent."""
    _openai_error = _api_server._openai_error
    run_id, status, agent, _, err = _load_owned_run(
        self, request, _api_server=_api_server, permission=None, active_fallback=False)
    if err is not None:
        return err
    # /stop keeps agent refs during cooperative shutdown, so the status gate (not the
    # agent ref) is what rejects stop-then-steer.
    if status.get("status") != "running" or not hasattr(agent, "steer"):
        return _json_error(
            _openai_error, f"Run is not currently accepting steer input: {run_id}",
            code="run_not_accepting_steer", status=409)
    body, err = await self._read_json_body(request)
    if err:
        return err
    # The request body can yield to completion or Stop. Recheck the owned run
    # before touching the agent or updating its status.
    run_id, status, agent, _, err = _load_owned_run(
        self, request, _api_server=_api_server, permission=None, active_fallback=False)
    if err is not None:
        return err
    if status.get("status") != "running" or run_id in self._stopping_run_ids or not hasattr(agent, "steer"):
        return _json_error(
            _openai_error, f"Run is not currently accepting steer input: {run_id}",
            code="run_not_accepting_steer", status=409)
    raw_text = body.get("input") or body.get("message") or body.get("text") or ""
    steer_text = _api_server._normalize_chat_content(raw_text).strip()
    if not steer_text:
        return _json_error(
            _openai_error, "Missing non-empty steer text; expected 'input', 'message', or 'text'.",
            code="invalid_steer_input", status=400)
    try:
        accepted = bool(agent.steer(steer_text))
    except Exception as exc:
        logger.exception("[api_server] steer failed for run %s", run_id)
        return _json_error(_openai_error, _api_server._redact_api_error_text(exc), code="steer_failed", status=500)
    if not accepted:
        return _json_error(
            _openai_error, f"Run did not accept steer text: {run_id}", code="steer_not_accepted", status=409)
    # Tool workers can publish an approval concurrently. Steering is input
    # delivery and must not overwrite that state or clear its approval payload.
    queue = self._run_streams.get(run_id)
    if queue is not None:
        with suppress(Exception):
            queue.put_nowait(_run_event(run_id, "run.steered", accepted=True))
    return web.json_response({"object": "hermes.run.steer", "run_id": run_id, "accepted": True})


async def _handle_stop_run(self, request: "web.Request", *, _api_server) -> "web.Response":
    """POST /v1/runs/{run_id}/stop — interrupt a running agent."""
    _openai_error = _api_server._openai_error
    run_id, status, agent, task, err = _load_owned_run(
        self, request, _api_server=_api_server, permission="stop", active_fallback=True)
    if err is not None:
        return err
    if status.get("status") in TERMINAL_STATUSES:
        return web.json_response(status)
    if agent is None and task is None:
        return _json_error(
            _openai_error, f"Run is not active in this gateway process: {run_id}",
            code="run_not_active", status=409)
    gate = self._run_live_handoffs.get(run_id)
    if gate is not None:
        # Pieverse: a run offered to a live Bot Chat owner stops through its handoff gate.
        state, record = await asyncio.to_thread(gate.withdraw)
        status = self._run_statuses.get(run_id, status)
        if status.get("status") in TERMINAL_STATUSES:
            return web.json_response(status)
        if _owner_has_turn(record) is not None:
            self._set_run_status(run_id, str(status.get("status") or "running"), **_delivery_facts(record))
            return _json_error(
                _openai_error, f"The live Bot Chat owner already took this run's turn and finishes it there: {run_id}",
                code="run_delivered_to_live_owner", status=409)
        if state != "local":
            self._set_run_status(run_id, "stopping", last_event="run.stopping")
            self._stopping_run_ids.add(run_id)
            return web.json_response({"run_id": run_id, "status": "stopping"})
        agent = self._active_run_agents.get(run_id)
    broker = self._run_host_tools.get(run_id)
    if broker is not None:
        broker.close()
    self._set_run_status(run_id, "stopping", last_event="run.stopping")
    self._stopping_run_ids.add(run_id)
    from tools.clarify_gateway import clear_session
    clear_session(run_id)
    if agent is not None:
        with suppress(Exception):
            _api_server.request_hard_interrupt(agent, "Stop requested via API")
        # Reap only this run's background processes (epoch-gated inside, so a concurrent
        # run on the same session_id keeps its own); no-op if the run already finished.
        _api_server._reap_disconnected_agent_processes(agent, source="api_server_run_stop")
    return web.json_response({"run_id": run_id, "status": "stopping"})


async def _sweep_orphaned_runs(self) -> None:
    """Periodically expire transport buffers and terminal status records."""
    from gateway.owner_chat_attachments import sweep_attachments
    next_attachment_sweep = time.monotonic() + 3600
    while True:
        await asyncio.sleep(60)
        self._sweep_orphaned_runs_once(time.time())
        if time.monotonic() >= next_attachment_sweep:
            await asyncio.to_thread(sweep_attachments)
            next_attachment_sweep = time.monotonic() + 3600


def _sweep_orphaned_runs_once(self, now: Optional[float] = None) -> None:
    """Expire old SSE buffers without treating transport age as run age."""
    if now is None:
        now = time.time()
    for run_id, created_at in list(self._run_streams_created.items()):
        if now - created_at <= self._RUN_STREAM_TTL or run_id in self._run_stream_subscribers:
            continue
        logger.debug("[api_server] sweeping expired run transport %s", run_id)
        task = self._active_run_tasks.get(run_id)
        # Transport TTL bounds buffering; live control state survives until the task returns.
        _drop_run_transport(self, run_id)
        if task is None or task.done():
            _unregister_approval_notify(self._run_approval_sessions.get(run_id))
            _retire_live_run(self, run_id)
    for run_id, status in list(self._run_statuses.items()):
        if (status.get("status") in TERMINAL_STATUSES
                and now - float(status.get("updated_at", 0) or 0) > self._RUN_STATUS_TTL):
            _forget_run(self, run_id, self._run_statuses, self._run_idempotency_ids)
