"""Platform-attested, per-turn identity for hosted owner chat and private plugin surfaces."""
from __future__ import annotations

import base64
import json
import os
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

_PUBLIC_KEY = Path("/etc/hermes/config/pip-owner-public.pem")


@dataclass(frozen=True, slots=True)
class OwnerChatBinding:
    owner_id: str
    instance_id: str
    session_id: str
    run_key: str
    user_text: str | None = field(default=None, repr=False, compare=False)


_current: ContextVar[tuple[OwnerChatBinding, Event] | None] = ContextVar("hosted_owner_chat", default=None)


def current_owner_chat() -> OwnerChatBinding | None:
    from agent.delegation_context import is_dispatcher_owned_worker_context
    scope = _current.get()
    return scope[0] if scope and scope[1].is_set() and is_dispatcher_owned_worker_context() else None


@contextmanager
def owner_chat_scope(binding):
    live = Event()
    live.set()
    token = _current.set((binding, live) if binding else None)
    try:
        yield
    finally:
        # A copied context may outlive this turn in a queued callback.
        live.clear()
        _current.reset(token)


def owner_chat_available() -> bool:
    return bool(os.environ.get("INSTANCE_ID") and _PUBLIC_KEY.is_file())


def verify_owner_request(headers, method: str, path: str, session_id: str, *,
                         run_key: str = "", body_sha256: str | None = None) -> OwnerChatBinding:
    """Verify the exact signed operation. Streaming uploads compare their digest before publishing."""
    from hermes_constants import get_hermes_home, get_routing_process_hermes_home

    h = {k.lower(): v for k, v in headers.items()}
    owner = h.get("x-pip-owner-id", "")
    instance = h.get("x-pip-instance-id", "")
    digest = h.get("x-pip-content-sha256", "")
    try:
        expiry = int(h["x-pip-owner-exp"])
        now = time.time()
        if (get_hermes_home().resolve() != get_routing_process_hermes_home().resolve() or not now <= expiry <= now + 120
                or instance != os.environ.get("INSTANCE_ID") or str(UUID(instance)) != instance
                or not (re.fullmatch(r"0x[0-9a-f]{40}", owner) or str(UUID(owner)) == owner)
                or not isinstance(session_id, str) or session_id != h.get("x-hermes-session-key")
                or session_id != "agent-chat-" + str(UUID(session_id.removeprefix("agent-chat-")))
                or not re.fullmatch(r"[0-9a-f]{64}", digest) or (body_sha256 is not None and digest != body_sha256)):
            raise ValueError
        signature = h["x-pip-owner-proof"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{86}", signature):
            raise ValueError
        public = load_pem_public_key(_PUBLIC_KEY.read_bytes())
        if not isinstance(public, Ed25519PublicKey):
            raise ValueError
        payload = ["pip-owner-v1", owner, instance, session_id, method.upper(), path, run_key, expiry, digest]
        public.verify(base64.urlsafe_b64decode(signature + "=="),
                      json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
    except (InvalidSignature, KeyError, ValueError, TypeError, OSError) as exc:
        raise ValueError("Invalid or expired owner chat proof") from exc
    return OwnerChatBinding(owner, instance, session_id, run_key)
