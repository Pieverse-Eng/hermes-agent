"""Signed owner chat routes. Neither upload nor feedback dispatches a model turn."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from contextlib import ExitStack

from urllib.parse import quote

from aiohttp import web

from gateway.owner_chat import verify_owner_request
from gateway.owner_chat_attachments import AttachmentError, receive_attachment


def public_reactions(reactions):
    return [{"author": r["author"], "emoji": r["emoji"]} for r in reactions if isinstance(r, dict)
            and r.get("author") in ("user", "agent") and isinstance(r.get("emoji"), str)]


async def handle(self, request):
    from gateway.platforms.api_server import _error_response
    if not self._expected_api_key() or self._room_grant_token(request):
        return self._auth_failed_response()
    auth = self._check_auth(request)
    if auth is not None:
        return auth
    session_id = request.match_info["session_id"]
    reaction = request.method == "PUT"
    raw = await request.read() if request.method != "POST" else None
    try:
        binding = verify_owner_request(request.headers, request.method, request.raw_path, session_id,
                                       run_key=request.headers.get("X-Attachment-Filename", "") if request.method == "POST" else "",
                                       body_sha256=hashlib.sha256(raw).hexdigest() if raw is not None else None)
    except ValueError:
        return _error_response("Owner authorization required.", 403, code="invalid_owner_proof")
    session, err = await self._get_existing_session_or_404(session_id)
    if err is not None:
        return err
    if session.get("source") != "api_server":
        return _error_response("Private chat session required.", 403, code="invalid_owner_session")
    room = await self._room_session_refusal(session_id)
    if room is not None:
        return room
    if request.method in {"GET", "HEAD"}:
        from gateway.platforms.api_server_runs import _pin_request_attachments
        with ExitStack() as pins:
            try:
                [item] = await _pin_request_attachments(pins, binding, [request.match_info["attachment_id"]])
                handle = pins.enter_context(item.path.open("rb"))
            except (AttachmentError, FileNotFoundError):
                return _error_response("Attachment expired or unavailable.", 410, code="attachment_unavailable")
            response = web.StreamResponse(headers={
                "Content-Type": "application/octet-stream", "Content-Length": str(item.size),
                "Content-Disposition": "attachment; filename*=UTF-8''" + quote(item.name, safe=""),
                "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"})
            if request.method == "HEAD":
                return response
            await response.prepare(request)
            while chunk := await asyncio.to_thread(handle.read, 128 * 1024):
                await response.write(chunk)
            await response.write_eof()
            return response
    if not reaction:
        try:
            item = await receive_attachment(request, binding)
        except AttachmentError as exc:
            return _error_response(str(exc), exc.status, code=exc.code)
        except (TimeoutError, UnicodeError):
            return _error_response("Attachment upload incomplete.", 400, code="invalid_attachment")
        return web.json_response(item.receipt(), status=201)
    row_id = request.match_info["message_id"]
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError):
        payload = None
    allowed = ("👍", "❤️", "🎉", "😂", "🤔", "👎", None)
    if not isinstance(payload, dict) or set(payload) != {"emoji"} or payload["emoji"] not in allowed:
        return _error_response("Invalid reaction.", 400, code="invalid_reaction")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", row_id) or int(row_id) > 2**63 - 1:
        return _error_response("Message not found.", 404, code="message_not_found")
    db = await self._ensure_session_db_async()
    reactions = await asyncio.to_thread(db.set_message_reaction, session_id, int(row_id), payload["emoji"],
                                        replace=True, chat_rows_only=True)
    if reactions is None:
        return _error_response("Message not found.", 404, code="message_not_found")
    return web.json_response({"messageId": row_id, "reactions": public_reactions(reactions)})
