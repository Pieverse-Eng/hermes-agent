"""Bounded profile scratch for signed owner uploads. Only immutable receipts enter chat history."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import shutil
import sqlite3
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import unquote
from uuid import UUID, uuid4

from gateway.status import _try_acquire_file_lock
from hermes_constants import get_hermes_home

FILE_LIMIT = 25 * 1024**2
PROFILE_LIMIT = 256 * 1024**2
FREE_RESERVE = 128 * 1024**2
TTL = 24 * 3600
MAX_ITEMS = 512
CHUNK = 128 * 1024
MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_FRAMES = 32
logger = logging.getLogger(__name__)
_image_decoder = BoundedSemaphore(1)


class AttachmentError(ValueError):
    def __init__(self, code, status, message):
        super().__init__(message)
        self.code = code
        self.status = status


def unavailable():
    return AttachmentError("attachment_unavailable", 410, "Attachment expired or unavailable. Attach the file again.")


def _root():
    return get_hermes_home() / "cache" / "pip-attachments"


@dataclass(frozen=True)
class Attachment:
    attachment_id: str
    name: str
    size: int
    kind: str
    path: Path

    def receipt(self):
        return {"attachmentId": self.attachment_id, "name": self.name, "size": self.size, "kind": self.kind}


def public_attachments(items):
    if not isinstance(items, list):
        return []
    return [{key: item[key] for key in ("attachmentId", "name", "size", "kind")} for item in items[:4]
            if isinstance(item, dict) and isinstance(item.get("attachmentId"), str)
            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item["attachmentId"])
            and isinstance(item.get("name"), str) and 0 < len(item["name"]) <= 255
            and not re.search(r"[/\\\x00-\x1f\x7f]", item["name"])
            and isinstance(item.get("size"), int) and 0 < item["size"] <= FILE_LIMIT
            and item.get("kind") in ("image", "file")]


@contextmanager
def _index(root):
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / "index.db", timeout=3, isolation_level=None)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS uploads (
            id TEXT PRIMARY KEY, scope TEXT NOT NULL, name TEXT NOT NULL, reserved INTEGER NOT NULL,
            size INTEGER NOT NULL, path TEXT NOT NULL, kind TEXT, expires INTEGER NOT NULL)""")
        yield db
        db.execute("COMMIT")
    finally:
        db.close()


def _scope(binding):
    return hashlib.sha256(f"{binding.instance_id}/{binding.owner_id}/{binding.session_id}".encode()).hexdigest()


def _remove(root, db, item, rel):
    path = root / rel
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        raise unavailable()
    lock = path.with_name(path.name + ".pin")
    if lock.exists():
        with lock.open("r+b") as file:
            if not _try_acquire_file_lock(file):
                return
        lock.unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    db.execute("DELETE FROM uploads WHERE id=?", (item,))
    for parent in [path.parent, path.parent.parent]:
        try:
            parent.rmdir()
        except OSError:
            break


def _sweep(root, db):
    expired = db.execute("SELECT id,path FROM uploads WHERE expires <= ?", (int(time.time()),)).fetchall()
    for item, rel in expired:
        _remove(root, db, item, rel)


def sweep_attachments():
    root = _root()
    if (root / "index.db").exists():
        try:
            with _index(root) as db:
                _sweep(root, db)
        except (sqlite3.Error, OSError, AttachmentError):
            logger.warning("Owner chat attachment sweep could not finish", exc_info=True)


def _reserve(root, binding, name, amount, head):
    scope = _scope(binding)
    item = str(uuid4())
    # Only a safe extension accompanies the opaque ID. The original name stays in metadata.
    image = _image_suffix(head)
    suffix = Path(name).suffix.lower()
    extension = image or (suffix if re.fullmatch(r"\.[a-z0-9]{1,12}", suffix) else "")
    if not image and suffix in {*_IMAGE_EXTENSIONS.values(), ".jpeg", ".tif", ".heif"}:
        raise AttachmentError("invalid_image", 400, "The image could not be decoded.")
    kind = "image" if image else "file"
    rel = f"{scope}/{'images' if image else 'files'}/{item}{extension}"
    with _index(root) as db:
        _sweep(root, db)
        count, total, pending = db.execute(
            "SELECT COUNT(*), COALESCE(SUM(reserved),0), COALESCE(SUM(CASE WHEN kind IS NULL THEN reserved ELSE 0 END),0) FROM uploads"
        ).fetchone()
        if count >= MAX_ITEMS or total + amount > PROFILE_LIMIT or shutil.disk_usage(root).free - pending - amount < FREE_RESERVE:
            raise AttachmentError("attachment_capacity", 507, "Attachment storage is full. Try again later.")
        # Commit the reservation before creating a file. Incomplete uploads expire after five minutes.
        db.execute("INSERT INTO uploads VALUES (?,?,?,?,0,?,NULL,?)",
                   (item, scope, name, amount, rel, int(time.time()) + 300))
    return Attachment(item, name, 0, kind, root / rel)


_IMAGE_EXTENSIONS = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/gif": ".gif",
                     "image/bmp": ".bmp", "image/tiff": ".tiff", "image/avif": ".avif", "image/heic": ".heic",
                     "image/x-icon": ".ico"}


def _image_suffix(head):
    from agent.image_routing import _sniff_mime_from_bytes
    return _IMAGE_EXTENSIONS.get(_sniff_mime_from_bytes(head))


def _validate_image(path):
    from PIL import Image
    if path.suffix == ".heic":
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except ImportError:
            raise AttachmentError("invalid_image", 415, "HEIC images are unavailable on this Agent.") from None
    try:
        with Image.open(path) as image:
            image.verify()
        # Header validation alone accepts truncated JPEGs. Bound the decoded workload
        # before loading each frame and never keep multiple decoded frames.
        with Image.open(path) as image:
            pixels = 0
            for frame in range(MAX_IMAGE_FRAMES + 1):
                try:
                    image.seek(frame)
                except EOFError:
                    break
                pixels += image.width * image.height
                if frame >= MAX_IMAGE_FRAMES or pixels > MAX_IMAGE_PIXELS:
                    raise AttachmentError("image_too_large", 413, "Choose a smaller image with fewer frames.")
                image.load()
    except (OSError, SyntaxError, Image.DecompressionBombError, ValueError) as exc:
        if isinstance(exc, AttachmentError):
            raise
        raise AttachmentError("invalid_image", 400, "The image could not be decoded.") from exc


def _publish(root, attachment, size):
    if attachment.kind == "image":
        with _image_decoder:
            _validate_image(attachment.path)
    with _index(root) as db:
        updated = db.execute("UPDATE uploads SET reserved=?,size=?,kind=?,expires=? WHERE id=?",
                             (size, size, attachment.kind, int(time.time()) + TTL, attachment.attachment_id))
        if updated.rowcount != 1:
            raise unavailable()
    return Attachment(attachment.attachment_id, attachment.name, size, attachment.kind, attachment.path)


async def receive_attachment(request, binding):
    name = unquote(request.headers.get("X-Attachment-Filename", ""), errors="strict")
    if (not name.strip() or len(name.encode()) > 255 or name in (".", "..") or
            re.search(r"[/\\\x00-\x1f\x7f]", name) or request.content_type != "application/octet-stream"
            or request.headers.get("Content-Encoding", "identity") != "identity"):
        raise AttachmentError("invalid_attachment", 400, "Choose a file with a valid name.")
    length = request.content_length
    if length == 0 or (length is not None and length > FILE_LIMIT):
        raise AttachmentError("invalid_attachment_size", 413, "Choose a nonempty file of 25 MiB or less.")
    root = _root()
    try:
        async with asyncio.timeout(10):
            head = await request.content.readexactly(min(length or 16, 16))
    except asyncio.IncompleteReadError as exc:
        head = exc.partial
    if not head:
        raise AttachmentError("invalid_attachment_size", 400, "Choose a nonempty file.")
    attachment = await asyncio.to_thread(_reserve, root, binding, name, length or FILE_LIMIT, head)
    partial = attachment.path
    size = len(head)
    digest = hashlib.sha256(head)
    try:
        partial.parent.mkdir(parents=True, exist_ok=True)
        with partial.with_name(partial.name + ".pin").open("a+b") as pin:
            if not _try_acquire_file_lock(pin):
                raise unavailable()
            with partial.open("xb") as file:
                file.write(head)
                async with asyncio.timeout(120):
                    async for chunk in request.content.iter_chunked(CHUNK):
                        size += len(chunk)
                        if size > (length or FILE_LIMIT):
                            raise AttachmentError("invalid_attachment_size", 413, "File exceeds the upload limit.")
                        digest.update(chunk)
                        await asyncio.to_thread(file.write, chunk)
            if (length is not None and size != length) or digest.hexdigest() != request.headers["X-Pip-Content-Sha256"]:
                raise AttachmentError("invalid_attachment", 400, "The uploaded file was incomplete or changed.")
            return await asyncio.to_thread(_publish, root, attachment, size)
    except BaseException:
        with _index(root) as db:
            _remove(root, db, attachment.attachment_id, str(partial.relative_to(root)))
        raise


def _select(db, binding, ids):
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 4 or not all(isinstance(i, str) for i in ids)
            or len(set(ids)) != len(ids)):
        raise AttachmentError("invalid_attachments", 400, "Choose up to four distinct attachments.")
    result = []
    for item in ids:
        try:
            if str(UUID(item)) != item:
                raise ValueError
        except ValueError:
            raise unavailable() from None
        row = db.execute("SELECT name,size,kind,path FROM uploads WHERE id=? AND scope=? AND kind IS NOT NULL AND expires>?",
                         (item, _scope(binding), int(time.time()))).fetchone()
        if not row:
            raise unavailable()
        result.append(Attachment(item, *row[:3], _root() / row[3]))
    return result


def stage_for_turn(binding, ids):
    root = _root()
    if not (root / "index.db").is_file():
        raise unavailable()
    with _index(root) as db:
        attachments = _select(db, binding, ids)
        if any(not a.path.is_file() or a.path.is_symlink() or not a.path.resolve().is_relative_to(root.resolve()) for a in attachments):
            raise unavailable()
        return attachments


@contextmanager
def turn_message(agent, text, attachments):
    if not attachments:
        yield text
        return
    from agent.image_routing import build_native_content_parts, decide_image_input_mode
    from hermes_cli.config import load_config
    with ExitStack() as stack:
        for attachment in attachments:
            try:
                handle = stack.enter_context(attachment.path.with_name(attachment.path.name + ".pin").open("r+b"))
                if not _try_acquire_file_lock(handle) or not attachment.path.is_file():
                    raise unavailable()
            except FileNotFoundError:
                raise unavailable() from None
        files = [a for a in attachments if a.kind == "file"]
        images = [str(a.path) for a in attachments if a.kind == "image"]
        prompt = "\n".join([text, *[f"Attached file {a.name!r}: {a.path}" for a in files]]).strip()
        if images and getattr(agent, "api_mode", "") != "codex_app_server" and decide_image_input_mode(
                getattr(agent, "provider", ""), getattr(agent, "model", ""), load_config(),
                requested_provider=getattr(agent, "requested_provider", "")) == "native":
            parts, skipped = build_native_content_parts(prompt, images)
            if skipped:
                raise unavailable()
            yield parts
        else:
            yield "\n".join([prompt, *[f"[Image attached at: {p}]" for p in images]]).strip()
