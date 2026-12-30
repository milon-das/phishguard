"""
Zero-storage blind WebSocket signaling relay for Cybersecurity Toolkit P2P File Share.

Security guarantees:
- NEVER stores files, chunks, keys, hashes, or metadata on disk or in any database.
- All signaling envelopes (WebRTC SDP offer/answer & ICE candidates) are encrypted
  end-to-end on the phones with ChaCha20-Poly1305 before transmission; this relay
  cannot read peer IPs, LAN topology, or DTLS fingerprints.
- At most 2 peers (1 sender, 1 receiver) per opaque room ID.
- Strictly bounded memory, message size, message count, and TTL.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

ROOM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
MAX_ACTIVE_ROOMS = int(os.getenv("SHARE_MAX_ROOMS", "256"))
MAX_MESSAGE_BYTES = 16 * 1024  # 16 KB max encrypted signaling envelope
MAX_MESSAGES_PER_PEER = 80
ROOM_TTL_SECONDS = 600  # 10 minutes max

router = APIRouter()


@dataclass
class _Room:
    created_at: float = field(default_factory=time.monotonic)
    sender: Optional[WebSocket] = None
    receiver: Optional[WebSocket] = None
    sender_msgs: int = 0
    receiver_msgs: int = 0
    pending_for_sender: list[str] = field(default_factory=list)
    pending_for_receiver: list[str] = field(default_factory=list)

    def is_expired(self, now: float) -> bool:
        return (now - self.created_at) > ROOM_TTL_SECONDS

    def is_empty(self) -> bool:
        return self.sender is None and self.receiver is None


_rooms: dict[str, _Room] = {}
_rooms_lock = asyncio.Lock()


def _prune_expired_unlocked(now: float) -> None:
    expired = [rid for rid, r in _rooms.items() if r.is_expired(now)]
    for rid in expired:
        _rooms.pop(rid, None)


def build_ice_config() -> dict:
    """Return STUN servers plus optional operator-configured TURN credentials."""
    servers: list[dict] = [
        {"urls": "stun:stun.l.google.com:19302"},
        {"urls": "stun:stun1.l.google.com:19302"},
        {"urls": "stun:stun.cloudflare.com:3478"},
    ]
    turn_url = os.getenv("TURN_URL", "").strip()
    turn_user = os.getenv("TURN_USERNAME", "").strip()
    turn_cred = os.getenv("TURN_CREDENTIAL", "").strip()
    if turn_url and turn_user and turn_cred:
        servers.append(
            {
                "urls": turn_url,
                "username": turn_user,
                "credential": turn_cred,
            }
        )
    turn_tls_url = os.getenv("TURN_TLS_URL", "").strip()
    if turn_tls_url and turn_user and turn_cred:
        servers.append(
            {
                "urls": turn_tls_url,
                "username": turn_user,
                "credential": turn_cred,
            }
        )
    return {
        "iceServers": servers,
        "hasTurn": bool(turn_url or turn_tls_url),
    }


@router.get("/share/ice-config")
async def share_ice_config():
    return build_ice_config()


# ---------------------------------------------------------------------------
# Zero-storage encrypted binary WSS fallback tunnel (for strict symmetric NAT
# / carrier CGNAT when direct WebRTC STUN hole-punching fails).
#
# - Pure RAM passthrough: NEVER buffers to disk, NEVER stores files.
# - Every 64 KB binary frame is already encrypted end-to-end with
#   X25519 + HKDF-SHA256 + ChaCha20-Poly1305 on the phones.
# - Strictly bounded: max 64 rooms, max 80 KB/frame, max 2 peers, 15 min TTL.
# ---------------------------------------------------------------------------

MAX_STREAM_ROOMS = int(os.getenv("SHARE_MAX_STREAM_ROOMS", "64"))
MAX_STREAM_FRAME_BYTES = 80 * 1024  # 64 KB chunk + headers + 16B MAC
STREAM_IDLE_TIMEOUT = 90
STREAM_TTL_SECONDS = 900


@dataclass
class _StreamRoom:
    created_at: float = field(default_factory=time.monotonic)
    sender: Optional[WebSocket] = None
    receiver: Optional[WebSocket] = None
    sender_ready: asyncio.Event = field(default_factory=asyncio.Event)
    receiver_ready: asyncio.Event = field(default_factory=asyncio.Event)

    def is_expired(self, now: float) -> bool:
        return (now - self.created_at) > STREAM_TTL_SECONDS

    def is_empty(self) -> bool:
        return self.sender is None and self.receiver is None


_stream_rooms: dict[str, _StreamRoom] = {}
_stream_lock = asyncio.Lock()


def _prune_stream_rooms_unlocked(now: float) -> None:
    expired = [rid for rid, r in _stream_rooms.items() if r.is_expired(now)]
    for rid in expired:
        _stream_rooms.pop(rid, None)


@router.websocket("/ws/share/{room_id}/stream")
async def share_encrypted_stream_ws(
    websocket: WebSocket,
    room_id: str,
    role: str = "",
):
    if not ROOM_ID_RE.match(room_id) or role not in ("sender", "receiver"):
        await websocket.close(code=4000, reason="Invalid stream room or role")
        return

    now = time.monotonic()
    async with _stream_lock:
        _prune_stream_rooms_unlocked(now)
        room = _stream_rooms.get(room_id)
        if room is None:
            if len(_stream_rooms) >= MAX_STREAM_ROOMS:
                await websocket.close(code=4008, reason="Stream relay busy")
                return
            room = _StreamRoom(created_at=now)
            _stream_rooms[room_id] = room

        if role == "sender" and room.sender is not None:
            await websocket.close(code=4003, reason="Sender slot occupied")
            return
        if role == "receiver" and room.receiver is not None:
            await websocket.close(code=4003, reason="Receiver slot occupied")
            return

    await websocket.accept()

    async with _stream_lock:
        room = _stream_rooms.get(room_id)
        if room is None or room.is_expired(time.monotonic()):
            await websocket.close(code=4001, reason="Stream room expired")
            return
        if role == "sender":
            room.sender = websocket
            room.sender_ready.set()
            peer_ready_event = room.receiver_ready
        else:
            room.receiver = websocket
            room.receiver_ready.set()
            peer_ready_event = room.sender_ready

    try:
        # Wait until the other peer connects (max 60s), then send 1-byte ready byte
        await asyncio.wait_for(peer_ready_event.wait(), timeout=60)
        # 0x00 control marker = both peers live & paired
        await websocket.send_bytes(b"\x00")

        while True:
            if room.is_expired(time.monotonic()):
                await websocket.close(code=4001, reason="Stream TTL exceeded")
                break
            data = await asyncio.wait_for(
                websocket.receive_bytes(),
                timeout=STREAM_IDLE_TIMEOUT,
            )
            if len(data) > MAX_STREAM_FRAME_BYTES:
                await websocket.close(code=4009, reason="Frame too large")
                break
            target = room.receiver if role == "sender" else room.sender
            if target is None:
                break
            # Pure RAM-to-RAM forwarding of already-encrypted ChaCha20-Poly1305 frames.
            await target.send_bytes(data)
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    except Exception:
        pass
    finally:
        other: Optional[WebSocket] = None
        async with _stream_lock:
            room = _stream_rooms.get(room_id)
            if room is not None:
                if role == "sender" and room.sender is websocket:
                    room.sender = None
                    other = room.receiver
                elif role == "receiver" and room.receiver is websocket:
                    room.receiver = None
                    other = room.sender
                if room.is_empty():
                    _stream_rooms.pop(room_id, None)
        if other is not None:
            try:
                await other.close(code=1000, reason="Peer closed stream")
            except Exception:
                pass


@router.websocket("/ws/share/{room_id}")
async def share_signaling_ws(websocket: WebSocket, room_id: str, role: str = ""):
    if not ROOM_ID_RE.match(room_id) or role not in ("sender", "receiver"):
        await websocket.close(code=4000, reason="Invalid room or role")
        return

    now = time.monotonic()
    async with _rooms_lock:
        _prune_expired_unlocked(now)
        room = _rooms.get(room_id)
        if room is None:
            if len(_rooms) >= MAX_ACTIVE_ROOMS:
                await websocket.close(code=4008, reason="Relay busy")
                return
            room = _Room(created_at=now)
            _rooms[room_id] = room

        if role == "sender" and room.sender is not None:
            await websocket.close(code=4003, reason="Sender slot occupied")
            return
        if role == "receiver" and room.receiver is not None:
            await websocket.close(code=4003, reason="Receiver slot occupied")
            return

    await websocket.accept()

    peer_to_notify: Optional[WebSocket] = None
    queued: list[str] = []

    async with _rooms_lock:
        room = _rooms.get(room_id)
        if room is None or room.is_expired(time.monotonic()):
            await websocket.close(code=4001, reason="Room expired")
            return
        if role == "sender":
            room.sender = websocket
            peer_to_notify = room.receiver
            queued = list(room.pending_for_sender)
            room.pending_for_sender.clear()
        else:
            room.receiver = websocket
            peer_to_notify = room.sender
            queued = list(room.pending_for_receiver)
            room.pending_for_receiver.clear()

    # Replay any queued blind envelopes and announce peer presence.
    try:
        if peer_to_notify is not None:
            await peer_to_notify.send_text(json.dumps({"event": "peer_ready"}))
            await websocket.send_text(json.dumps({"event": "peer_ready"}))
        for msg in queued:
            await websocket.send_text(msg)
    except Exception:
        pass

    try:
        while True:
            raw = await asyncio.wait_for(
                websocket.receive_text(),
                timeout=ROOM_TTL_SECONDS,
            )
            if len(raw.encode("utf-8")) > MAX_MESSAGE_BYTES:
                await websocket.close(code=4009, reason="Envelope too large")
                break

            target: Optional[WebSocket] = None
            async with _rooms_lock:
                room = _rooms.get(room_id)
                if room is None or room.is_expired(time.monotonic()):
                    await websocket.close(code=4001, reason="Room expired")
                    break
                if role == "sender":
                    room.sender_msgs += 1
                    if room.sender_msgs > MAX_MESSAGES_PER_PEER:
                        await websocket.close(code=4029, reason="Rate limit")
                        break
                    target = room.receiver
                    if target is None:
                        if len(room.pending_for_receiver) < 32:
                            room.pending_for_receiver.append(raw)
                        continue
                else:
                    room.receiver_msgs += 1
                    if room.receiver_msgs > MAX_MESSAGES_PER_PEER:
                        await websocket.close(code=4029, reason="Rate limit")
                        break
                    target = room.sender
                    if target is None:
                        if len(room.pending_for_sender) < 32:
                            room.pending_for_sender.append(raw)
                        continue

            try:
                await target.send_text(raw)
            except Exception:
                pass
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    finally:
        other: Optional[WebSocket] = None
        async with _rooms_lock:
            room = _rooms.get(room_id)
            if room is not None:
                if role == "sender" and room.sender is websocket:
                    room.sender = None
                    other = room.receiver
                elif role == "receiver" and room.receiver is websocket:
                    room.receiver = None
                    other = room.sender
                if room.is_empty():
                    _rooms.pop(room_id, None)
        if other is not None:
            try:
                await other.send_text(json.dumps({"event": "peer_left"}))
            except Exception:
                pass
