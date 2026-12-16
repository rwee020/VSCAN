import asyncio
import time

from ..services import pending_upload_service

_UPLOAD_DEDUPE_TTL_SECONDS = pending_upload_service.PENDING_UPLOAD_TTL_SECONDS
_seen_webhook_events: dict[str, float] = {}
_seen_message_ids: dict[str, float] = {}
_webhook_dedupe_lock = asyncio.Lock()


async def _claim_webhook_event(event, message_id: str | None = None) -> bool:
    event_id = getattr(event, "webhook_event_id", None)
    if not isinstance(event_id, str) or not event_id:
        event_id = None

    async with _webhook_dedupe_lock:
        now = time.monotonic()
        for records in (_seen_webhook_events, _seen_message_ids):
            expired = [key for key, expiry in records.items() if expiry <= now]
            for key in expired:
                del records[key]

        if event_id is not None and event_id in _seen_webhook_events:
            return False
        if message_id is not None and message_id in _seen_message_ids:
            return False

        expires_at = now + _UPLOAD_DEDUPE_TTL_SECONDS
        if event_id is not None:
            _seen_webhook_events[event_id] = expires_at
        if message_id is not None:
            _seen_message_ids[message_id] = expires_at
        return True


def _is_recent_upload_event(event) -> bool:
    timestamp = getattr(event, "timestamp", None)
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        return False
    age_seconds = time.time() - timestamp / 1000
    return age_seconds < _UPLOAD_DEDUPE_TTL_SECONDS
