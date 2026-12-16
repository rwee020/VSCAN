import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4


PENDING_UPLOAD_TTL_SECONDS = 300
logger = logging.getLogger("uvicorn.error")


class PendingUploadError(Exception):
    pass


class PendingUploadAlreadyExistsError(PendingUploadError):
    pass


class PendingUploadValidationError(PendingUploadError):
    pass


class PendingUploadState(str, Enum):
    SELECTING_DEVICE = "selecting_device"
    PROCESSING = "processing"


@dataclass(frozen=True)
class PendingUpload:
    message_id: str
    file_name: str
    file_size: int
    received_at: datetime
    expires_at: float
    state: PendingUploadState


@dataclass(frozen=True)
class PendingUploadClaim:
    upload: PendingUpload
    processing_id: str


@dataclass
class _PendingUploadRecord:
    message_id: str
    file_name: str
    file_size: int
    received_at: datetime
    expires_at: float
    state: PendingUploadState
    processing_id: str | None = None


_pending_uploads: dict[int, _PendingUploadRecord] = {}
_pending_uploads_lock = asyncio.Lock()
_monotonic = time.monotonic


def _log_record(
    event: str,
    member_oid: int | str,
    record: _PendingUploadRecord | None,
    *,
    reason: str | None = None,
    now: float | None = None,
) -> None:
    if now is None:
        now = _monotonic()
    remaining = record.expires_at - now if record is not None else None
    expires_at = (
        datetime.fromtimestamp(
            time.time() + remaining,
            tz=timezone.utc,
        ).isoformat()
        if remaining is not None
        else "N/A"
    )
    logger.info(
        "Pending upload %s | Member OID=%s | Message ID=%s | File Name=%r | "
        "File Size=%s | Received At=%s | Expires At=%s "
        "(monotonic=%s) | Remaining Seconds=%s | State=%s | Processing ID=%s | "
        "Pending Count=%s | Reason=%s",
        event,
        member_oid,
        record.message_id if record is not None else "N/A",
        record.file_name if record is not None else "N/A",
        record.file_size if record is not None else "N/A",
        record.received_at.isoformat() if record is not None else "N/A",
        expires_at,
        record.expires_at if record is not None else "N/A",
        f"{max(0.0, remaining):.3f}" if remaining is not None else "N/A",
        record.state.value if record is not None else "N/A",
        record.processing_id if record is not None else "N/A",
        len(_pending_uploads),
        reason or "-",
    )


def _snapshot(record: _PendingUploadRecord) -> PendingUpload:
    return PendingUpload(
        message_id=record.message_id,
        file_name=record.file_name,
        file_size=record.file_size,
        received_at=record.received_at,
        expires_at=record.expires_at,
        state=record.state,
    )


def _expire_record_if_needed(
    member_oid: int,
    record: _PendingUploadRecord,
    now: float,
    include_processing: bool = False,
) -> bool:
    if (
        (include_processing or record.state is not PendingUploadState.PROCESSING)
        and now >= record.expires_at
    ):
        del _pending_uploads[member_oid]
        _log_record(
            "expired",
            member_oid,
            record,
            reason="expired during operation",
            now=now,
        )
        return True
    return False


async def create_pending_upload(
    member_oid: int,
    message_id: str,
    file_name: str,
    file_size: int,
    received_at: datetime | None = None,
    ttl_seconds: float = PENDING_UPLOAD_TTL_SECONDS,
) -> PendingUpload:
    if (
        type(member_oid) is not int
        or member_oid <= 0
        or not isinstance(message_id, str)
        or not message_id
        or not isinstance(file_name, str)
        or type(file_size) is not int
        or file_size < 0
        or isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not 0 < ttl_seconds <= PENDING_UPLOAD_TTL_SECONDS
    ):
        raise PendingUploadValidationError

    if received_at is None:
        received_at = datetime.now(timezone.utc)
    if (
        not isinstance(received_at, datetime)
        or received_at.tzinfo is None
        or received_at.utcoffset() is None
    ):
        raise PendingUploadValidationError

    async with _pending_uploads_lock:
        now = _monotonic()
        existing = _pending_uploads.get(member_oid)
        if existing is not None:
            if not _expire_record_if_needed(member_oid, existing, now):
                if existing.message_id == message_id:
                    _log_record(
                        "create duplicate (existing record returned)",
                        member_oid,
                        existing,
                        reason="duplicate Message ID; expiration unchanged",
                        now=now,
                    )
                    return _snapshot(existing)
                _log_record(
                    "create rejected",
                    member_oid,
                    existing,
                    reason="another pending upload already exists",
                    now=now,
                )
                raise PendingUploadAlreadyExistsError

        record = _PendingUploadRecord(
            message_id=message_id,
            file_name=file_name,
            file_size=file_size,
            received_at=received_at,
            expires_at=now + ttl_seconds,
            state=PendingUploadState.SELECTING_DEVICE,
        )
        _pending_uploads[member_oid] = record
        _log_record("created", member_oid, record, now=now)
        return _snapshot(record)


async def get_pending_upload(member_oid: int) -> PendingUpload | None:
    async with _pending_uploads_lock:
        record = _pending_uploads.get(member_oid)
        if record is None:
            _log_record("get missing", member_oid, None, reason="no pending record")
            return None
        now = _monotonic()
        if _expire_record_if_needed(member_oid, record, now):
            return None
        _log_record("get", member_oid, record, now=now)
        return _snapshot(record)


async def claim_pending_upload(
    member_oid: int,
    message_id: str,
) -> PendingUploadClaim | None:
    async with _pending_uploads_lock:
        record = _pending_uploads.get(member_oid)
        if record is None or record.message_id != message_id:
            _log_record(
                "claim rejected",
                member_oid,
                record,
                reason="record missing or Message ID mismatch",
            )
            return None
        now = _monotonic()
        if _expire_record_if_needed(member_oid, record, now):
            return None
        if record.state is not PendingUploadState.SELECTING_DEVICE:
            _log_record(
                "claim rejected",
                member_oid,
                record,
                reason="record is not SELECTING_DEVICE",
                now=now,
            )
            return None

        processing_id = uuid4().hex
        record.processing_id = processing_id
        record.state = PendingUploadState.PROCESSING
        _log_record("claimed", member_oid, record, now=now)
        return PendingUploadClaim(_snapshot(record), processing_id)


async def release_pending_upload(
    member_oid: int,
    message_id: str,
    processing_id: str,
) -> PendingUpload | None:
    async with _pending_uploads_lock:
        record = _pending_uploads.get(member_oid)
        if (
            record is None
            or record.message_id != message_id
            or record.state is not PendingUploadState.PROCESSING
            or record.processing_id != processing_id
        ):
            _log_record(
                "release rejected",
                member_oid,
                record,
                reason="record, Message ID, state, or Processing ID mismatch",
            )
            return None
        now = _monotonic()
        if _expire_record_if_needed(
            member_oid,
            record,
            now,
            include_processing=True,
        ):
            return None
        record.state = PendingUploadState.SELECTING_DEVICE
        record.processing_id = None
        _log_record("released", member_oid, record, now=now)
        return _snapshot(record)


async def remove_pending_upload(
    member_oid: int,
    message_id: str,
    processing_id: str | None = None,
) -> bool:
    async with _pending_uploads_lock:
        record = _pending_uploads.get(member_oid)
        if record is None or record.message_id != message_id:
            _log_record(
                "remove rejected",
                member_oid,
                record,
                reason="record missing or Message ID mismatch",
            )
            return False
        now = _monotonic()
        if _expire_record_if_needed(member_oid, record, now):
            return False

        if record.state is PendingUploadState.PROCESSING:
            if processing_id is None or record.processing_id != processing_id:
                _log_record(
                    "remove rejected",
                    member_oid,
                    record,
                    reason="Processing ID missing or mismatch",
                    now=now,
                )
                return False
        elif processing_id is not None:
            _log_record(
                "remove rejected",
                member_oid,
                record,
                reason="Processing ID supplied for non-processing record",
                now=now,
            )
            return False

        del _pending_uploads[member_oid]
        _log_record(
            "removed",
            member_oid,
            record,
            reason="explicit remove",
            now=now,
        )
        return True


async def cleanup_expired_uploads() -> int:
    async with _pending_uploads_lock:
        now = _monotonic()
        expired_members = [
            member_oid
            for member_oid, record in _pending_uploads.items()
            if record.state is not PendingUploadState.PROCESSING
            and now >= record.expires_at
        ]
        for member_oid in expired_members:
            record = _pending_uploads[member_oid]
            del _pending_uploads[member_oid]
            _log_record(
                "expired",
                member_oid,
                record,
                reason="cleanup_expired_uploads batch cleanup",
                now=now,
            )
        _log_record(
            "cleanup complete",
            "-",
            None,
            reason=f"removed {len(expired_members)} record(s)",
            now=now,
        )
        return len(expired_members)
