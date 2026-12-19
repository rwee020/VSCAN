import logging
import time
import traceback
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..database import connect_db


logger = logging.getLogger(__name__)


class SoftwareInventoryError(Exception):
    pass


class SoftwareInventoryAccessDeniedError(SoftwareInventoryError):
    pass


class SoftwareInventoryStateError(SoftwareInventoryError):
    pass


class SoftwareInventoryStaleError(SoftwareInventoryError):
    pass


class SoftwareInventoryDatabaseError(SoftwareInventoryError):
    pass


class SoftwareInventoryUnexpectedError(SoftwareInventoryError):
    pass


def _safe_traceback(error: Exception) -> str:
    frames = []
    current = error
    while current is not None:
        if current.__traceback__ is not None:
            frames.extend(traceback.format_tb(current.__traceback__))
        current = current.__cause__
    return "".join(frames)


def _rollback(connection: Any) -> None:
    try:
        connection.rollback()
    except Exception as error:
        logger.warning(
            "Could not roll back Software inventory transaction (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )


def mark_softwarelog_failed(
    log_id: int,
    member_oid: int,
    device_oid: int,
    reason: str,
) -> bool:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE public.softwarelog
                    SET status = 'failed',
                        error_message = %s,
                        processed_at = CURRENT_TIMESTAMP
                    WHERE log_id = %s
                        AND device_oid = %s
                        AND uploadby = %s
                        AND status = 'processing'
                    """,
                    (reason, log_id, device_oid, member_oid),
                )
                updated = cursor.rowcount == 1
            connection.commit()
        return updated
    except psycopg.Error as error:
        logger.warning(
            "SoftwareLog failed-state update failed (%s, SQLSTATE %s)\n%s",
            type(error).__name__,
            error.sqlstate or "unknown",
            _safe_traceback(error),
        )
        return False
    except Exception as error:
        logger.error(
            "Unexpected SoftwareLog failed-state update failure (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
        return False


def _fetch_processing_log(
    cursor: Any,
    log_id: int,
    member_oid: int,
    device_oid: int,
) -> tuple[str, Any]:
    cursor.execute(
        """
        SELECT status, uploaded_at
        FROM public.softwarelog
        WHERE log_id = %s
            AND device_oid = %s
            AND uploadby = %s
        FOR UPDATE
        """,
        (log_id, device_oid, member_oid),
    )
    row = cursor.fetchone()
    if row is None:
        raise SoftwareInventoryAccessDeniedError
    return row[0], row[1]


def _verify_member_device_access(
    cursor: Any,
    member_oid: int,
    device_oid: int,
) -> None:
    cursor.execute(
        """
        SELECT 1
        FROM public.member AS member_row
        JOIN public.orel AS member_device
            ON member_device.source_oid = member_row.oid
        JOIN public.device AS device_row
            ON device_row.oid = member_device.target_oid
        WHERE member_row.oid = %s
            AND member_device.target_oid = %s
        FOR KEY SHARE OF member_row, member_device, device_row
        """,
        (member_oid, device_oid),
    )
    if cursor.fetchone() is None:
        raise SoftwareInventoryAccessDeniedError


def _has_newer_completed_upload(
    cursor: Any,
    device_oid: int,
    uploaded_at: Any,
    log_id: int,
) -> bool:
    cursor.execute(
        """
        SELECT 1
        FROM public.softwarelog
        WHERE device_oid = %s
            AND status = 'completed'
            AND (uploaded_at, log_id) > (%s, %s)
        LIMIT 1
        """,
        (device_oid, uploaded_at, log_id),
    )
    return cursor.fetchone() is not None


def _mark_current_log_failed(
    cursor: Any,
    log_id: int,
    member_oid: int,
    device_oid: int,
) -> None:
    cursor.execute(
        """
        UPDATE public.softwarelog
        SET status = 'failed',
            error_message = 'superseded_by_newer_completed_upload',
            processed_at = CURRENT_TIMESTAMP
        WHERE log_id = %s
            AND device_oid = %s
            AND uploadby = %s
            AND status = 'processing'
        """,
        (log_id, device_oid, member_oid),
    )
    if cursor.rowcount != 1:
        raise SoftwareInventoryStateError


def process_software_inventory(
    log_id: int,
    member_oid: int,
    device_oid: int,
    normalized_records: list[dict[str, Any]],
) -> int | None:
    started = time.perf_counter()
    try:
        with connect_db() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT pg_advisory_xact_lock(
                            hashtext('vscan:ensure-software')::BIGINT
                        )
                        """
                    )
                    status, uploaded_at = _fetch_processing_log(
                        cursor,
                        log_id,
                        member_oid,
                        device_oid,
                    )
                    _verify_member_device_access(
                        cursor,
                        member_oid,
                        device_oid,
                    )

                    if status == "completed":
                        connection.commit()
                        logger.info(
                            "Software inventory already processed | Log ID=%d"
                            " | Device OID=%d | Normalized Count=%d"
                            " | Duration=%.3fs",
                            log_id,
                            device_oid,
                            len(normalized_records),
                            time.perf_counter() - started,
                        )
                        return None

                    if status != "processing":
                        raise SoftwareInventoryStateError

                    if _has_newer_completed_upload(
                        cursor,
                        device_oid,
                        uploaded_at,
                        log_id,
                    ):
                        _mark_current_log_failed(
                            cursor,
                            log_id,
                            member_oid,
                            device_oid,
                        )
                        connection.commit()
                        raise SoftwareInventoryStaleError

                    cursor.execute(
                        "SELECT public.syncDeviceSoftware(%s, %s)",
                        (device_oid, Jsonb(normalized_records)),
                    )
                    row = cursor.fetchone()
                    if (
                        row is None
                        or type(row[0]) is not int
                        or row[0] < 0
                    ):
                        raise SoftwareInventoryDatabaseError
                    software_count = row[0]

                    cursor.execute(
                        """
                        UPDATE public.softwarelog
                        SET status = 'completed',
                            error_message = NULL,
                            processed_at = CURRENT_TIMESTAMP
                        WHERE log_id = %s
                            AND status = 'processing'
                        """,
                        (log_id,),
                    )
                    if cursor.rowcount != 1:
                        raise SoftwareInventoryStateError

                connection.commit()
            except SoftwareInventoryStaleError:
                raise
            except Exception:
                _rollback(connection)
                raise

        logger.info(
            "Software inventory synchronization completed | Log ID=%d"
            " | Device OID=%d | Normalized Count=%d"
            " | Software Count=%d | Duration=%.3fs",
            log_id,
            device_oid,
            len(normalized_records),
            software_count,
            time.perf_counter() - started,
        )
        return software_count
    except SoftwareInventoryStaleError:
        raise
    except SoftwareInventoryError:
        mark_softwarelog_failed(
            log_id,
            member_oid,
            device_oid,
            "software_sync_failure",
        )
        raise
    except psycopg.Error as error:
        mark_softwarelog_failed(
            log_id,
            member_oid,
            device_oid,
            "software_sync_failure",
        )
        logger.warning(
            "Software inventory database operation failed "
            "(%s, SQLSTATE %s)\n%s",
            type(error).__name__,
            error.sqlstate or "unknown",
            _safe_traceback(error),
        )
        raise SoftwareInventoryDatabaseError from error
    except Exception as error:
        mark_softwarelog_failed(
            log_id,
            member_oid,
            device_oid,
            "software_sync_failure",
        )
        logger.error(
            "Unexpected Software inventory failure (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
        raise SoftwareInventoryUnexpectedError from error
