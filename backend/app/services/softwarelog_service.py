import logging
import traceback
from datetime import datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from ..database import connect_db


logger = logging.getLogger(__name__)


def fetch_softwarelogs(cursor: Any, device_oid: int) -> list[tuple[Any, ...]]:
    cursor.execute(
        """
        SELECT
            log_id,
            device_oid,
            device_name,
            uploadby,
            uploader_name,
            file_name,
            file_size,
            software_count,
            status,
            uploaded_at,
            processed_at
        FROM public.vd_softwarelog
        WHERE device_oid = %s
        ORDER BY uploaded_at DESC, log_id DESC
        """,
        (device_oid,),
    )
    return cursor.fetchall()


def _safe_traceback(error: Exception) -> str:
    frames = []
    current = error
    while current is not None:
        if current.__traceback__ is not None:
            frames.extend(traceback.format_tb(current.__traceback__))
        current = current.__cause__
    return "".join(frames)


class SoftwareLogError(Exception):
    pass


class SoftwareLogDeviceAccessDeniedError(SoftwareLogError):
    pass


class SoftwareLogDataConflictError(SoftwareLogError):
    pass


class SoftwareLogTransientDatabaseError(SoftwareLogError):
    pass


class SoftwareLogDatabaseError(SoftwareLogError):
    pass


class SoftwareLogUnexpectedError(SoftwareLogError):
    pass


def _rollback(connection: Any) -> None:
    try:
        connection.rollback()
    except Exception as error:
        logger.warning(
            "Could not roll back SoftwareLog transaction (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )


def _is_transient_database_error(error: psycopg.Error) -> bool:
    if isinstance(error, (psycopg.OperationalError, psycopg.InterfaceError)):
        return True

    sqlstate = error.sqlstate
    return bool(
        sqlstate
        and (
            sqlstate.startswith(("08", "40", "53"))
            or sqlstate in {"55P03", "57P01", "57P02", "57P03"}
        )
    )


def create_softwarelog(
    device_oid: int,
    uploadby: int,
    message_id: str,
    file_name: str,
    file_size: int,
    raw_json: dict[str, Any],
    uploaded_at: datetime,
) -> int:
    try:
        with connect_db() as connection:
            try:
                with connection.cursor() as cursor:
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
                        (uploadby, device_oid),
                    )
                    if cursor.fetchone() is None:
                        raise SoftwareLogDeviceAccessDeniedError

                    cursor.execute(
                        """
                        INSERT INTO public.softwarelog (
                            device_oid,
                            uploadby,
                            message_id,
                            file_name,
                            file_size,
                            raw_json,
                            status,
                            error_message,
                            uploaded_at,
                            processed_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, 'processing', NULL, %s, NULL)
                        ON CONFLICT (message_id) DO NOTHING
                        RETURNING log_id
                        """,
                        (
                            device_oid,
                            uploadby,
                            message_id,
                            file_name,
                            file_size,
                            Jsonb(raw_json),
                            uploaded_at,
                        ),
                    )
                    row = cursor.fetchone()

                    if row is None:
                        cursor.execute(
                            """
                            SELECT log_id
                            FROM public.softwarelog
                            WHERE message_id = %s
                                AND device_oid = %s
                                AND uploadby = %s
                                AND file_name = %s
                                AND file_size = %s
                                AND raw_json = %s
                                AND uploaded_at = %s
                            """,
                            (
                                message_id,
                                device_oid,
                                uploadby,
                                file_name,
                                file_size,
                                Jsonb(raw_json),
                                uploaded_at,
                            ),
                        )
                        row = cursor.fetchone()
                        if row is None:
                            raise SoftwareLogDataConflictError

                    log_id = row[0]
                    if type(log_id) is not int or log_id <= 0:
                        raise SoftwareLogDatabaseError

                connection.commit()
            except Exception:
                _rollback(connection)
                raise
        return log_id
    except SoftwareLogError:
        raise
    except psycopg.Error as error:
        sqlstate = error.sqlstate
        logger.warning(
            "SoftwareLog database operation failed (%s, SQLSTATE %s)\n%s",
            type(error).__name__,
            sqlstate or "unknown",
            _safe_traceback(error),
        )
        if _is_transient_database_error(error):
            raise SoftwareLogTransientDatabaseError from error
        raise SoftwareLogDatabaseError from error
    except Exception as error:
        logger.error(
            "Unexpected SoftwareLog failure (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
        raise SoftwareLogUnexpectedError from error
