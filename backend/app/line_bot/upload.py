import asyncio
import logging
import math
import time
import traceback
from datetime import datetime, timezone

import aiohttp
from linebot.v3.messaging import (
    ApiException,
    ReplyMessageRequest,
)
from linebot.v3.webhooks import PostbackEvent
from starlette.concurrency import run_in_threadpool

from ..inventory.normalizer import normalize_inventory
from ..services import (
    device_service,
    pending_upload_service,
    result_service,
    software_json_service,
    softwarelog_service,
    software_service,
)
from . import client, member as member_bot, messages, webhook_guard

logger = logging.getLogger("uvicorn.error")

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024


def _safe_traceback(error: Exception) -> str:
    frames = []
    current = error
    while current is not None:
        if current.__traceback__ is not None:
            frames.extend(traceback.format_tb(current.__traceback__))
        current = current.__cause__
    return "".join(frames)


def _safe_json_validation_reason(
    error: software_json_service.SoftwareJsonValidationError,
) -> str:
    message = str(error)
    if "重複欄位名稱" in message:
        return "duplicate_key"
    if "不是合法 JSON" in message:
        return "syntax"
    if "UTF-8" in message:
        return "encoding"
    if any(
        value in message
        for value in ("JSONB", "NUL", "Unicode", "非有限數值", "不可包含")
    ):
        return "unsupported_value"
    if "summary" in message:
        return "summary"
    if "scanned_at" in message:
        return "timestamp"
    if any(
        value in message
        for value in ("software", "product_code", "registry_")
    ):
        return "software_item"
    if "schema_version" in message or "最外層" in message:
        return "schema"
    return "structure_or_field"


async def _show_upload_menu(event, upload, member, page: int = 1, devices=None):
    if devices is None:
        try:
            devices = await run_in_threadpool(
                device_service.get_devices,
                member_oid=member["id"],
            )
        except (
            device_service.DeviceMemberNotFoundError,
            device_service.DeviceDatabaseError,
        ):
            await client._reply_text(event, "目前無法取得會員設備，請稍後再試。")
            return

    total_pages = max(1, math.ceil(len(devices) / messages._UPLOAD_MENU_PAGE_SIZE))
    if page < 1 or page > total_pages:
        await client._reply_text(event, "設備頁面已失效，請輸入「繼續上傳」重新查看。")
        return

    await client.line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=messages._upload_menu_messages(upload, devices, page),
        )
    )


async def _release_claim(member_oid: int, message_id: str, processing_id: str):
    try:
        released = await pending_upload_service.release_pending_upload(
            member_oid,
            message_id,
            processing_id,
        )
    except Exception:
        logger.exception("Could not release pending upload claim")
    else:
        if released is not None:
            return True

    try:
        removed = await pending_upload_service.remove_pending_upload(
            member_oid,
            message_id,
            processing_id,
        )
    except Exception:
        logger.exception("Could not remove failed pending upload claim")
        removed = False
    if removed:
        return True

    try:
        current_upload = await pending_upload_service.get_pending_upload(member_oid)
    except Exception as error:
        logger.error(
            "Could not verify pending upload claim cleanup (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
        return False
    return (
        current_upload is None
        or current_upload.message_id != message_id
        or current_upload.state
        is not pending_upload_service.PendingUploadState.PROCESSING
    )


async def _remove_claim(member_oid: int, message_id: str, processing_id: str):
    try:
        removed = await pending_upload_service.remove_pending_upload(
            member_oid,
            message_id,
            processing_id,
        )
    except Exception:
        logger.exception("Could not remove pending upload claim")
        removed = False
    if removed:
        return True

    try:
        current_upload = await pending_upload_service.get_pending_upload(member_oid)
    except Exception as error:
        logger.error(
            "Could not verify pending upload removal (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
        return False
    return (
        current_upload is None
        or current_upload.message_id != message_id
        or current_upload.state
        is not pending_upload_service.PendingUploadState.PROCESSING
    )


async def _reply_upload_result(event, text: str):
    try:
        await client._reply_text(event, text)
    except (ApiException, aiohttp.ClientError, asyncio.TimeoutError) as error:
        logger.warning(
            "Could not send upload result to LINE (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
    except Exception as error:
        logger.error(
            "Unexpected error while sending upload result to LINE (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )


async def handle_postback(event: PostbackEvent):
    data = getattr(getattr(event, "postback", None), "data", "")

    if data.startswith("scan_page:"):
        return
    if not data.startswith(("upload_select:", "upload_cancel:", "upload_page:")):
        return
    if not await webhook_guard._claim_webhook_event(event):
        return
    if not webhook_guard._is_recent_upload_event(event):
        return

    parts = data.split(":")
    action = parts[0]
    expected_lengths = {"upload_select": 3, "upload_page": 3}
    if len(parts) != expected_lengths.get(action, 2):
        await client._reply_text(event, "上傳操作無效，請重新選擇。")
        return

    message_id = parts[1]
    log_id = None
    try:
        value = int(parts[2]) if len(parts) == 3 else None
    except ValueError:
        await client._reply_text(event, "上傳操作無效，請重新選擇。")
        return

    member = await member_bot._ensure_event_member(event)
    if member is None:
        return
    upload = await pending_upload_service.get_pending_upload(member["id"])
    if upload is None or upload.message_id != message_id:
        await client._reply_text(event, "這筆上傳已逾期或不存在，請重新上傳檔案。")
        return

    if action == "upload_cancel":
        removed = await pending_upload_service.remove_pending_upload(
            member["id"],
            message_id,
        )
        await client._reply_text(
            event,
            "已取消上傳。" if removed else "上傳正在處理中，暫時無法取消。",
        )
        return

    if upload.state is not pending_upload_service.PendingUploadState.SELECTING_DEVICE:
        await client._reply_text(event, "目前上傳狀態不允許此操作，請輸入「繼續上傳」查看狀態。")
        return

    if action == "upload_page":
        await _show_upload_menu(event, upload, member, value)
        return

    try:
        device = await run_in_threadpool(
            device_service.verify_device_access,
            member_oid=member["id"],
            device_oid=value,
        )
    except device_service.DeviceAccessDeniedError:
        await client._reply_text(event, "無法完成此操作，請稍後再試。")
        return
    except (
        device_service.DeviceMemberNotFoundError,
        device_service.DeviceDatabaseError,
    ):
        await client._reply_text(event, "目前無法確認設備權限，請稍後再試。")
        return

    claim = await pending_upload_service.claim_pending_upload(
        member["id"],
        message_id,
    )
    if claim is None:
        await client._reply_text(event, "上傳操作已失效，請輸入「繼續上傳」查看狀態。")
        return

    claim_active = True
    cleanup_action = "remove"
    reply_text = "處理檔案時發生錯誤，請重新上傳或稍後再試。"
    try:
        upload_details = claim.upload
        if (
            type(upload_details.file_size) is not int
            or upload_details.file_size <= 0
        ):
            raise client.LineFileDownloadPermanentError(
                "Pending upload has invalid file size metadata."
            )
        if upload_details.file_size > MAX_UPLOAD_SIZE_BYTES:
            raise client.LineFileTooLargeError(
                f"File exceeds {MAX_UPLOAD_SIZE_BYTES} bytes."
            )
        file_content = await client.download_file(
            upload_details.message_id,
            MAX_UPLOAD_SIZE_BYTES,
        )
        if len(file_content) > MAX_UPLOAD_SIZE_BYTES:
            raise client.LineFileTooLargeError(
                f"Downloaded file exceeds {MAX_UPLOAD_SIZE_BYTES} bytes."
            )
        parsed_data = software_json_service.parse_software_json(file_content)
        log_id = await run_in_threadpool(
            softwarelog_service.create_softwarelog,
            device_oid=device["oid"],
            uploadby=member["id"],
            message_id=upload_details.message_id,
            file_name=upload_details.file_name,
            file_size=len(file_content),
            raw_json=parsed_data,
            uploaded_at=upload_details.received_at,
        )
        normalization_started = time.perf_counter()
        normalized_records = await run_in_threadpool(
            normalize_inventory,
            parsed_data,
        )
        normalization_duration = time.perf_counter() - normalization_started
        logger.info(
            "Software normalization completed | Log ID=%d"
            " | Input Count=%d | Output Count=%d"
            " | Duration=%.3fs",
            log_id,
            len(parsed_data["software"]),
            len(normalized_records),
            normalization_duration,
        )
        software_count = await run_in_threadpool(
            software_service.process_software_inventory,
            log_id,
            member["id"],
            device["oid"],
            normalized_records,
        )
        try:
            result_metrics = await run_in_threadpool(
                result_service.sync_results,
                only_unchecked=True,
            )
        except Exception as error:
            logger.error(
                "Result synchronization failed | Log ID=%d"
                " | Device OID=%d | Error=%s\n%s",
                log_id,
                device["oid"],
                type(error).__name__,
                _safe_traceback(error),
            )
            reply_text = "軟體清單同步成功，但漏洞比對暫時未完成。"
            result_sync_failed = True
        else:
            result_sync_failed = False
            logger.info(
                "Result synchronization completed | Log ID=%d"
                " | Device OID=%d | Candidates=%d | Affected=%d"
                " | Unaffected=%d | Unknown=%d | Conflict=%d"
                " | Upserted=%d | Removed=%d | Duration=%.3fs",
                log_id,
                device["oid"],
                result_metrics["candidate_count"],
                result_metrics["affected_count"],
                result_metrics["unaffected_count"],
                result_metrics["unknown_count"],
                result_metrics["conflict_count"],
                result_metrics["upserted_count"],
                result_metrics["removed_count"],
                result_metrics["duration_seconds"],
            )

        if software_count is None:
            if not result_sync_failed:
                reply_text = "此軟體清單已處理完成"
        else:
            if not result_sync_failed:
                reply_text = (
                    "軟體清單處理完成。\n"
                    f"設備：{device['name']}\n"
                    f"正規化筆數：{len(normalized_records)} 筆\n"
                    f"軟體數量：{software_count} 筆"
                )
    except client.LineFileDownloadTemporaryError:
        cleanup_action = "release"
        reply_text = "目前無法下載檔案，請稍後重試；若待處理檔案已逾期，請重新上傳。"
    except softwarelog_service.SoftwareLogTransientDatabaseError:
        cleanup_action = "release"
        reply_text = "目前無法儲存上傳資料，請於檔案逾期前稍後重試。"
    except softwarelog_service.SoftwareLogDeviceAccessDeniedError:
        reply_text = "無法完成此操作，請稍後再試。"
    except softwarelog_service.SoftwareLogDataConflictError:
        reply_text = "目前無法處理此檔案，請重新上傳或稍後再試。"
    except softwarelog_service.SoftwareLogDatabaseError:
        reply_text = "目前無法儲存上傳資料，請重新上傳檔案或稍後再試。"
    except softwarelog_service.SoftwareLogUnexpectedError:
        reply_text = "目前無法處理此檔案，請稍後再試。"
    except software_service.SoftwareInventoryError:
        reply_text = "目前無法處理此檔案，請稍後再試。"
    except (
        client.LineFileNotFoundError,
        client.LineFileDownloadPermanentError,
        client.LineFileTooLargeError,
        software_json_service.SoftwareJsonValidationError,
    ) as error:
        if isinstance(error, client.LineFileNotFoundError):
            reply_text = "LINE 上的檔案已不存在，請重新上傳。"
        elif isinstance(error, client.LineFileTooLargeError):
            reply_text = (
                f"實際檔案大小超過 {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB，"
                "請重新上傳符合限制的檔案。"
            )
        elif isinstance(error, software_json_service.SoftwareJsonValidationError):
            logger.info(
                "Uploaded JSON failed validation (reason=%s)",
                _safe_json_validation_reason(error),
            )
            reply_text = "檔案驗證失敗，請重新執行掃描指令後上傳。"
        else:
            reply_text = "LINE 無法提供此檔案，請重新上傳。"
    except Exception as error:
        if log_id is not None:
            await run_in_threadpool(
                software_service.mark_softwarelog_failed,
                log_id,
                member["id"],
                device["oid"],
                "normalizer_or_processing_failure",
            )
        logger.error(
            "Unexpected error while processing uploaded JSON (%s)\n%s",
            type(error).__name__,
            _safe_traceback(error),
        )
    finally:
        if claim_active:
            if cleanup_action == "release":
                claim_active = not await _release_claim(
                    member["id"],
                    message_id,
                    claim.processing_id,
                )
            else:
                claim_active = not await _remove_claim(
                    member["id"],
                    message_id,
                    claim.processing_id,
                )
            if claim_active:
                reply_text += "\n上傳狀態暫時無法確認，請稍後再試。"

    await _reply_upload_result(event, reply_text)


async def _continue_upload(event):
    member = await member_bot._ensure_event_member(event)
    if member is None:
        return
    upload = await pending_upload_service.get_pending_upload(member["id"])
    if upload is None:
        await client._reply_text(event, "目前沒有待處理的上傳檔案。")
    elif upload.state is pending_upload_service.PendingUploadState.SELECTING_DEVICE:
        await _show_upload_menu(event, upload, member)
    else:
        await client._reply_text(event, "上傳正在處理中，請稍後再試。")


async def handle_file_message(event):
    await pending_upload_service.cleanup_expired_uploads()
    message_id = getattr(getattr(event, "message", None), "id", None)
    if not isinstance(message_id, str) or not message_id:
        await client._reply_text(event, "無法確認檔案識別資料，請重新上傳。")
        return
    if not await webhook_guard._claim_webhook_event(event, message_id):
        return

    timestamp = getattr(event, "timestamp", None)
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        return
    try:
        received_at = datetime.fromtimestamp(
            timestamp / 1000,
            tz=timezone.utc,
        )
    except (OSError, OverflowError, ValueError):
        return

    age_seconds = max(0.0, time.time() - received_at.timestamp())
    if age_seconds >= webhook_guard._UPLOAD_DEDUPE_TTL_SECONDS:
        return

    file_name = event.message.file_name
    file_size = event.message.file_size
    if not isinstance(file_name, str) or not file_name.lower().endswith(".json"):
        await client._reply_text(event, "請上傳 .json 檔案。")
        return
    if (
        isinstance(file_size, bool)
        or not isinstance(file_size, int)
        or file_size <= 0
        or file_size > MAX_UPLOAD_SIZE_BYTES
    ):
        await client._reply_text(
            event,
            f"檔案大小需大於 0 且不超過 {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB。",
        )
        return

    member = await member_bot._ensure_event_member(event)
    if member is None:
        return

    try:
        devices = await run_in_threadpool(
            device_service.get_devices,
            member_oid=member["id"],
        )
    except (
        device_service.DeviceMemberNotFoundError,
        device_service.DeviceDatabaseError,
    ):
        await client._reply_text(event, "目前無法取得會員設備，請稍後再試。")
        return
    if not devices:
        await client._reply_text(
            event,
            "目前沒有可用設備，請先透過 LINE Bot 或 LIFF 新增設備，再重新上傳檔案。",
        )
        return

    remaining_ttl = webhook_guard._UPLOAD_DEDUPE_TTL_SECONDS - max(
        0.0,
        time.time() - received_at.timestamp(),
    )
    if remaining_ttl <= 0:
        return

    try:
        upload = await pending_upload_service.create_pending_upload(
            member_oid=member["id"],
            message_id=message_id,
            file_name=file_name,
            file_size=file_size,
            received_at=received_at,
            ttl_seconds=min(
                pending_upload_service.PENDING_UPLOAD_TTL_SECONDS,
                remaining_ttl,
            ),
        )
    except pending_upload_service.PendingUploadAlreadyExistsError:
        await client._reply_text(
            event,
            "已有一份待處理檔案，請先完成、取消或等待逾期後再上傳。",
        )
        return
    except pending_upload_service.PendingUploadValidationError:
        await client._reply_text(event, "檔案資訊無效，請重新上傳。")
        return

    if upload.state is pending_upload_service.PendingUploadState.PROCESSING:
        await client._reply_text(event, "這份檔案正在處理中，請稍後再試。")
        return
    await _show_upload_menu(event, upload, member, devices=devices)
