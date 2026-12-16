import aiohttp
import logging
import math
import time
from datetime import datetime, timezone

from linebot.v3.messaging import (
    ApiException,
    ButtonsTemplate,
    ReplyMessageRequest,
    TemplateMessage,
    PostbackAction,
)
from linebot.v3.webhooks import PostbackEvent
from starlette.concurrency import run_in_threadpool

from ..services import device_service, pending_upload_service
from . import client, member as member_bot, messages, webhook_guard

logger = logging.getLogger(__name__)

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024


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
        await pending_upload_service.release_pending_upload(
            member_oid,
            message_id,
            processing_id,
        )
    except Exception:
        logger.exception("Could not release pending upload claim")
        try:
            await pending_upload_service.remove_pending_upload(
                member_oid,
                message_id,
                processing_id,
            )
        except Exception:
            logger.exception("Could not remove failed pending upload claim")


async def _remove_claim(member_oid: int, message_id: str, processing_id: str):
    try:
        return await pending_upload_service.remove_pending_upload(
            member_oid,
            message_id,
            processing_id,
        )
    except Exception:
        logger.exception("Could not remove pending upload claim")
        return False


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
        await client._reply_text(event, "無法使用此設備，請選擇自己的設備。")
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
    try:
        await client._reply_text(
            event,
            f"已確認設備「{device['name']}」（Device OID：{device['oid']}）。"
            "本階段尚未處理檔案。",
        )
        claim_active = not await _remove_claim(
            member["id"],
            message_id,
            claim.processing_id,
        )
    except (ApiException, aiohttp.ClientError, TimeoutError):
        await _release_claim(member["id"], message_id, claim.processing_id)
        claim_active = False
        logger.exception("Could not confirm selected upload device to LINE")
    except Exception:
        logger.exception("Unexpected error while confirming selected device")
        claim_active = not await _remove_claim(
            member["id"],
            message_id,
            claim.processing_id,
        )
    finally:
        if claim_active:
            await _release_claim(member["id"], message_id, claim.processing_id)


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
