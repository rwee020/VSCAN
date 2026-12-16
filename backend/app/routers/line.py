# -*- coding: utf-8 -*-

import json
import os
import asyncio
import logging
import math
import time
from datetime import datetime, timezone

import aiohttp
from fastapi import APIRouter, HTTPException, Request
from dotenv import load_dotenv
from starlette.concurrency import run_in_threadpool

from ..upload_repo import get_scan_results
from ..services import device_service, member_service
from ..services import pending_upload_service


from linebot.v3.webhook import WebhookParser
from linebot.v3.messaging import (
    AsyncApiClient,
    AsyncMessagingApi,
    Configuration,
    ReplyMessageRequest,
    TextMessage,
    ButtonsTemplate,
    TemplateMessage,
    FlexBubble,
    FlexBox,
    FlexButton,
    FlexCarousel,
    FlexMessage,
    FlexText,
    PostbackAction,
    ApiException,
)
from linebot.v3.exceptions import InvalidSignatureError
from linebot.v3.webhooks import (
    MessageEvent,
    TextMessageContent,
    FollowEvent,
    FileMessageContent,
    PostbackEvent,
    UserSource,
)


load_dotenv()

router = APIRouter()
async_api_client = None
line_bot_api = None
parser = None
logger = logging.getLogger(__name__)

MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024
_UPLOAD_MENU_PAGE_SIZE = 12
_UPLOAD_FLEX_TEXT_MAX_LENGTH = 200
_UPLOAD_DEDUPE_TTL_SECONDS = pending_upload_service.PENDING_UPLOAD_TTL_SECONDS
_seen_webhook_events: dict[str, float] = {}
_seen_message_ids: dict[str, float] = {}
_webhook_dedupe_lock = asyncio.Lock()


class BotMemberError(Exception):
    pass


class BotMemberIdentityError(BotMemberError):
    pass


class BotMemberProfileError(BotMemberError):
    pass


class BotMemberInitializationError(BotMemberError):
    pass


class BotMemberDatabaseError(BotMemberError):
    pass


async def initialize_line_client():
    global async_api_client, line_bot_api
    global parser

    channel_secret = os.getenv("LINE_CHANNEL_SECRET")
    channel_access_token = os.getenv("LINE_CHANNEL_ACCESS_TOKEN")
    if not channel_secret:
        raise RuntimeError("Specify LINE_CHANNEL_SECRET as environment variable.")
    if not channel_access_token:
        raise RuntimeError("Specify LINE_CHANNEL_ACCESS_TOKEN as environment variable.")

    parser = WebhookParser(channel_secret)
    configuration = Configuration(access_token=channel_access_token)
    async_api_client = AsyncApiClient(configuration)
    line_bot_api = AsyncMessagingApi(async_api_client)


async def shutdown_line_client():
    global async_api_client, line_bot_api, parser

    client = async_api_client
    async_api_client = None
    line_bot_api = None
    parser = None
    if client is not None:
        await client.close()


# ==========================
# PowerShell 掃描指令
# ==========================

SCAN_COMMAND = r'''
$software = Get-ItemProperty `
"HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", `
"HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", `
"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" |
Where-Object { $_.DisplayName } |
Sort-Object DisplayName -Unique |
Select-Object DisplayName, DisplayVersion, Publisher

$software |
ConvertTo-Json |
Out-File "$env:USERPROFILE\Desktop\software.json" -Encoding UTF8
'''


async def handle_follow(event: FollowEvent):
    try:
        await ensure_bot_member(event, ensure_class=True)
        reply_text = (
            "歡迎加入 VSCAN！\n\n"
            "我是系統安全掃描機器人。\n"
            "你可以輸入「功能」查看目前可使用的功能。"
        )
    except BotMemberIdentityError:
        reply_text = "目前僅支援一對一聊天室，請私訊 VSCAN Bot。"
    except BotMemberProfileError:
        reply_text = "目前無法取得 LINE 個人資料，請稍後再試。"
    except BotMemberError:
        reply_text = "會員初始化失敗，請稍後再試。"

    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=[TextMessage(text=reply_text)]
        )
    )


def _upsert_bot_member(
    line_user_id: str,
    display_name: str | None,
    picture_url: str | None,
) -> dict:
    try:
        return member_service.upsert_member(
            line_user_id=line_user_id,
            display_name=display_name,
            picture_url=picture_url,
            update_last_login=False,
        )
    except member_service.MemberClassInitializationError as error:
        raise BotMemberInitializationError from error
    except (
        member_service.MemberDatabaseError,
        member_service.MemberDisplayNameRequiredError,
    ) as error:
        raise BotMemberDatabaseError from error


async def ensure_bot_member(
    event: FollowEvent | MessageEvent | PostbackEvent,
    ensure_class: bool = False,
) -> dict:
    source = getattr(event, "source", None)
    if not isinstance(source, UserSource):
        raise BotMemberIdentityError

    line_user_id = source.user_id
    if not isinstance(line_user_id, str) or not line_user_id.strip():
        raise BotMemberIdentityError

    try:
        member = await run_in_threadpool(
            member_service.get_member_by_line_user_id,
            line_user_id,
        )
    except member_service.MemberClassMissingError as error:
        member = error.member
        ensure_class = True
    except (
        member_service.MemberClassAmbiguousError,
        member_service.MemberClassInitializationError,
    ) as error:
        raise BotMemberInitializationError from error
    except member_service.MemberDatabaseError as error:
        raise BotMemberDatabaseError from error

    if member is not None:
        if ensure_class:
            return await run_in_threadpool(
                _upsert_bot_member,
                line_user_id,
                member["display_name"],
                member["picture_url"],
            )
        return member

    if line_bot_api is None:
        raise BotMemberProfileError
    try:
        profile = await line_bot_api.get_profile(line_user_id)
    except (ApiException, aiohttp.ClientError, TimeoutError) as error:
        raise BotMemberProfileError from error

    if profile.user_id != line_user_id:
        raise BotMemberProfileError

    return await run_in_threadpool(
        _upsert_bot_member,
        line_user_id,
        profile.display_name,
        profile.picture_url,
    )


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


async def _reply_text(event, text: str):
    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=[TextMessage(text=text)],
        )
    )


async def _ensure_event_member(event):
    try:
        return await ensure_bot_member(event)
    except BotMemberIdentityError:
        await _reply_text(event, "目前僅支援一對一聊天室，請私訊 VSCAN Bot。")
    except BotMemberInitializationError:
        await _reply_text(event, "會員初始化失敗，請稍後再試。")
    except BotMemberError:
        await _reply_text(event, "目前無法確認會員身分，請稍後再試。")
    return None


def _upload_flex_text(value) -> str:
    text = str(value)
    if len(text) <= _UPLOAD_FLEX_TEXT_MAX_LENGTH:
        return text
    return text[:_UPLOAD_FLEX_TEXT_MAX_LENGTH - 1] + "…"


def _upload_menu_messages(upload, devices: list[dict], page: int = 1):
    total_pages = max(1, math.ceil(len(devices) / _UPLOAD_MENU_PAGE_SIZE))
    start = (page - 1) * _UPLOAD_MENU_PAGE_SIZE
    page_devices = devices[start:start + _UPLOAD_MENU_PAGE_SIZE]

    messages = [TextMessage(text="請選擇要綁定的設備。")]
    if page_devices:
        bubbles = []
        for device in page_devices:
            os_name = device.get("os_name")
            bubbles.append(
                FlexBubble(
                    size="kilo",
                    body=FlexBox(
                        layout="vertical",
                        spacing="md",
                        padding_all="20px",
                        height="200px",
                        contents=[
                            FlexText(
                                text=_upload_flex_text(device["name"]),
                                size="xl",
                                weight="bold",
                                wrap=True,
                                max_lines=2,
                            ),
                            FlexText(
                                text=f"Device OID：{device['oid']}",
                                size="sm",
                                color="#6B7280",
                                wrap=True,
                                margin="md",
                            ),
                            FlexText(
                                text="作業系統",
                                size="xs",
                                color="#6B7280",
                                margin="md",
                            ),
                            FlexText(
                                text=_upload_flex_text(
                                    "尚未設定" if os_name is None else os_name
                                ),
                                size="sm",
                                color="#111827",
                                wrap=True,
                                max_lines=2,
                            ),
                        ],
                    ),
                    footer=FlexBox(
                        layout="vertical",
                        padding_all="20px",
                        contents=[
                            FlexButton(
                                style="primary",
                                color="#1F2937",
                                height="md",
                                action=PostbackAction(
                                    label="選擇此設備",
                                    data=(
                                        f"upload_select:{upload.message_id}:"
                                        f"{device['oid']}"
                                    ),
                                ),
                            ),
                        ],
                    ),
                )
            )
        messages.append(
            FlexMessage(
                alt_text="選擇上傳目標設備",
                contents=FlexCarousel(contents=bubbles),
            )
        )

    if total_pages > 1:
        page_actions = []
        if page > 1:
            page_actions.append(
                PostbackAction(
                    label="上一頁",
                    data=f"upload_page:{upload.message_id}:{page - 1}",
                )
            )
        if page < total_pages:
            page_actions.append(
                PostbackAction(
                    label="下一頁",
                    data=f"upload_page:{upload.message_id}:{page + 1}",
                )
            )
        messages.append(
            TemplateMessage(
                alt_text="設備選單分頁",
                template=ButtonsTemplate(
                    text=f"設備選單（第 {page} / {total_pages} 頁）",
                    actions=page_actions,
                ),
            )
        )
    messages.append(
        TemplateMessage(
            alt_text="取消上傳",
            template=ButtonsTemplate(
                text="上傳操作",
                actions=[
                    PostbackAction(
                        label="取消上傳",
                        data=f"upload_cancel:{upload.message_id}",
                    ),
                ],
            ),
        )
    )
    return messages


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
            await _reply_text(event, "目前無法取得會員設備，請稍後再試。")
            return

    total_pages = max(1, math.ceil(len(devices) / _UPLOAD_MENU_PAGE_SIZE))
    if page < 1 or page > total_pages:
        await _reply_text(event, "設備頁面已失效，請輸入「繼續上傳」重新查看。")
        return

    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=_upload_menu_messages(upload, devices, page),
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
    if not await _claim_webhook_event(event):
        return
    if not _is_recent_upload_event(event):
        return

    parts = data.split(":")
    action = parts[0]
    expected_lengths = {"upload_select": 3, "upload_page": 3}
    if len(parts) != expected_lengths.get(action, 2):
        await _reply_text(event, "上傳操作無效，請重新選擇。")
        return

    message_id = parts[1]
    try:
        value = int(parts[2]) if len(parts) == 3 else None
    except ValueError:
        await _reply_text(event, "上傳操作無效，請重新選擇。")
        return

    member = await _ensure_event_member(event)
    if member is None:
        return
    upload = await pending_upload_service.get_pending_upload(member["id"])
    if upload is None or upload.message_id != message_id:
        await _reply_text(event, "這筆上傳已逾期或不存在，請重新上傳檔案。")
        return

    if action == "upload_cancel":
        removed = await pending_upload_service.remove_pending_upload(
            member["id"],
            message_id,
        )
        await _reply_text(
            event,
            "已取消上傳。" if removed else "上傳正在處理中，暫時無法取消。",
        )
        return

    if upload.state is not pending_upload_service.PendingUploadState.SELECTING_DEVICE:
        await _reply_text(event, "目前上傳狀態不允許此操作，請輸入「繼續上傳」查看狀態。")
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
        await _reply_text(event, "無法使用此設備，請選擇自己的設備。")
        return
    except (
        device_service.DeviceMemberNotFoundError,
        device_service.DeviceDatabaseError,
    ):
        await _reply_text(event, "目前無法確認設備權限，請稍後再試。")
        return

    claim = await pending_upload_service.claim_pending_upload(
        member["id"],
        message_id,
    )
    if claim is None:
        await _reply_text(event, "上傳操作已失效，請輸入「繼續上傳」查看狀態。")
        return

    claim_active = True
    try:
        await _reply_text(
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


async def _create_device_for_member(member: dict, name: str) -> str:
    try:
        device = await run_in_threadpool(
            device_service.create_device,
            member_oid=member["id"],
            personal_cid=member["personal_cid"],
            name=name,
        )
    except device_service.DeviceNameValidationError:
        return "設備名稱不可為空，且長度需為 1 至 100 字元。"
    except device_service.DeviceMemberNotFoundError:
        return "目前無法確認會員身分，請稍後再試。"
    except device_service.DeviceAlreadyExistsError:
        return "設備名稱已存在，請改用其他名稱。"
    except (
        device_service.DeviceParentClassError,
        device_service.DeviceClassCreationError,
        device_service.DeviceClassAlreadyAssociatedError,
    ):
        return "設備分類異常，無法新增設備，請聯絡管理員。"
    except (
        device_service.DeviceCreationError,
        device_service.DeviceDatabaseError,
    ):
        return "資料庫操作失敗，請稍後再試。"
    return f"設備「{device['name']}」新增成功。"


async def _continue_upload(event):
    member = await _ensure_event_member(event)
    if member is None:
        return
    upload = await pending_upload_service.get_pending_upload(member["id"])
    if upload is None:
        await _reply_text(event, "目前沒有待處理的上傳檔案。")
    elif upload.state is pending_upload_service.PendingUploadState.SELECTING_DEVICE:
        await _show_upload_menu(event, upload, member)
    else:
        await _reply_text(event, "上傳正在處理中，請稍後再試。")


async def handle_text_message(event):
    user_text = event.message.text.strip()
    if not await _claim_webhook_event(
        event,
        getattr(event.message, "id", None),
    ):
        return

    if user_text == "繼續上傳":
        await _continue_upload(event)
        return

    if user_text == "新增設備":
        reply_message = [TextMessage(text="請輸入：新增設備 設備名稱")]
    elif (
        user_text.startswith("新增設備")
        and len(user_text) > len("新增設備")
        and user_text[len("新增設備")].isspace()
    ):
        device_name = user_text[len("新增設備"):].strip()
        if not device_name:
            reply_message = [TextMessage(text="請輸入：新增設備 設備名稱")]
        else:
            reply_message = [
                TextMessage(
                    text=await create_bot_device(event, device_name)
                )
            ]
    else:
        reply_message = get_reply(user_text)

    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=reply_message,
        )
    )


async def create_bot_device(event: MessageEvent, name: str) -> str:
    try:
        member = await ensure_bot_member(event)
    except BotMemberIdentityError:
        return "新增設備僅支援一對一聊天室，請私訊 VSCAN Bot。"
    except BotMemberInitializationError:
        return "會員初始化失敗，請稍後再試。"
    except BotMemberError:
        return "目前無法確認會員身分，請稍後再試。"

    return await _create_device_for_member(member, name)


async def handle_file_message(event):
    await pending_upload_service.cleanup_expired_uploads()
    message_id = getattr(getattr(event, "message", None), "id", None)
    if not isinstance(message_id, str) or not message_id:
        await _reply_text(event, "無法確認檔案識別資料，請重新上傳。")
        return
    if not await _claim_webhook_event(event, message_id):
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
    if age_seconds >= _UPLOAD_DEDUPE_TTL_SECONDS:
        return

    file_name = event.message.file_name
    file_size = event.message.file_size
    if not isinstance(file_name, str) or not file_name.lower().endswith(".json"):
        await _reply_text(event, "請上傳 .json 檔案。")
        return
    if (
        isinstance(file_size, bool)
        or not isinstance(file_size, int)
        or file_size <= 0
        or file_size > MAX_UPLOAD_SIZE_BYTES
    ):
        await _reply_text(
            event,
            f"檔案大小需大於 0 且不超過 {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB。",
        )
        return

    member = await _ensure_event_member(event)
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
        await _reply_text(event, "目前無法取得會員設備，請稍後再試。")
        return
    if not devices:
        await _reply_text(
            event,
            "目前沒有可用設備，請先透過 LINE Bot 或 LIFF 新增設備，再重新上傳檔案。",
        )
        return

    remaining_ttl = _UPLOAD_DEDUPE_TTL_SECONDS - max(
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
        await _reply_text(
            event,
            "已有一份待處理檔案，請先完成、取消或等待逾期後再上傳。",
        )
        return
    except pending_upload_service.PendingUploadValidationError:
        await _reply_text(event, "檔案資訊無效，請重新上傳。")
        return

    if upload.state is pending_upload_service.PendingUploadState.PROCESSING:
        await _reply_text(event, "這份檔案正在處理中，請稍後再試。")
        return
    await _show_upload_menu(event, upload, member, devices=devices)

# ==========================
# 文字訊息回覆
# ==========================

def get_reply(user_text):

    if user_text in [
        "你好",
        "hi",
        "hello"
    ]:

        return [
            TextMessage(
                text=(
                    "你好，我是 VSCAN 系統安全機器人。"
                    "輸入「功能」查看可用指令。"
                )
            )
        ]

    elif user_text == "功能":

        return [
            TextMessage(
                text=(
                    "VSCAN 功能：\n\n"
                    "1.取得掃描指令\n"
                    "2.新增設備（輸入「新增設備 設備名稱」）\n"
                    # "2.掃描服務\n"
                    # "3.漏洞查詢\n"
                    # "4.系統狀態"
                )
            )
        ]

    elif user_text in [
        "取得掃描指令",
        "掃描",
        "1"
    ]:

        return [
            TextMessage(
                text=(
                    "VSCAN 系統掃描\n\n"
                    "請依照以下步驟操作：\n"
                    "1. 複製下一則訊息中的完整指令\n"
                    "2. 開啟 Windows PowerShell\n"
                    "3. 貼上指令並按 Enter 執行\n"
                    "4. 執行完成後桌面會產生 software.json\n"
                    "5. 將 software.json 上傳給我"
                )
            ),

            TextMessage(text=SCAN_COMMAND.strip())
        ]

    elif user_text == "掃描服務":

        return [
            TextMessage(text="準備掃描 Windows Service。")
        ]

    elif user_text == "漏洞查詢":

        return [
            TextMessage(text="請輸入要查詢的軟體名稱。")
        ]

    elif user_text == "系統狀態":

        return [
            TextMessage(text="VSCAN 系統目前正常運作。")
        ]

    else:

        return [
            TextMessage(text="找不到這個指令，請輸入「功能」。")
        ]


def validate_software_json(file_name, raw_bytes):
    if not file_name.lower().endswith(".json"):
        return False, "請上傳 .json 檔案。", None

    try:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except (
        json.JSONDecodeError,
        UnicodeDecodeError
    ):
        return False, "檔案內容不是合法的 JSON。", None

    if not isinstance(data, list):
        return False, "JSON 最外層必須是軟體清單。", None

    required_fields = {
        "DisplayName",
        "DisplayVersion",
        "Publisher"
    }

    for item in data:

        if not isinstance(item, dict):
            return False, "software.json 內容格式不正確。", None

        if not required_fields.issubset(item.keys()):
            return (
                False,
                "每筆資料必須包含 DisplayName、DisplayVersion、Publisher。",
                None
            )

    return True, None, data


def build_scan_result_message(software_count, matches):
        if not matches:
            return (
                "VSCAN 掃描完成\n\n"
                f"共掃描 {software_count} 個軟體。\n"
                "目前沒有找到可能相關的 CISA KEV 漏洞。"
            )

        message = (
            "VSCAN 掃描完成\n\n"
            f"共掃描 {software_count} 個軟體\n"
            f"找到 {len(matches)} 筆可能相關的已知漏洞\n\n"
        )

        max_results = 5

        for item in matches[:max_results]:

            message += (
                f"軟體：{item['software_name']}\n"
                f"版本：{item['software_version']}\n"
                f"CVE：{item['cve_id']}\n"
                f"漏洞：{item['vulnerability_name']}\n"
                "--------------------\n"
            )

        remaining = len(matches) - max_results

        if remaining > 0:
            message += (
                f"\n另有 {remaining} 筆結果未顯示。"
            )

        return message

def build_scan_page(upload_id, page):
    page_size = 5

    results, total = get_scan_results(
        upload_id=upload_id, page=page, page_size=page_size
    )

    total_pages = (total + page_size - 1) // page_size

    message = (
        "VSCAN 掃描結果\n\n"
        f"共找到 {total} 筆可能相關漏洞\n"
        f"第 {page} / {total_pages} 頁\n\n"
    )

    for result in results:

        software_name, software_version, cve_id, vulnerability_name = result

        message += (
            f"軟體：{software_name}\n"
            f"版本：{software_version}\n"
            f"CVE：{cve_id}\n"
            f"漏洞：{vulnerability_name}\n"
            "--------------------\n"
        )

    return message, total_pages


def build_scan_page_message(upload_id, page):
    result_text, total_pages = build_scan_page(upload_id=upload_id, page=page)

    actions = []

    if page < total_pages:
        actions.append(
            PostbackAction(
                label="下一頁",
                data=f"scan_page:{upload_id}:{page + 1}"
            )
        )

    return TemplateMessage(
        alt_text="VSCAN 掃描結果",
        template=ButtonsTemplate(
            text=result_text[:160],
            actions=actions
        )
    )

# ==========================
# LINE Webhook
# ==========================

@router.post("/callback")
async def handle_callback(request: Request):
    if parser is None:
        raise HTTPException(status_code=503, detail="LINE webhook is not configured")

    signature = request.headers.get("X-Line-Signature")

    if signature is None:
        raise HTTPException(status_code=400, detail="Missing X-Line-Signature")

    body = await request.body()

    body = body.decode()


    try:

        events = parser.parse(body, signature)

    except InvalidSignatureError:

        raise HTTPException(status_code=400, detail="Invalid signature")


    for event in events:

        # ==========================
        # 加好友
        # ==========================

        if isinstance(event,FollowEvent):
            await handle_follow(event)

            continue
        if isinstance(event, PostbackEvent):

            await handle_postback(event)

            continue

        # 不是 MessageEvent 就跳過
        if not isinstance(event,MessageEvent):
            continue

        # ==========================
        # 文字訊息
        # ==========================

        if isinstance(event.message,TextMessageContent):
            await handle_text_message(event)

            continue    

        # ==========================
        # 檔案訊息
        # ==========================

        if isinstance(event.message,FileMessageContent):
            await handle_file_message(event)

            continue


    return "OK"