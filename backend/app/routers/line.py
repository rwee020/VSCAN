# -*- coding: utf-8 -*-

import json
import os

import aiohttp
from fastapi import APIRouter, HTTPException, Request
from dotenv import load_dotenv
from starlette.concurrency import run_in_threadpool

from ..upload_repo import (save_uploaded_file,save_scan_results,get_scan_results)
from ..compare import compare_software
from ..services import device_service, member_service


from linebot.v3.webhook import WebhookParser
from linebot.v3.messaging import (
    AsyncApiClient,
    AsyncMessagingApi,
    Configuration,
    ReplyMessageRequest,
    TextMessage,
    AsyncMessagingApiBlob,
    ButtonsTemplate,
    TemplateMessage,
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
line_bot_blob_api = None
parser = None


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
    global async_api_client, line_bot_api, line_bot_blob_api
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
    line_bot_blob_api = AsyncMessagingApiBlob(async_api_client)


async def shutdown_line_client():
    global async_api_client, line_bot_api, line_bot_blob_api, parser

    client = async_api_client
    async_api_client = None
    line_bot_api = None
    line_bot_blob_api = None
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
    event: FollowEvent | MessageEvent,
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


async def handle_postback(event):

    data = event.postback.data

    print("收到 Postback：", data, flush=True)

    if data.startswith("scan_page:"):

        _, upload_id, page = data.split(":")

        upload_id = int(upload_id)
        page = int(page)

        result_message, total_pages = build_scan_page(upload_id=upload_id, page=page)

        actions = []

        if page > 1:
            actions.append(
                PostbackAction(
                    label="上一頁",
                    data=f"scan_page:{upload_id}:{page - 1}"
                )
            )

        if page < total_pages:
            actions.append(
                PostbackAction(
                    label="下一頁",
                    data=f"scan_page:{upload_id}:{page + 1}"
                )
            )

        messages = [TextMessage(text=result_message)]

        if actions:
            messages.append(
                TemplateMessage(
                    alt_text="掃描結果分頁",
                    template=ButtonsTemplate(
                        text=f"第 {page} / {total_pages} 頁",
                        actions=actions
                    )
                )
            )

        await line_bot_api.reply_message(
            ReplyMessageRequest(
                reply_token=event.reply_token,
                messages=messages
            )
        )

async def handle_text_message(event):

    user_text = event.message.text.strip()

    if user_text == "新增設備":
        reply_message = [
            TextMessage(text="請輸入：新增設備 設備名稱")
        ]
    elif (
        user_text.startswith("新增設備")
        and len(user_text) > len("新增設備")
        and user_text[len("新增設備")].isspace()
    ):
        device_name = user_text[len("新增設備"):].strip()
        if not device_name:
            reply_message = [
                TextMessage(text="請輸入：新增設備 設備名稱")
            ]
        else:
            reply_message = [
                TextMessage(text=await create_bot_device(event, device_name))
            ]
    else:
        reply_message = get_reply(user_text)

    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=reply_message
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


async def handle_file_message(event):

    print("收到檔案", flush=True)
    print("檔名：", event.message.file_name, flush=True)
    print("大小：", event.message.file_size, flush=True)
    print("Message ID：", event.message.id, flush=True)

    file_name = event.message.file_name

    response = await line_bot_blob_api.get_message_content(event.message.id)

    is_valid, error_message, data = validate_software_json(file_name, response)

    if not is_valid:
        await line_bot_api.reply_message(
            ReplyMessageRequest(
                reply_token=event.reply_token,
                messages=[
                    TextMessage(
                        text=error_message
                    )
                ]
            )
        )
        return

    line_user_id=getattr(event.source, 'user_id', None)
    if line_user_id is None:
        await line_bot_api.reply_message(
            ReplyMessageRequest(
                reply_token=event.reply_token,
                messages=[
                    TextMessage(
                        text="無法取得使用者資訊，請稍後再試。"
                    )
                ]
            )
        )

        return
    try:
        upload_id = save_uploaded_file(
            line_user_id=line_user_id,
            file_name=event.message.file_name,
            message_id=event.message.id,
            file_size=event.message.file_size,
            software_data=data
        )
    except Exception as e:
        print("資料庫寫入失敗：", str(e), flush=True)

        await line_bot_api.reply_message(
            ReplyMessageRequest(
                reply_token=event.reply_token,
                messages=[
                    TextMessage(
                        text="資料庫寫入失敗，請稍後再試。"
                    )
                ]
            )
        )

        return
    print("資料庫寫入成功，upload_id：", upload_id, flush=True)

    matches = compare_software(data)

    save_scan_results(upload_id=upload_id, matches=matches)

    print("漏洞比對結果數量：", len(matches), flush=True)

    result_message, total_pages = build_scan_page(upload_id=upload_id, page=1)
    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=[
                TextMessage(
                    text=result_message
                ),
                TemplateMessage(
                    alt_text="掃描結果分頁",
                    template=ButtonsTemplate(
                        text=f"第 1 / {total_pages} 頁",
                        actions=[
                            PostbackAction(
                                label="下一頁",
                                data=f"scan_page:{upload_id}:2"
                            )
                        ]
                    )
                )
            ]
        )
    )


    print("掃描結果已寫入資料庫：", len(matches), "筆", flush=True)


    print("LINE 回覆成功", flush=True)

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