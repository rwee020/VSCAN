from linebot.v3.messaging import ReplyMessageRequest, TextMessage
from linebot.v3.webhooks import MessageEvent
from starlette.concurrency import run_in_threadpool

from ..services import device_service
from . import client, member as member_bot, messages, upload, webhook_guard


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


async def handle_text_message(event):
    user_text = event.message.text.strip()
    if not await webhook_guard._claim_webhook_event(
        event,
        getattr(event.message, "id", None),
    ):
        return

    if user_text == "繼續上傳":
        await upload._continue_upload(event)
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
        reply_message = messages.get_reply(user_text)

    await client.line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=reply_message,
        )
    )


async def create_bot_device(event: MessageEvent, name: str) -> str:
    try:
        member = await member_bot.ensure_bot_member(event)
    except member_bot.BotMemberIdentityError:
        return "新增設備僅支援一對一聊天室，請私訊 VSCAN Bot。"
    except member_bot.BotMemberInitializationError:
        return "會員初始化失敗，請稍後再試。"
    except member_bot.BotMemberError:
        return "目前無法確認會員身分，請稍後再試。"

    return await _create_device_for_member(member, name)
