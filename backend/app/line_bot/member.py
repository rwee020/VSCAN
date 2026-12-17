import aiohttp
from linebot.v3.messaging import ApiException, ReplyMessageRequest, TextMessage
from linebot.v3.webhooks import FollowEvent, MessageEvent, PostbackEvent, UserSource
from starlette.concurrency import run_in_threadpool

from ..services import member_service
from . import client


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
        reply_text = "目前無法處理此操作，請稍後再試。"

    await client.line_bot_api.reply_message(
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

    if client.line_bot_api is None:
        raise BotMemberProfileError
    try:
        profile = await client.line_bot_api.get_profile(line_user_id)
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


async def _ensure_event_member(event):
    try:
        return await ensure_bot_member(event)
    except BotMemberIdentityError:
        await client._reply_text(event, "目前僅支援一對一聊天室，請私訊 VSCAN Bot。")
    except BotMemberInitializationError:
        await client._reply_text(event, "目前無法處理此操作，請稍後再試。")
    except BotMemberError:
        await client._reply_text(event, "目前無法處理此操作，請稍後再試。")
    return None
