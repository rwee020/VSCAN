import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import httpx
import pytest
from fastapi import FastAPI
from linebot.v3.exceptions import InvalidSignatureError
from linebot.v3.messaging import ApiException
from linebot.v3.webhooks import UserSource

from backend.app.line_bot import (
    client as line_client,
    commands as line_commands,
    member as line_member,
    messages as line_messages,
)
from backend.app.routers import line
from backend.app.services import device_service, member_service


def run_async(awaitable):
    return asyncio.run(awaitable)


def make_event(user_id="U-test", source=None):
    return SimpleNamespace(
        source=source if source is not None else UserSource(user_id=user_id),
        reply_token="reply-token",
    )


def make_text_event(text, source=None):
    event = make_event(source=source)
    event.message = SimpleNamespace(text=text)
    return event


def install_direct_threadpool(monkeypatch):
    async def direct_threadpool(function, *args, **kwargs):
        return function(*args, **kwargs)

    monkeypatch.setattr(line_member, "run_in_threadpool", direct_threadpool)
    monkeypatch.setattr(line_commands, "run_in_threadpool", direct_threadpool)


def install_text_reply_api(monkeypatch):
    api = SimpleNamespace(reply_message=AsyncMock())
    monkeypatch.setattr(line_client, "line_bot_api", api)
    return api


def test_follow_creates_new_member_without_updating_last_login(monkeypatch):
    install_direct_threadpool(monkeypatch)
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(return_value=None),
    )
    upsert = MagicMock(
        return_value={
            "id": 41,
            "display_name": "New Member",
            "picture_url": "picture",
            "personal_cid": 141,
        }
    )
    monkeypatch.setattr(member_service, "upsert_member", upsert)
    line_client.line_bot_api = SimpleNamespace(
        get_profile=AsyncMock(
            return_value=SimpleNamespace(
                user_id="U-test",
                display_name="New Member",
                picture_url="picture",
            )
        ),
        reply_message=AsyncMock(),
    )

    run_async(line_member.handle_follow(make_event()))

    upsert.assert_called_once_with(
        line_user_id="U-test",
        display_name="New Member",
        picture_url="picture",
        update_last_login=False,
    )
    reply = line_client.line_bot_api.reply_message.call_args.args[0]
    assert "歡迎加入 VSCAN" in reply.messages[0].text


def test_follow_uses_existing_member_without_fetching_profile_or_recreating(monkeypatch):
    install_direct_threadpool(monkeypatch)
    member = {
        "id": 41,
        "display_name": "Existing Member",
        "picture_url": None,
        "personal_cid": 141,
    }
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(return_value=member),
    )
    upsert = MagicMock(return_value=member)
    monkeypatch.setattr(member_service, "upsert_member", upsert)
    line_client.line_bot_api = SimpleNamespace(
        get_profile=AsyncMock(),
        reply_message=AsyncMock(),
    )

    run_async(line_member.handle_follow(make_event()))

    upsert.assert_called_once_with(
        line_user_id="U-test",
        display_name="Existing Member",
        picture_url=None,
        update_last_login=False,
    )
    line_client.line_bot_api.get_profile.assert_not_awaited()


def test_follow_repairs_existing_member_with_missing_personal_class(monkeypatch):
    install_direct_threadpool(monkeypatch)
    existing = {"id": 41, "display_name": "Existing", "picture_url": None}

    def get_member(line_user_id):
        raise member_service.MemberClassMissingError(existing)

    monkeypatch.setattr(member_service, "get_member_by_line_user_id", get_member)
    upsert = MagicMock(
        return_value={**existing, "personal_cid": 141}
    )
    monkeypatch.setattr(member_service, "upsert_member", upsert)
    line_client.line_bot_api = SimpleNamespace(
        get_profile=AsyncMock(),
        reply_message=AsyncMock(),
    )

    run_async(line_member.handle_follow(make_event()))

    upsert.assert_called_once_with(
        line_user_id="U-test",
        display_name="Existing",
        picture_url=None,
        update_last_login=False,
    )
    line_client.line_bot_api.get_profile.assert_not_awaited()


@pytest.mark.parametrize(
    "source",
    [None, SimpleNamespace(type="group", group_id="G-test")],
)
def test_ensure_bot_member_rejects_non_one_to_one_source(monkeypatch, source):
    install_direct_threadpool(monkeypatch)
    lookup = MagicMock()
    monkeypatch.setattr(member_service, "get_member_by_line_user_id", lookup)
    event = (
        SimpleNamespace(source=None, reply_token="reply-token")
        if source is None
        else make_event(source=source)
    )

    with pytest.raises(line_member.BotMemberIdentityError):
        run_async(line_member.ensure_bot_member(event))

    lookup.assert_not_called()


def test_ensure_bot_member_rejects_missing_line_user_id(monkeypatch):
    install_direct_threadpool(monkeypatch)
    lookup = MagicMock()
    monkeypatch.setattr(member_service, "get_member_by_line_user_id", lookup)

    with pytest.raises(line_member.BotMemberIdentityError):
        run_async(line_member.ensure_bot_member(make_event(source=UserSource())))

    lookup.assert_not_called()


def test_ensure_bot_member_rejects_ambiguous_class_without_upsert(monkeypatch):
    install_direct_threadpool(monkeypatch)

    def get_member(line_user_id):
        raise member_service.MemberClassAmbiguousError

    upsert = MagicMock()
    monkeypatch.setattr(member_service, "get_member_by_line_user_id", get_member)
    monkeypatch.setattr(member_service, "upsert_member", upsert)

    with pytest.raises(line_member.BotMemberInitializationError):
        run_async(line_member.ensure_bot_member(make_event()))

    upsert.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        ApiException(status=503),
        aiohttp.ClientError("network unavailable"),
        TimeoutError("request timed out"),
    ],
)
def test_ensure_bot_member_reports_profile_api_failure(monkeypatch, error):
    install_direct_threadpool(monkeypatch)
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(return_value=None),
    )
    line_client.line_bot_api = SimpleNamespace(
        get_profile=AsyncMock(side_effect=error),
    )

    with pytest.raises(line_member.BotMemberProfileError):
        run_async(line_member.ensure_bot_member(make_event()))


def test_ensure_bot_member_reports_database_failure(monkeypatch):
    install_direct_threadpool(monkeypatch)
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(side_effect=member_service.MemberDatabaseError),
    )
    line_client.line_bot_api = SimpleNamespace(get_profile=AsyncMock())

    with pytest.raises(line_member.BotMemberDatabaseError):
        run_async(line_member.ensure_bot_member(make_event()))

    line_client.line_bot_api.get_profile.assert_not_awaited()


def test_follow_reports_member_creation_database_failure(monkeypatch):
    install_direct_threadpool(monkeypatch)
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(return_value=None),
    )
    monkeypatch.setattr(
        member_service,
        "upsert_member",
        MagicMock(side_effect=member_service.MemberDatabaseError),
    )
    line_client.line_bot_api = SimpleNamespace(
        get_profile=AsyncMock(
            return_value=SimpleNamespace(
                user_id="U-test",
                display_name="Member",
                picture_url=None,
            )
        ),
        reply_message=AsyncMock(),
    )

    run_async(line_member.handle_follow(make_event()))

    reply = line_client.line_bot_api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "目前無法處理此操作，請稍後再試。"
    assert "database" not in reply.messages[0].text.lower()


def test_bot_add_device_uses_shared_device_service_and_replies_success(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    member = {"id": 41, "personal_cid": 141}
    ensure_member = AsyncMock(return_value=member)
    create_device = MagicMock(
        return_value={"oid": 501, "cid": 601, "name": "PC4"}
    )
    monkeypatch.setattr(line_member, "ensure_bot_member", ensure_member)
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event("新增設備 PC4")))

    ensure_member.assert_awaited_once()
    create_device.assert_called_once_with(
        member_oid=41,
        personal_cid=141,
        name="PC4",
    )
    assert api.reply_message.await_count == 1
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "設備「PC4」新增成功。"


@pytest.mark.parametrize("name", ["PC4", "pc4"])
def test_bot_add_device_reports_duplicate_name(monkeypatch, name):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(return_value={"id": 41, "personal_cid": 141}),
    )
    create_device = MagicMock(
        side_effect=device_service.DeviceAlreadyExistsError
    )
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event(f"新增設備 {name}")))

    assert create_device.call_args.kwargs["name"] == name
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "設備名稱已存在，請改用其他名稱。"
    assert api.reply_message.await_count == 1


def test_bot_add_device_without_name_prompts_for_name(monkeypatch):
    api = install_text_reply_api(monkeypatch)
    ensure_member = AsyncMock()
    create_device = MagicMock()
    monkeypatch.setattr(line_member, "ensure_bot_member", ensure_member)
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event("新增設備")))

    ensure_member.assert_not_awaited()
    create_device.assert_not_called()
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "請輸入：新增設備 設備名稱"


def test_bot_add_device_rejects_name_over_100_characters(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(return_value={"id": 41, "personal_cid": 141}),
    )
    create_device = MagicMock(
        side_effect=device_service.DeviceNameValidationError
    )
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event(f"新增設備 {'x' * 101}")))

    assert len(create_device.call_args.kwargs["name"]) == 101
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "設備名稱不可為空，且長度需為 1 至 100 字元。"


def test_bot_add_device_preserves_spaces_in_name(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(return_value={"id": 41, "personal_cid": 141}),
    )
    create_device = MagicMock(
        return_value={"oid": 501, "cid": 601, "name": "My Laptop"}
    )
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(
        line_commands.handle_text_message(make_text_event("新增設備   My Laptop"))
    )

    assert create_device.call_args.kwargs["name"] == "My Laptop"
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "設備「My Laptop」新增成功。"


def test_old_friend_is_initialized_before_bot_device_creation(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        member_service,
        "get_member_by_line_user_id",
        MagicMock(return_value=None),
    )
    upsert = MagicMock(
        return_value={
            "id": 41,
            "display_name": "Old Friend",
            "picture_url": None,
            "personal_cid": 141,
        }
    )
    monkeypatch.setattr(member_service, "upsert_member", upsert)
    monkeypatch.setattr(
        line_client,
        "line_bot_api",
        SimpleNamespace(
            get_profile=AsyncMock(
                return_value=SimpleNamespace(
                    user_id="U-test",
                    display_name="Old Friend",
                    picture_url=None,
                )
            ),
            reply_message=api.reply_message,
        ),
    )
    create_device = MagicMock(
        return_value={"oid": 501, "cid": 601, "name": "PC4"}
    )
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event("新增設備 PC4")))

    upsert.assert_called_once_with(
        line_user_id="U-test",
        display_name="Old Friend",
        picture_url=None,
        update_last_login=False,
    )
    create_device.assert_called_once_with(
        member_oid=41,
        personal_cid=141,
        name="PC4",
    )
    assert api.reply_message.await_count == 1


def test_bot_add_device_rejects_group_chat(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    lookup = MagicMock()
    create_device = MagicMock()
    monkeypatch.setattr(member_service, "get_member_by_line_user_id", lookup)
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(
        line_commands.handle_text_message(
            make_text_event(
                "新增設備 PC4",
                source=SimpleNamespace(type="group", group_id="G-test"),
            )
        )
    )

    lookup.assert_not_called()
    create_device.assert_not_called()
    reply = api.reply_message.call_args.args[0]
    assert "一對一聊天室" in reply.messages[0].text


def test_bot_add_device_reports_member_confirmation_failure(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(side_effect=line_member.BotMemberDatabaseError),
    )
    create_device = MagicMock()
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event("新增設備 PC4")))

    create_device.assert_not_called()
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "目前無法新增設備，請稍後再試。"


def test_bot_add_device_reports_member_initialization_failure(monkeypatch):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(side_effect=line_member.BotMemberInitializationError),
    )
    create_device = MagicMock()
    monkeypatch.setattr(device_service, "create_device", create_device)

    run_async(line_commands.handle_text_message(make_text_event("新增設備 PC4")))

    create_device.assert_not_called()
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "目前無法新增設備，請稍後再試。"


def test_bot_add_device_reports_database_failure_without_details(
    monkeypatch,
    caplog,
):
    install_direct_threadpool(monkeypatch)
    api = install_text_reply_api(monkeypatch)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(return_value={"id": 41, "personal_cid": 141}),
    )
    monkeypatch.setattr(
        device_service,
        "create_device",
        MagicMock(side_effect=device_service.DeviceDatabaseError("secret detail")),
    )

    run_async(line_commands.handle_text_message(make_text_event("新增設備 PC4")))

    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "目前無法新增設備，請稍後再試。"
    assert "secret detail" not in reply.messages[0].text
    assert "Device creation failed (DeviceDatabaseError)" in caplog.text
    assert "secret detail" not in caplog.text
    assert "commands.py" in caplog.text
    assert api.reply_message.await_count == 1


def test_device_add_instructions_are_listed_and_explained(monkeypatch):
    features = line_messages.get_reply("功能")
    api = install_text_reply_api(monkeypatch)

    run_async(line_commands.handle_text_message(make_text_event("新增設備")))

    assert "新增設備" in features[0].text
    reply = api.reply_message.call_args.args[0]
    assert reply.messages[0].text == "請輸入：新增設備 設備名稱"


def test_invalid_webhook_signature_does_not_query_or_upsert_members(monkeypatch):
    app = FastAPI()
    app.include_router(line.router)

    class InvalidParser:
        def parse(self, body, signature):
            raise InvalidSignatureError()

    monkeypatch.setattr(line_client, "parser", InvalidParser())
    lookup = MagicMock()
    upsert = MagicMock()
    create_device = MagicMock()
    monkeypatch.setattr(member_service, "get_member_by_line_user_id", lookup)
    monkeypatch.setattr(member_service, "upsert_member", upsert)
    monkeypatch.setattr(device_service, "create_device", create_device)

    async def send_request():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post(
                "/callback",
                content=b"{}",
                headers={"X-Line-Signature": "invalid"},
            )

    response = run_async(send_request())

    assert response.status_code == 400
    lookup.assert_not_called()
    upsert.assert_not_called()
    create_device.assert_not_called()
