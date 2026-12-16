import asyncio
import time
from datetime import datetime, timezone
from itertools import count
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from linebot.v3.webhooks import UserSource

from backend.app.line_bot import (
    client as line_client,
    commands as line_commands,
    member as line_member,
    messages as line_messages,
    upload as line_upload,
    webhook_guard as line_webhook_guard,
)
from backend.app.services import device_service, pending_upload_service


_member_ids = count(20000)


def run(awaitable):
    return asyncio.run(awaitable)


@pytest.fixture
def bot(monkeypatch):
    member = {"id": next(_member_ids), "personal_cid": 30001}
    api = SimpleNamespace(reply_message=AsyncMock())
    monkeypatch.setattr(line_client, "line_bot_api", api)
    monkeypatch.setattr(
        line_member,
        "ensure_bot_member",
        AsyncMock(return_value=member),
    )
    monkeypatch.setattr(
        device_service,
        "get_devices",
        MagicMock(return_value=[{"oid": 501, "name": "Laptop", "os_name": None}]),
    )
    line_webhook_guard._seen_webhook_events.clear()
    line_webhook_guard._seen_message_ids.clear()
    yield member, api
    upload = run(pending_upload_service.get_pending_upload(member["id"]))
    if upload is not None and upload.state is not pending_upload_service.PendingUploadState.PROCESSING:
        run(
            pending_upload_service.remove_pending_upload(
                member["id"],
                upload.message_id,
            )
        )
    line_webhook_guard._seen_webhook_events.clear()
    line_webhook_guard._seen_message_ids.clear()


def file_event(message_id="message-1", *, filename="software.json", size=128,
               timestamp=None, event_id="event-1"):
    return SimpleNamespace(
        source=UserSource(user_id="U-test"),
        reply_token="file-reply",
        timestamp=timestamp if timestamp is not None else int(time.time() * 1000),
        webhook_event_id=event_id,
        message=SimpleNamespace(id=message_id, file_name=filename, file_size=size),
    )


def postback(
    data,
    *,
    event_id="postback-1",
    user_id="U-test",
    timestamp=None,
):
    return SimpleNamespace(
        source=UserSource(user_id=user_id),
        reply_token="postback-reply",
        webhook_event_id=event_id,
        timestamp=timestamp if timestamp is not None else int(time.time() * 1000),
        postback=SimpleNamespace(data=data),
    )


def text_event(text, *, event_id=None, message_id=None):
    return SimpleNamespace(
        source=UserSource(user_id="U-test"),
        reply_token="text-reply",
        webhook_event_id=event_id,
        message=SimpleNamespace(text=text, id=message_id),
    )


def last_reply_text(api):
    request = api.reply_message.call_args.args[0]
    return "\n".join(
        message.text
        for message in request.messages
        if hasattr(message, "text")
    )


def test_file_is_staged_with_device_choices_without_downloading(bot, monkeypatch):
    member, api = bot
    event = file_event()

    run(line_upload.handle_file_message(event))

    upload = run(pending_upload_service.get_pending_upload(member["id"]))
    assert not hasattr(line_upload, "line_bot_blob_api")
    assert upload.message_id == "message-1"
    assert upload.file_name == "software.json"
    assert upload.file_size == 128
    assert upload.received_at == datetime.fromtimestamp(
        event.timestamp / 1000,
        tz=timezone.utc,
    )
    requests = api.reply_message.call_args.args[0].messages
    assert any("請選擇" in message.text for message in requests if hasattr(message, "text"))
    carousel_message = next(
        message for message in requests if isinstance(message, line_messages.FlexMessage)
    )
    bubbles = carousel_message.contents.contents
    assert len(bubbles) == 1
    assert bubbles[0].body.contents[0].text == "Laptop"
    assert bubbles[0].body.contents[1].text == "Device OID：501"
    assert bubbles[0].body.contents[3].text == "尚未設定"
    assert bubbles[0].footer.contents[0].action.data == (
        "upload_select:message-1:501"
    )
    assert not any(
        hasattr(message, "template")
        and message.template.text.startswith("設備選單")
        for message in requests
    )
    assert any(
        action.data == "upload_cancel:message-1"
        for message in requests
        if hasattr(message, "template")
        for action in message.template.actions
    )
    assert len(carousel_message.to_json().encode("utf-8")) <= 50 * 1024


def test_upload_carousel_stays_within_json_limit_for_long_device_text():
    devices = [
        {
            "oid": index,
            "name": "設備" * 1000,
            "os_name": "作業系統" * 1000,
        }
        for index in range(1, line_messages._UPLOAD_MENU_PAGE_SIZE + 1)
    ]

    messages = line_messages._upload_menu_messages(
        SimpleNamespace(message_id="message-1"),
        devices,
    )
    carousel_message = next(
        message for message in messages if isinstance(message, line_messages.FlexMessage)
    )

    assert len(carousel_message.contents.contents) == line_messages._UPLOAD_MENU_PAGE_SIZE
    assert len(carousel_message.to_json().encode("utf-8")) <= 50 * 1024


def test_file_validation_and_existing_upload_do_not_overwrite(bot):
    member, api = bot
    run(line_upload.handle_file_message(file_event(filename="software.exe")))
    assert "請上傳 .json" in last_reply_text(api)

    run(line_upload.handle_file_message(file_event("valid-message", event_id="valid-event")))
    first = run(pending_upload_service.get_pending_upload(member["id"]))
    run(
        line_upload.handle_file_message(
            file_event("message-2", event_id="second-file-event")
        )
    )

    assert run(pending_upload_service.get_pending_upload(member["id"])) == first
    assert "已有一份待處理檔案" in last_reply_text(api)


def test_oversized_file_is_rejected(bot):
    member, api = bot

    run(
        line_upload.handle_file_message(
            file_event(size=line_upload.MAX_UPLOAD_SIZE_BYTES + 1)
        )
    )

    assert run(pending_upload_service.get_pending_upload(member["id"])) is None
    assert "不超過" in last_reply_text(api)


def test_stale_file_event_is_rejected(bot):
    member, api = bot
    old_timestamp = int((time.time() - 301) * 1000)

    run(line_upload.handle_file_message(file_event(timestamp=old_timestamp)))

    assert run(pending_upload_service.get_pending_upload(member["id"])) is None
    assert api.reply_message.await_count == 0


def test_stale_postback_is_ignored_without_reusing_reply_token(bot):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    stale = postback(
        "upload_cancel:message-1",
        event_id="stale-cancel",
        timestamp=int((time.time() - 301) * 1000),
    )

    run(line_upload.handle_postback(stale))

    assert api.reply_message.await_count == 1
    assert run(pending_upload_service.get_pending_upload(member["id"])) is not None


def test_old_scan_page_postback_is_ignored_without_query_or_reply(bot):
    member, api = bot

    run(line_upload.handle_postback(postback("scan_page:old-upload:2")))

    assert api.reply_message.await_count == 0
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None


def test_delayed_file_keeps_only_original_five_minute_window(bot, monkeypatch):
    member, _ = bot
    now = 1_800_000_000.0
    monkeypatch.setattr(line_upload.time, "time", lambda: now)

    class Clock:
        value = 100.0

        def __call__(self):
            return self.value

    monkeypatch.setattr(pending_upload_service, "_monotonic", Clock())
    event = file_event(timestamp=int((now - 240) * 1000))
    run(line_upload.handle_file_message(event))

    upload = run(pending_upload_service.get_pending_upload(member["id"]))
    assert upload.received_at.timestamp() == pytest.approx(now - 240)
    assert upload.expires_at == pytest.approx(160.0)


def test_duplicate_file_webhook_and_message_do_not_reply_again(bot):
    member, api = bot
    first = file_event()
    run(line_upload.handle_file_message(first))
    run(line_upload.handle_file_message(first))
    run(line_upload.handle_file_message(file_event(event_id="different-event")))

    assert api.reply_message.await_count == 1
    assert run(pending_upload_service.get_pending_upload(member["id"])).message_id == "message-1"


def test_cancelled_upload_is_not_restored_by_file_webhook_redelivery(bot):
    member, api = bot
    event = file_event()
    run(line_upload.handle_file_message(event))
    run(
        line_upload.handle_postback(
            postback("upload_cancel:message-1", event_id="cancel-event")
        )
    )

    run(line_upload.handle_file_message(event))

    assert api.reply_message.await_count == 2
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None


def test_existing_device_selection_verifies_and_removes_upload(bot, monkeypatch):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    verify = MagicMock(
        return_value={"oid": 501, "name": "Laptop", "os_name": None}
    )
    monkeypatch.setattr(device_service, "verify_device_access", verify)

    run(line_upload.handle_postback(postback("upload_select:message-1:501")))

    verify.assert_called_once_with(member_oid=member["id"], device_oid=501)
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None
    assert "Device OID：501" in last_reply_text(api)
    assert "尚未處理檔案" in last_reply_text(api)


def test_unowned_device_is_rejected_without_claiming_upload(bot, monkeypatch):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    monkeypatch.setattr(
        device_service,
        "verify_device_access",
        MagicMock(side_effect=device_service.DeviceAccessDeniedError),
    )

    run(line_upload.handle_postback(postback("upload_select:message-1:999")))

    upload = run(pending_upload_service.get_pending_upload(member["id"]))
    assert upload.state is pending_upload_service.PendingUploadState.SELECTING_DEVICE
    assert "自己的設備" in last_reply_text(api)


def test_old_message_id_cannot_operate_new_pending_upload(bot, monkeypatch):
    member, api = bot
    run(line_upload.handle_file_message(file_event("old-message")))
    run(pending_upload_service.remove_pending_upload(member["id"], "old-message"))
    run(line_upload.handle_file_message(file_event("new-message", event_id="event-2")))
    verify = MagicMock(return_value={"oid": 501, "name": "Laptop"})
    monkeypatch.setattr(device_service, "verify_device_access", verify)

    run(line_upload.handle_postback(postback("upload_select:old-message:501")))

    verify.assert_not_called()
    assert run(pending_upload_service.get_pending_upload(member["id"])).message_id == "new-message"


def test_duplicate_postback_does_not_reuse_reply_token(bot, monkeypatch):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    monkeypatch.setattr(
        device_service,
        "verify_device_access",
        MagicMock(return_value={"oid": 501, "name": "Laptop"}),
    )
    action = postback("upload_select:message-1:501")

    run(line_upload.handle_postback(action))
    run(line_upload.handle_postback(action))

    assert api.reply_message.await_count == 2
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None


def test_cancel_continue_and_page_controls(bot, monkeypatch):
    member, api = bot
    devices = [
        {"oid": index, "name": "Device-" + str(index)}
        for index in range(1, 26)
    ]
    monkeypatch.setattr(device_service, "get_devices", MagicMock(return_value=devices))
    run(line_upload.handle_file_message(file_event("paged-message", event_id="page-event")))
    first_page = api.reply_message.call_args.args[0].messages
    first_page_carousel = next(
        message for message in first_page if isinstance(message, line_messages.FlexMessage)
    )
    assert len(first_page_carousel.contents.contents) == line_messages._UPLOAD_MENU_PAGE_SIZE
    first_page_controls = next(
        message.template.actions
        for message in first_page
        if hasattr(message, "template") and message.template.text.startswith("設備選單")
    )
    assert [action.data for action in first_page_controls] == [
        "upload_page:paged-message:2"
    ]

    run(
        line_upload.handle_postback(
            postback("upload_page:paged-message:2", event_id="page-2")
        )
    )
    menu = api.reply_message.call_args.args[0].messages
    carousel_message = next(
        message for message in menu if isinstance(message, line_messages.FlexMessage)
    )
    assert len(carousel_message.contents.contents) == line_messages._UPLOAD_MENU_PAGE_SIZE
    page_controls = next(
        message.template.actions
        for message in menu
        if hasattr(message, "template") and message.template.text.startswith("設備選單")
    )
    assert [action.data for action in page_controls] == [
        "upload_page:paged-message:1",
        "upload_page:paged-message:3",
    ]

    run(
        line_upload.handle_postback(
            postback("upload_page:paged-message:3", event_id="page-3")
        )
    )
    last_page = api.reply_message.call_args.args[0].messages
    last_page_carousel = next(
        message for message in last_page if isinstance(message, line_messages.FlexMessage)
    )
    assert len(last_page_carousel.contents.contents) == 1
    last_page_controls = next(
        message.template.actions
        for message in last_page
        if hasattr(message, "template") and message.template.text.startswith("設備選單")
    )
    assert [action.data for action in last_page_controls] == [
        "upload_page:paged-message:2"
    ]

    run(
        line_commands.handle_text_message(
            text_event("繼續上傳", event_id="continue-event")
        )
    )
    continued_menu = api.reply_message.call_args.args[0].messages
    continued_controls = next(
        message.template
        for message in continued_menu
        if hasattr(message, "template") and message.template.text.startswith("設備選單")
    )
    assert continued_controls.text == "設備選單（第 1 / 3 頁）"
    assert len(
        next(
            message.contents.contents
            for message in continued_menu
            if isinstance(message, line_messages.FlexMessage)
        )
    ) == line_messages._UPLOAD_MENU_PAGE_SIZE
    assert any(
        action.data == "upload_cancel:paged-message"
        for message in continued_menu
        if hasattr(message, "template")
        for action in message.template.actions
    )
    run(
        line_upload.handle_postback(
            postback("upload_cancel:paged-message", event_id="cancel-event")
        )
    )
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None
    assert "已取消上傳" in last_reply_text(api)


def test_other_text_does_not_extend_upload_expiration(bot, monkeypatch):
    member, api = bot

    class Clock:
        value = 100.0

        def __call__(self):
            return self.value

    clock = Clock()
    monkeypatch.setattr(pending_upload_service, "_monotonic", clock)
    run(line_upload.handle_file_message(file_event()))
    before = run(pending_upload_service.get_pending_upload(member["id"]))
    clock.value += 120

    run(line_commands.handle_text_message(text_event("你好")))

    after = run(pending_upload_service.get_pending_upload(member["id"]))
    assert after.expires_at == before.expires_at
    clock.value = before.expires_at
    assert run(pending_upload_service.get_pending_upload(member["id"])) is None


def test_unexpected_reply_error_does_not_leave_processing(bot, monkeypatch):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    monkeypatch.setattr(
        device_service,
        "verify_device_access",
        MagicMock(return_value={"oid": 501, "name": "Laptop"}),
    )
    api.reply_message.side_effect = RuntimeError("unexpected")

    run(line_upload.handle_postback(postback("upload_select:message-1:501")))

    upload = run(pending_upload_service.get_pending_upload(member["id"]))
    assert upload is None or upload.state is pending_upload_service.PendingUploadState.SELECTING_DEVICE


def test_cancel_cannot_remove_processing_upload(bot):
    member, api = bot
    run(line_upload.handle_file_message(file_event()))
    claim = run(
        pending_upload_service.claim_pending_upload(
            member["id"],
            "message-1",
        )
    )

    run(line_upload.handle_postback(postback("upload_cancel:message-1")))

    assert run(pending_upload_service.get_pending_upload(member["id"])).state is (
        pending_upload_service.PendingUploadState.PROCESSING
    )
    assert "正在處理中" in last_reply_text(api)
    run(
        pending_upload_service.release_pending_upload(
            member["id"],
            "message-1",
            claim.processing_id,
        )
    )


def test_file_without_devices_is_not_staged_and_prompts_to_add_device(bot, monkeypatch):
    member, api = bot
    monkeypatch.setattr(device_service, "get_devices", MagicMock(return_value=[]))

    run(line_upload.handle_file_message(file_event()))

    assert run(pending_upload_service.get_pending_upload(member["id"])) is None
    assert "透過 LINE Bot 或 LIFF 新增設備" in last_reply_text(api)


def test_duplicate_device_creation_text_does_not_create_twice(bot, monkeypatch):
    member, api = bot
    create = MagicMock(return_value={"oid": 700, "cid": 701, "name": "PC4"})
    monkeypatch.setattr(device_service, "create_device", create)
    event = text_event(
        "新增設備 PC4",
        event_id="device-add-event",
        message_id="device-add-message",
    )

    run(line_commands.handle_text_message(event))
    run(line_commands.handle_text_message(event))

    create.assert_called_once_with(
        member_oid=member["id"],
        personal_cid=member["personal_cid"],
        name="PC4",
    )
    assert api.reply_message.await_count == 1
