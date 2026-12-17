import math
from pathlib import Path

from linebot.v3.messaging import (
    ButtonsTemplate,
    FlexBox,
    FlexBubble,
    FlexButton,
    FlexCarousel,
    FlexMessage,
    FlexText,
    PostbackAction,
    TemplateMessage,
    TextMessage,
)

_UPLOAD_MENU_PAGE_SIZE = 12
_UPLOAD_FLEX_TEXT_MAX_LENGTH = 200

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_SCAN_SCRIPT_PATH = _PROJECT_ROOT / "scripts" / "windows" / "collect_software.ps1"

try:
    SCAN_COMMAND = _SCAN_SCRIPT_PATH.read_text(encoding="utf-8-sig").strip()
except FileNotFoundError as exc:
    raise RuntimeError(
        f"VSCAN 掃描指令檔案不存在：{_SCAN_SCRIPT_PATH}"
    ) from exc
except (OSError, UnicodeDecodeError) as exc:
    raise RuntimeError(
        f"VSCAN 掃描指令檔案讀取失敗：{_SCAN_SCRIPT_PATH}"
    ) from exc

if not SCAN_COMMAND.strip():
    raise RuntimeError(
        f"VSCAN 掃描指令檔案內容為空：{_SCAN_SCRIPT_PATH}"
    )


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
                    "4. 執行完成後桌面會產生 vscan_software_v3.json\n"
                    "5. 將 vscan_software_v3.json 上傳給我"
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
