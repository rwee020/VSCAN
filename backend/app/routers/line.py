from fastapi import APIRouter, HTTPException, Request
from linebot.v3.exceptions import InvalidSignatureError
from linebot.v3.webhooks import (
    FileMessageContent,
    FollowEvent,
    MessageEvent,
    PostbackEvent,
    TextMessageContent,
)

from ..line_bot import client, commands, member, upload

router = APIRouter()


@router.post("/callback")
async def handle_callback(request: Request):
    if client.parser is None:
        raise HTTPException(status_code=503, detail="LINE webhook is not configured")

    signature = request.headers.get("X-Line-Signature")
    if signature is None:
        raise HTTPException(status_code=400, detail="Missing X-Line-Signature")

    body = (await request.body()).decode()
    try:
        events = client.parser.parse(body, signature)
    except InvalidSignatureError:
        raise HTTPException(status_code=400, detail="Invalid signature")

    for event in events:
        if isinstance(event, FollowEvent):
            await member.handle_follow(event)
        elif isinstance(event, PostbackEvent):
            await upload.handle_postback(event)
        elif isinstance(event, MessageEvent):
            if isinstance(event.message, TextMessageContent):
                await commands.handle_text_message(event)
            elif isinstance(event.message, FileMessageContent):
                await upload.handle_file_message(event)

    return "OK"
