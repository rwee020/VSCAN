import os

from dotenv import load_dotenv
from linebot.v3.messaging import (
    AsyncApiClient,
    AsyncMessagingApi,
    Configuration,
    ReplyMessageRequest,
    TextMessage,
)
from linebot.v3.webhook import WebhookParser

load_dotenv()

async_api_client = None
line_bot_api = None
parser = None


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


async def _reply_text(event, text: str):
    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=[TextMessage(text=text)],
        )
    )
