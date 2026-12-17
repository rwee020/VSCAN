import asyncio
import logging
import os

import aiohttp
from dotenv import load_dotenv
from linebot.v3.messaging import (
    AsyncApiClient,
    AsyncMessagingApi,
    AsyncMessagingApiBlob,
    ApiException,
    Configuration,
    ReplyMessageRequest,
    TextMessage,
)
from linebot.v3.webhook import WebhookParser

load_dotenv()

logging.getLogger("linebot.v3.messaging.async_rest").setLevel(logging.WARNING)

async_api_client = None
line_bot_api = None
line_bot_blob_api = None
parser = None

DOWNLOAD_TIMEOUT_SECONDS = 30


class LineFileDownloadError(Exception):
    pass


class LineFileDownloadTemporaryError(LineFileDownloadError):
    pass


class LineFileNotFoundError(LineFileDownloadError):
    pass


class LineFileDownloadPermanentError(LineFileDownloadError):
    pass


class LineFileTooLargeError(LineFileDownloadError):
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


async def download_file(
    message_id: str,
    max_size_bytes: int,
) -> bytes:
    if line_bot_blob_api is None:
        raise RuntimeError("LINE file download client is not initialized.")

    try:
        content = await asyncio.wait_for(
            line_bot_blob_api.get_message_content(
                message_id,
                _request_timeout=DOWNLOAD_TIMEOUT_SECONDS,
            ),
            timeout=DOWNLOAD_TIMEOUT_SECONDS + 1,
        )
    except asyncio.TimeoutError as error:
        raise LineFileDownloadTemporaryError(
            "LINE file download timed out."
        ) from error
    except aiohttp.ClientError as error:
        raise LineFileDownloadTemporaryError(
            "LINE file download failed due to a network error."
        ) from error
    except ApiException as error:
        status = error.status
        if status == 404:
            raise LineFileNotFoundError(
                "The uploaded file is no longer available."
            ) from None
        if status in (408, 425, 429) or (
            isinstance(status, int) and status >= 500
        ):
            raise LineFileDownloadTemporaryError(
                f"LINE file download failed temporarily (HTTP {status})."
            ) from None
        raise LineFileDownloadPermanentError(
            f"LINE file download failed (HTTP {status})."
        ) from None

    if not isinstance(content, (bytes, bytearray)):
        raise LineFileDownloadPermanentError(
            "LINE returned an unsupported file content type."
        )
    if len(content) > max_size_bytes:
        raise LineFileTooLargeError(
            f"Downloaded file exceeds {max_size_bytes} bytes."
        )
    return bytes(content)


async def _reply_text(event, text: str):
    await line_bot_api.reply_message(
        ReplyMessageRequest(
            reply_token=event.reply_token,
            messages=[TextMessage(text=text)],
        )
    )
