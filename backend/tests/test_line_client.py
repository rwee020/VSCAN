import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from linebot.v3.messaging import ApiException

from backend.app.line_bot import client


def test_line_client_initializes_and_closes_shared_instances(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_SECRET", "test-secret")
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "test-token")

    parser = object()
    api_client = SimpleNamespace(close=AsyncMock())
    messaging_api = object()
    blob_api = object()
    parser_factory = MagicMock(return_value=parser)
    configuration_factory = MagicMock()
    api_client_factory = MagicMock(return_value=api_client)
    messaging_api_factory = MagicMock(return_value=messaging_api)
    blob_api_factory = MagicMock(return_value=blob_api)
    monkeypatch.setattr(client, "WebhookParser", parser_factory)
    monkeypatch.setattr(client, "Configuration", configuration_factory)
    monkeypatch.setattr(client, "AsyncApiClient", api_client_factory)
    monkeypatch.setattr(client, "AsyncMessagingApi", messaging_api_factory)
    monkeypatch.setattr(client, "AsyncMessagingApiBlob", blob_api_factory)

    async def exercise_lifecycle():
        await client.initialize_line_client()
        assert client.parser is parser
        assert client.async_api_client is api_client
        assert client.line_bot_api is messaging_api
        assert client.line_bot_blob_api is blob_api
        await client.shutdown_line_client()

    asyncio.run(exercise_lifecycle())

    parser_factory.assert_called_once_with("test-secret")
    configuration_factory.assert_called_once_with(access_token="test-token")
    api_client_factory.assert_called_once_with(configuration_factory.return_value)
    messaging_api_factory.assert_called_once_with(api_client)
    blob_api_factory.assert_called_once_with(api_client)
    api_client.close.assert_awaited_once()
    assert client.parser is None
    assert client.async_api_client is None
    assert client.line_bot_api is None
    assert client.line_bot_blob_api is None


def test_download_file_uses_message_id_shared_blob_client_and_timeout(monkeypatch):
    blob_api = SimpleNamespace(
        get_message_content=AsyncMock(return_value=bytearray(b'{"ok":true}'))
    )
    monkeypatch.setattr(client, "line_bot_blob_api", blob_api)

    content = asyncio.run(client.download_file("message-id", 100))

    assert content == b'{"ok":true}'
    blob_api.get_message_content.assert_awaited_once_with(
        "message-id",
        _request_timeout=client.DOWNLOAD_TIMEOUT_SECONDS,
    )


def test_download_file_maps_line_api_errors(monkeypatch):
    blob_api = SimpleNamespace(
        get_message_content=AsyncMock(
            side_effect=ApiException(status=404, reason="not found")
        )
    )
    monkeypatch.setattr(client, "line_bot_blob_api", blob_api)

    with pytest.raises(client.LineFileNotFoundError):
        asyncio.run(client.download_file("message-id", 100))


def test_download_file_maps_network_timeout_to_retryable_error(monkeypatch):
    blob_api = SimpleNamespace(
        get_message_content=AsyncMock(side_effect=asyncio.TimeoutError)
    )
    monkeypatch.setattr(client, "line_bot_blob_api", blob_api)

    with pytest.raises(client.LineFileDownloadTemporaryError):
        asyncio.run(client.download_file("message-id", 100))


def test_download_file_rejects_actual_oversized_content(monkeypatch):
    blob_api = SimpleNamespace(
        get_message_content=AsyncMock(return_value=bytearray(b"12345"))
    )
    monkeypatch.setattr(client, "line_bot_blob_api", blob_api)

    with pytest.raises(client.LineFileTooLargeError):
        asyncio.run(client.download_file("message-id", 4))
