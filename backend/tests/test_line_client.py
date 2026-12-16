import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from backend.app.line_bot import client


def test_line_client_initializes_and_closes_shared_instances(monkeypatch):
    monkeypatch.setenv("LINE_CHANNEL_SECRET", "test-secret")
    monkeypatch.setenv("LINE_CHANNEL_ACCESS_TOKEN", "test-token")

    parser = object()
    api_client = SimpleNamespace(close=AsyncMock())
    messaging_api = object()
    parser_factory = MagicMock(return_value=parser)
    configuration_factory = MagicMock()
    api_client_factory = MagicMock(return_value=api_client)
    messaging_api_factory = MagicMock(return_value=messaging_api)
    monkeypatch.setattr(client, "WebhookParser", parser_factory)
    monkeypatch.setattr(client, "Configuration", configuration_factory)
    monkeypatch.setattr(client, "AsyncApiClient", api_client_factory)
    monkeypatch.setattr(client, "AsyncMessagingApi", messaging_api_factory)

    async def exercise_lifecycle():
        await client.initialize_line_client()
        assert client.parser is parser
        assert client.async_api_client is api_client
        assert client.line_bot_api is messaging_api
        await client.shutdown_line_client()

    asyncio.run(exercise_lifecycle())

    parser_factory.assert_called_once_with("test-secret")
    configuration_factory.assert_called_once_with(access_token="test-token")
    api_client_factory.assert_called_once_with(configuration_factory.return_value)
    messaging_api_factory.assert_called_once_with(api_client)
    api_client.close.assert_awaited_once()
    assert client.parser is None
    assert client.async_api_client is None
    assert client.line_bot_api is None
