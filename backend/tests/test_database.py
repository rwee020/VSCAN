from backend.app import database


def test_connect_db_uses_environment_settings_and_timeout(monkeypatch):
    settings = {
        "DB_NAME": "test_db",
        "DB_USER": "test_user",
        "DB_PASSWORD": "test_password",
        "DB_HOST": "test_host",
        "DB_PORT": "5432",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)

    connect_args = {}
    connection = object()

    def connect(**kwargs):
        connect_args.update(kwargs)
        return connection

    monkeypatch.setattr(database.psycopg, "connect", connect)

    assert database.connect_db() is connection
    assert connect_args == {
        "dbname": "test_db",
        "user": "test_user",
        "password": "test_password",
        "host": "test_host",
        "port": "5432",
        "connect_timeout": 5,
    }
