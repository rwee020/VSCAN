from pathlib import Path

from backend.app.line_bot.messages import (
    SCAN_COMMAND,
    get_reply,
)


def test_collect_script_is_loaded_by_project_root(tmp_path, monkeypatch):
    project_root = Path(__file__).resolve().parents[2]
    script_path = project_root / "scripts" / "windows" / "collect_software.ps1"

    monkeypatch.chdir(tmp_path)

    assert script_path.exists()
    assert SCAN_COMMAND == script_path.read_text(encoding="utf-8-sig").strip()


def test_scan_reply_returns_instructions_and_complete_command():
    messages = get_reply("取得掃描指令")

    assert len(messages) == 2
    assert "vscan_software_v3.json" in messages[0].text
    assert messages[1].text == SCAN_COMMAND.strip()
    assert len(messages[1].text) <= 5000
