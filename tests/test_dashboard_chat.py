from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

DASHBOARD_APP_PATH = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"


class FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict:
        return self._payload


@pytest.fixture(autouse=True)
def temp_audit_db(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_DB", str(tmp_path / "audit.db"))


def _app() -> AppTest:
    at = AppTest.from_file(str(DASHBOARD_APP_PATH))
    # AppTest's default 3s run timeout is tight against a cold Streamlit/pandas
    # import plus this script's first execution (tabs, pills, etc.) on a fresh
    # process — each pytest invocation is its own process, so this is cold
    # every time, not just once per test session.
    at.run(timeout=20)
    return at


class TestChatSectionRenders:
    def test_script_runs_without_exception_and_shows_chat_input(self):
        at = _app()
        assert not at.exception
        assert len(at.chat_input) == 1

    def test_empty_db_shows_no_data_message(self):
        at = _app()
        assert any("No audit data yet" in info.value for info in at.info)

    def test_tabs_and_example_pills_render(self):
        at = _app()
        assert not at.exception
        tab_labels = [t.label for t in at.tabs]
        assert any("Chat" in label for label in tab_labels)
        assert any("dashboard" in label.lower() for label in tab_labels)
        # Example pills only show before the first message is sent.
        assert len(at.pills) == 1


class TestChatRoundTrip:
    def test_successful_reply_is_shown_in_chat(self, monkeypatch):
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *a, **k: FakeResponse(
                200, {"choices": [{"message": {"content": "hello back"}}]}
            ),
        )

        at = _app()
        at.chat_input[0].set_value("hi there").run()

        assert not at.exception
        markdown_values = [m.value for m in at.markdown]
        assert "hi there" in markdown_values
        assert "hello back" in markdown_values

    def test_blocked_reply_shows_warning_with_categories_only(self, monkeypatch):
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *a, **k: FakeResponse(
                400, {"error": {"type": "blocked", "categories": ["PAN"]}}
            ),
        )

        at = _app()
        at.chat_input[0].set_value("my PAN is ABCPE1234F").run()

        assert not at.exception
        warning_values = [w.value for w in at.warning]
        assert any("PAN" in value for value in warning_values)
        assert not any("ABCPE1234F" in value for value in warning_values)

    def test_connection_error_shows_error_without_crashing(self, monkeypatch):
        def raise_connect_error(*args, **kwargs):
            raise httpx.ConnectError("connection refused")

        monkeypatch.setattr(httpx, "post", raise_connect_error)

        at = _app()
        at.chat_input[0].set_value("hello").run()

        assert not at.exception
        assert len(at.error) >= 1

    def test_clear_chat_resets_the_conversation(self, monkeypatch):
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *a, **k: FakeResponse(
                200, {"choices": [{"message": {"content": "hello back"}}]}
            ),
        )

        at = _app()
        at.chat_input[0].set_value("hi there").run()
        assert "hi there" in [m.value for m in at.markdown]

        clear_button = next(b for b in at.sidebar.button if b.label == "Clear chat")
        clear_button.click().run()

        assert not at.exception
        assert "hi there" not in [m.value for m in at.markdown]
        assert len(at.chat_input) == 1
