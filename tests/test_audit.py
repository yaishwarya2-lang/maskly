import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.audit import get_events, get_summary, log_event
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def temp_audit_db(tmp_path, monkeypatch):
    db_path = tmp_path / "audit.db"
    monkeypatch.setenv("AUDIT_DB", str(db_path))
    return db_path


def _chat(messages: list[dict], headers: dict | None = None, model: str = "test-model"):
    return client.post(
        "/v1/chat/completions",
        json={"model": model, "messages": messages},
        headers=headers or {},
    )


class TestLogEventIntegration:
    def test_email_request_logs_redact_with_correct_entity_counts(self):
        response = _chat([{"role": "user", "content": "My email is jane.doe@example.com."}])
        assert response.status_code == 200

        events = get_events(limit=10)
        assert len(events) == 1
        assert events[0]["action"] == "redact"
        assert json.loads(events[0]["entity_counts"]) == {"EMAIL": 1}

    def test_blocked_pan_request_logs_block_and_db_has_no_raw_pan(self, temp_audit_db):
        pan = "ABCPE1234F"
        response = _chat([{"role": "user", "content": f"My PAN is {pan}."}])
        assert response.status_code == 400

        events = get_events(limit=10)
        assert len(events) == 1
        assert events[0]["action"] == "block"

        raw_bytes = Path(temp_audit_db).read_bytes()
        assert pan.encode() not in raw_bytes

    def test_clean_request_logs_allow_with_empty_counts(self):
        response = _chat([{"role": "user", "content": "Hello, how are you?"}])
        assert response.status_code == 200

        events = get_events(limit=10)
        assert len(events) == 1
        assert events[0]["action"] == "allow"
        assert json.loads(events[0]["entity_counts"]) == {}

    def test_x_user_id_header_is_recorded(self):
        response = _chat(
            [{"role": "user", "content": "hi"}], headers={"X-User-Id": "alice"}
        )
        assert response.status_code == 200

        events = get_events(limit=10)
        assert events[0]["user"] == "alice"

    def test_missing_x_user_id_header_defaults_to_anonymous(self):
        response = _chat([{"role": "user", "content": "hi"}])
        assert response.status_code == 200

        events = get_events(limit=10)
        assert events[0]["user"] == "anonymous"

    def test_simulated_logging_failure_does_not_break_response(self, monkeypatch):
        def raise_log_event(**kwargs):
            raise RuntimeError("disk full")

        monkeypatch.setattr(main_module, "log_event", raise_log_event)

        response = _chat([{"role": "user", "content": "Hello there"}])
        assert response.status_code == 200
        content = response.json()["choices"][0]["message"]["content"]
        assert content == "You said: Hello there"

        pan_response = _chat([{"role": "user", "content": "My PAN is ABCPE1234F."}])
        assert pan_response.status_code == 400
        assert pan_response.json()["error"]["categories"] == ["PAN"]


class TestGetSummary:
    def test_get_summary_returns_correct_counts(self):
        log_event(
            user="u1", action="allow", http_status=200, entity_counts={}, latency_ms=10.0
        )
        log_event(
            user="u2",
            action="redact",
            http_status=200,
            entity_counts={"EMAIL": 2},
            latency_ms=20.0,
        )
        log_event(
            user="u3",
            action="redact",
            http_status=200,
            entity_counts={"EMAIL": 1, "PHONE_IN": 1},
            latency_ms=30.0,
        )
        log_event(
            user="u4", action="block", http_status=400, entity_counts={"PAN": 1}, latency_ms=5.0
        )

        summary = get_summary()

        assert summary["total"] == 4
        assert summary["by_action"] == {"allow": 1, "redact": 2, "block": 1}
        assert summary["entity_type_counts"] == {"EMAIL": 3, "PHONE_IN": 1, "PAN": 1}
        assert summary["avg_latency_ms"] == pytest.approx((10.0 + 20.0 + 30.0 + 5.0) / 4)


class TestAuditEndpoints:
    """The dashboard reads audit data through these endpoints rather than
    the SQLite file directly, since it may run on a different host than the
    proxy that writes audit.db (e.g. Streamlit Community Cloud)."""

    def test_summary_endpoint_reflects_logged_requests(self):
        _chat([{"role": "user", "content": "My email is jane.doe@example.com."}])
        _chat([{"role": "user", "content": "Hello there"}])

        response = client.get("/audit/summary")

        assert response.status_code == 200
        body = response.json()
        assert body["total"] == 2
        assert body["by_action"] == {"redact": 1, "allow": 1}

    def test_events_endpoint_reflects_logged_requests(self):
        _chat([{"role": "user", "content": "hi"}], headers={"X-User-Id": "alice"})

        response = client.get("/audit/events")

        assert response.status_code == 200
        events = response.json()
        assert len(events) == 1
        assert events[0]["user"] == "alice"
        assert events[0]["action"] == "allow"

    def test_events_endpoint_respects_limit(self):
        for _ in range(3):
            _chat([{"role": "user", "content": "hi"}])

        response = client.get("/audit/events", params={"limit": 2})

        assert response.status_code == 200
        assert len(response.json()) == 2
