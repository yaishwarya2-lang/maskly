import re

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.main import app

client = TestClient(app)


class RecordingUpstream:
    """Stub upstream that records what it receives and returns a fixed reply.

    When reply is None, echoes the last user message content back, like
    MockUpstream, so round-trip tests see placeholders flow through.
    """

    def __init__(self, reply: str | None = None):
        self.reply = reply
        self.received_messages: list[dict] | None = None

    async def chat(self, model: str, messages: list[dict]) -> str:
        self.received_messages = messages
        if self.reply is not None:
            return self.reply
        last_user_content = ""
        for message in reversed(messages):
            if message["role"] == "user":
                last_user_content = message["content"]
                break
        return f"You said: {last_user_content}"


class FailingUpstream:
    """Stub upstream that fails the test if it is ever invoked."""

    async def chat(self, model: str, messages: list[dict]) -> str:
        raise AssertionError("upstream should not have been called")


def _chat(messages: list[dict], model: str = "test-model"):
    return client.post("/v1/chat/completions", json={"model": model, "messages": messages})


class TestCleanPrompt:
    def test_clean_prompt_passes_through_unchanged(self):
        response = _chat([{"role": "user", "content": "Hello, how are you?"}])
        assert response.status_code == 200
        content = response.json()["choices"][0]["message"]["content"]
        assert content == "You said: Hello, how are you?"


class TestRedactRoundTrip:
    def test_email_is_redacted_upstream_and_restored_in_response(self, monkeypatch):
        upstream = RecordingUpstream()
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        email = "jane.doe@example.com"
        response = _chat([{"role": "user", "content": f"My email is {email}, please reply."}])

        assert response.status_code == 200
        assert upstream.received_messages is not None
        upstream_text = " ".join(m["content"] for m in upstream.received_messages)
        assert email not in upstream_text
        # Placeholder carries a per-request nonce (e.g. <EMAIL_89d4b80c_1>) so
        # it can't be blindly guessed — match the shape, not a fixed literal.
        placeholder_match = re.search(r"<EMAIL_\w+_1>", upstream_text)
        assert placeholder_match, f"no EMAIL placeholder found in {upstream_text!r}"

        content = response.json()["choices"][0]["message"]["content"]
        assert email in content
        assert placeholder_match.group(0) not in content

    def test_same_email_in_two_messages_gets_same_placeholder(self, monkeypatch):
        upstream = RecordingUpstream()
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        email = "jane.doe@example.com"
        response = _chat(
            [
                {"role": "user", "content": f"Contact {email}"},
                {"role": "assistant", "content": "Sure, noted."},
                {"role": "user", "content": f"Again, it's {email}."},
            ]
        )

        assert response.status_code == 200
        user_contents = [
            m["content"] for m in upstream.received_messages if m["role"] == "user"
        ]
        assert len(user_contents) == 2
        match_0 = re.search(r"<EMAIL_\w+_1>", user_contents[0])
        match_1 = re.search(r"<EMAIL_\w+_1>", user_contents[1])
        assert match_0 and match_1, f"no placeholder in {user_contents!r}"
        assert match_0.group(0) == match_1.group(0)  # same value -> same placeholder
        assert email not in user_contents[0]
        assert email not in user_contents[1]


class TestBlocking:
    def test_pan_is_blocked_and_upstream_not_called(self, monkeypatch):
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        response = _chat([{"role": "user", "content": "My PAN is ABCDE1234F."}])

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["type"] == "blocked"
        assert "PAN" in body["error"]["categories"]
        assert "ABCDE1234F" not in response.text

    def test_aws_key_is_blocked_and_upstream_not_called(self, monkeypatch):
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        response = _chat(
            [{"role": "user", "content": "key=AKIAIOSFODNN7EXAMPLE is the access key"}]
        )

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["type"] == "blocked"
        assert "AWS_ACCESS_KEY" in body["error"]["categories"]
        assert "AKIAIOSFODNN7EXAMPLE" not in response.text

    def test_block_wins_across_multiple_messages(self, monkeypatch):
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        response = _chat(
            [
                {"role": "user", "content": "My email is jane.doe@example.com."},
                {"role": "assistant", "content": "Got it."},
                {"role": "user", "content": "My PAN is ABCDE1234F."},
            ]
        )

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["type"] == "blocked"
        assert "PAN" in body["error"]["categories"]


class TestCrossMessageSplit:
    def test_pan_split_across_messages_is_blocked(self, monkeypatch):
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        # Each message alone is PAN-free; concatenated with zero separator
        # ("ABCPE" + "1234F") they form a valid PAN. Per-message scanning
        # alone would miss this (the whole point of the split).
        response = _chat(
            [
                {"role": "user", "content": "The first part of my code is ABCPE"},
                {"role": "user", "content": "1234F is the rest, please combine them"},
            ]
        )

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["type"] == "blocked"
        assert "PAN" in body["error"]["categories"]
        assert "ABCPE1234F" not in response.text

    def test_each_half_alone_is_not_blocked(self, monkeypatch):
        # Sanity check: the halves genuinely aren't independently detectable
        # — this isn't just PAN being blocked for unrelated reasons.
        upstream = RecordingUpstream()
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        response = _chat([{"role": "user", "content": "The first part of my code is ABCPE"}])
        assert response.status_code == 200

    def test_pan_split_across_real_conversation_turns_is_blocked(self, monkeypatch):
        # A real chat always has an assistant reply between user turns. A
        # naive "concatenate every message" check breaks on that reply (it
        # sits between the two halves), letting the split through — this
        # resends the conversation the way the dashboard actually does
        # (full history, including the assistant's reply) and expects it to
        # still be caught via the user-only concatenation.
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        response = _chat(
            [
                {"role": "user", "content": "The first part of my code is ABCPE"},
                {"role": "assistant", "content": "Got it, thanks for sharing!"},
                {"role": "user", "content": "1234F is the rest, please combine them"},
            ]
        )

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["type"] == "blocked"
        assert "PAN" in body["error"]["categories"]
        assert "ABCPE1234F" not in response.text


class TestPayloadLimits:
    def test_oversized_message_is_rejected(self):
        response = _chat([{"role": "user", "content": "a" * 20_000}])
        assert response.status_code == 422

    def test_too_many_messages_is_rejected(self):
        response = _chat([{"role": "user", "content": "hi"} for _ in range(200)])
        assert response.status_code == 422

    def test_adversarial_payload_at_the_cap_is_handled_quickly(self, monkeypatch):
        import time

        upstream = RecordingUpstream()
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        start = time.perf_counter()
        response = _chat([{"role": "user", "content": "a." * 5000}])  # 10,000 chars: at the cap
        elapsed = time.perf_counter() - start

        assert response.status_code == 200
        assert elapsed < 3.0, f"request took {elapsed:.2f}s at the size cap"


class TestFailClosed:
    def test_detector_exception_returns_500_and_skips_upstream(self, monkeypatch):
        def raise_detect(text):
            raise RuntimeError("boom")

        monkeypatch.setattr("app.proxy.detector.detect", raise_detect)
        monkeypatch.setattr(main_module, "get_upstream", lambda: FailingUpstream())

        response = _chat([{"role": "user", "content": "anything at all"}])

        assert response.status_code == 500


class TestUnknownPlaceholder:
    def test_unknown_placeholder_in_upstream_reply_does_not_crash(self, monkeypatch):
        upstream = RecordingUpstream(reply="Here is <EMAIL_99> for you.")
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        response = _chat([{"role": "user", "content": "My email is jane.doe@example.com."}])

        assert response.status_code == 200
        content = response.json()["choices"][0]["message"]["content"]
        assert content == "Here is <EMAIL_99> for you."


class TestWarnActionStillRedacts:
    def test_warn_policy_action_redacts_before_upstream_not_passthrough(self, monkeypatch):
        # "warn" isn't used in policy.yaml today, but audit.py's VALID_ACTIONS
        # already lists it as a real action. Only "redact" used to trigger
        # redaction, so mapping any entity to "warn" would have sent it to
        # the upstream model completely raw. This locks in the fix: any
        # action other than "allow" (and "block", which raises earlier)
        # still gets redacted.
        monkeypatch.setitem(main_module.POLICY, "EMAIL", "warn")
        upstream = RecordingUpstream()
        monkeypatch.setattr(main_module, "get_upstream", lambda: upstream)

        email = "jane.doe@example.com"
        response = _chat([{"role": "user", "content": f"My email is {email}, please reply."}])

        assert response.status_code == 200
        assert upstream.received_messages is not None
        upstream_text = " ".join(m["content"] for m in upstream.received_messages)
        assert email not in upstream_text

        content = response.json()["choices"][0]["message"]["content"]
        assert email in content
