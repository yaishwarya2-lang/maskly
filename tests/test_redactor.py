from app.detectors.base import Finding
from app.policy import overall_action
from app.redactor import redact, restore

POLICY = {
    "EMAIL": "redact",
    "PHONE_IN": "redact",
    "NOTE": "warn",
    "CREDIT_CARD": "block",
}


def _find(text: str, type_: str, value: str, start_from: int = 0) -> Finding:
    start = text.index(value, start_from)
    return Finding(type=type_, start=start, end=start + len(value), score=1.0, text=value)


class TestRedactPlaceholders:
    def test_two_distinct_emails_get_sequential_placeholders(self):
        text = "a@x.com and b@x.com"
        findings = [
            _find(text, "EMAIL", "a@x.com"),
            _find(text, "EMAIL", "b@x.com"),
        ]

        clean, vault = redact(text, findings, POLICY)

        assert clean == "<EMAIL_1> and <EMAIL_2>"
        assert vault == {"<EMAIL_1>": "a@x.com", "<EMAIL_2>": "b@x.com"}

    def test_repeated_value_reuses_same_placeholder(self):
        text = "a@x.com then a@x.com again"
        first = _find(text, "EMAIL", "a@x.com")
        second = _find(text, "EMAIL", "a@x.com", start_from=first.end)
        findings = [first, second]

        clean, vault = redact(text, findings, POLICY)

        assert clean == "<EMAIL_1> then <EMAIL_1> again"
        assert vault == {"<EMAIL_1>": "a@x.com"}


class TestRedactOnlyAppliesToRedactAction:
    def test_warn_findings_are_left_untouched(self):
        text = "note: a@x.com"
        findings = [
            _find(text, "NOTE", "note"),
            _find(text, "EMAIL", "a@x.com"),
        ]

        clean, vault = redact(text, findings, POLICY)

        assert clean == "note: <EMAIL_1>"
        assert "<EMAIL_1>" in vault
        assert "note" not in vault.values()


class TestBlockBeatsRedact:
    def test_block_finding_present_means_overall_block_not_redacted(self):
        text = "a@x.com and card 4000001234567899"
        findings = [
            _find(text, "EMAIL", "a@x.com"),
            _find(text, "CREDIT_CARD", "4000001234567899"),
        ]

        assert overall_action(findings, POLICY) == "block"

        # Even though EMAIL is a "redact" type, redact() itself still only
        # ever acts on redact-type findings; CREDIT_CARD is never masked.
        clean, vault = redact(text, findings, POLICY)
        assert "4000001234567899" in clean
        assert all(v != "4000001234567899" for v in vault.values())


class TestRestore:
    def test_round_trip(self):
        text = "Contact a@x.com or b@x.com, phone 9876543210"
        findings = [
            _find(text, "EMAIL", "a@x.com"),
            _find(text, "EMAIL", "b@x.com"),
            _find(text, "PHONE_IN", "9876543210"),
        ]

        clean, vault = redact(text, findings, POLICY)

        assert restore(clean, vault) == text

    def test_missing_placeholder_does_not_crash(self):
        text = "Contact a@x.com"
        findings = [_find(text, "EMAIL", "a@x.com")]

        clean, vault = redact(text, findings, POLICY)
        mangled = clean.replace("<EMAIL_1>", "[redacted]")

        result = restore(mangled, vault)

        assert result == "Contact [redacted]"


class TestOffsetsStayCorrect:
    def test_multiple_findings_with_different_length_placeholders(self):
        text = "Email a@x.com, phone 9876543210, email again b@longer-domain.com"
        findings = [
            _find(text, "EMAIL", "a@x.com"),
            _find(text, "PHONE_IN", "9876543210"),
            _find(text, "EMAIL", "b@longer-domain.com"),
        ]

        clean, vault = redact(text, findings, POLICY)

        assert clean == "Email <EMAIL_1>, phone <PHONE_IN_1>, email again <EMAIL_2>"
        assert vault == {
            "<EMAIL_1>": "a@x.com",
            "<PHONE_IN_1>": "9876543210",
            "<EMAIL_2>": "b@longer-domain.com",
        }
        assert restore(clean, vault) == text
