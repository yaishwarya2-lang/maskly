from app.detectors.base import Finding
from app.policy import action_for, load_policy, overall_action

POLICY = {
    "EMAIL": "redact",
    "PHONE_IN": "redact",
    "AADHAAR": "block",
    "PAN": "block",
    "CREDIT_CARD": "block",
    "AWS_ACCESS_KEY": "block",
    "PRIVATE_KEY": "block",
}


def _f(type_: str, start: int = 0, end: int = 5) -> Finding:
    return Finding(type=type_, start=start, end=end, score=1.0, text="x" * (end - start))


class TestActionFor:
    def test_known_entity_returns_configured_action(self):
        assert action_for("EMAIL", POLICY) == "redact"

    def test_unknown_entity_defaults_to_block(self):
        assert action_for("SSN", POLICY) == "block"


class TestOverallAction:
    def test_no_findings_is_allow(self):
        assert overall_action([], POLICY) == "allow"

    def test_block_beats_redact(self):
        findings = [_f("EMAIL", 0, 5), _f("CREDIT_CARD", 10, 26)]
        assert overall_action(findings, POLICY) == "block"

    def test_redact_beats_warn(self):
        policy = {**POLICY, "NOTE": "warn"}
        findings = [_f("NOTE", 0, 5), _f("EMAIL", 10, 20)]
        assert overall_action(findings, policy) == "redact"

    def test_warn_beats_allow(self):
        policy = {**POLICY, "NOTE": "warn", "SAFE": "allow"}
        findings = [_f("SAFE", 0, 5), _f("NOTE", 10, 15)]
        assert overall_action(findings, policy) == "warn"

    def test_single_allow_finding_is_allow(self):
        policy = {**POLICY, "SAFE": "allow"}
        assert overall_action([_f("SAFE")], policy) == "allow"

    def test_unknown_entity_type_forces_block_overall(self):
        findings = [_f("EMAIL", 0, 5), _f("MYSTERY_TYPE", 10, 15)]
        assert overall_action(findings, POLICY) == "block"


class TestLoadPolicy:
    def test_loads_entities_from_default_policy_file(self):
        policy = load_policy()
        assert policy["EMAIL"] == "redact"
        assert policy["PRIVATE_KEY"] == "block"
