from app.detectors.base import Finding
from app.detectors.regex_detector import RegexDetector, merge_findings


def _f(type_: str, start: int, end: int, score: float = 1.0) -> Finding:
    return Finding(type=type_, start=start, end=end, score=score, text="x" * (end - start))


class TestMergeFindingsUnit:
    def test_higher_priority_type_wins_on_overlap(self):
        # PRIVATE_KEY outranks AWS_ACCESS_KEY.
        private_key = _f("PRIVATE_KEY", 0, 20)
        aws_key = _f("AWS_ACCESS_KEY", 10, 25)

        result = merge_findings([aws_key, private_key])

        assert len(result) == 1
        assert result[0].type == "PRIVATE_KEY"

    def test_credit_card_outranks_aadhaar_on_overlap(self):
        credit_card = _f("CREDIT_CARD", 0, 16)
        aadhaar = _f("AADHAAR", 0, 12)

        result = merge_findings([aadhaar, credit_card])

        assert len(result) == 1
        assert result[0].type == "CREDIT_CARD"

    def test_same_type_overlap_keeps_longer_span(self):
        short = _f("EMAIL", 5, 15, score=1.0)
        long = _f("EMAIL", 0, 20, score=1.0)

        result = merge_findings([short, long])

        assert len(result) == 1
        assert result[0] == long

    def test_non_overlapping_findings_both_kept(self):
        first = _f("EMAIL", 0, 10)
        second = _f("PHONE_IN", 20, 30)

        result = merge_findings([first, second])

        assert len(result) == 2
        assert {f.type for f in result} == {"EMAIL", "PHONE_IN"}


class TestMergeFindingsIntegration:
    def test_detector_resolves_real_overlap_in_favour_of_credit_card(self):
        # The first 12 digits of this card number happen to also form a
        # Verhoeff-valid Aadhaar-shaped sequence, producing a genuine overlap
        # between the CREDIT_CARD and AADHAAR regex candidates.
        detector = RegexDetector()
        text = "Card: 3400 0012 3456 7897"

        findings = detector.detect(text)
        types = [f.type for f in findings]

        assert "CREDIT_CARD" in types
        assert "AADHAAR" not in types
