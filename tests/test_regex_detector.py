import time

import pytest

from app.detectors.regex_detector import RegexDetector

detector = RegexDetector()


def types_found(text: str) -> set[str]:
    return {f.type for f in detector.detect(text)}


# Each entry: (entity_type, [3 positive texts], [3 benign look-alike texts])
CASES = [
    (
        "EMAIL",
        [
            "Contact me at jane.doe@example.com for details.",
            "alt email: john_smith99@mail.co.in",
            "reach out: a.b-c+tag@sub.domain.org",
        ],
        [
            "user@invalid",
            "not-an-email-at-all",
            "user_at_example_dot_com",
        ],
    ),
    (
        "PHONE_IN",
        [
            "Call +91 9876543210 now.",
            "Phone: 98765-43210",
            "Number is 9123456789",
        ],
        [
            "Random code 834729105638",
            "Order ID ORD-2024-004829",
            "Version 4.17.2.1039485726",
        ],
    ),
    (
        "AADHAAR",
        [
            "Aadhaar: 234567890124",
            "ID 3456 7890 1238",
            "Card no 4567-8901-2341",
            "Dotted 3456.7890.1238",
        ],
        [
            "Random code 834729105638",
            "Order ID ORD-2024-004829",
            "Version 4.17.2.1039485726",
        ],
    ),
    (
        "PAN",
        [
            "PAN: ABCDE1234F",
            "second PQRSX5678L",
            "third ZXCVB9999M",
            "lowercase abcde1234f",
        ],
        [
            "ABCDE12345",
            "ABCDE 1234 F",
            "PAN-2024-004829",
        ],
    ),
    (
        "CREDIT_CARD",
        [
            "Card number 4000001234567899",
            "Card: 5100-0012-3456-7895",
            "Card: 3400 0012 3456 7897",
            "Dotted: 4000.0012.3456.7899",
        ],
        [
            "Not a card 4000001234567890",
            "Order ID ORD-2024-004829",
            "Version 4.17.2.1039485726",
        ],
    ),
    (
        "AWS_ACCESS_KEY",
        [
            "key=AKIAIOSFODNN7EXAMPLE",
            "key=AKIAZZZZZZZZZZZZZZZZ",
            "key=AKIA1234567890ABCDEF",
            "key=akiaiosfodnn7example",
        ],
        [
            "key=AKIA1234",
            "key=BKIA1234567890ABCDEF",
            "key=AKIA_TEST_KEY_PLACEHOLDER",
        ],
    ),
    (
        "AWS_SECRET_KEY",
        [
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "secret: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AWS SECRET wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ],
        [
            "no secrets shared here",
            "secret=too-short",
            "this project has a secret ingredient and a fun history",
        ],
    ),
    (
        "PRIVATE_KEY",
        [
            "-----BEGIN PRIVATE KEY-----\nMIIBVjCB...\n-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIB...\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...\n-----END EC PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nxYwEnotreal\n-----END PGP PRIVATE KEY BLOCK-----",
        ],
        [
            "-----BEGIN CERTIFICATE-----\nMIIDXT...\n-----END CERTIFICATE-----",
            "-----BEGIN PUBLIC KEY-----\nMIGfMA0...\n-----END PUBLIC KEY-----",
            "This document discusses private key management best practices.",
        ],
    ),
]


@pytest.mark.parametrize(
    "entity_type,positives,_",
    CASES,
    ids=[c[0] for c in CASES],
)
def test_positive_cases_are_detected(entity_type, positives, _):
    for text in positives:
        found = types_found(text)
        assert entity_type in found, f"expected {entity_type} in {text!r}, got {found}"


@pytest.mark.parametrize(
    "entity_type,_,benign",
    CASES,
    ids=[c[0] for c in CASES],
)
def test_benign_lookalikes_are_not_detected(entity_type, _, benign):
    for text in benign:
        found = types_found(text)
        assert entity_type not in found, f"did not expect {entity_type} in {text!r}, got {found}"


def test_email_pattern_stays_fast_at_the_max_message_size():
    # The possessive local-part quantifier alone does not make EMAIL matching
    # linear — re.finditer still retries the pattern at every position, so
    # worst-case cost is still O(n^2) (confirmed: 112s for a 200KB payload
    # even after the possessive fix). The real fix is capping message size
    # at the API layer (see app/main.py's max_length); this test locks in
    # that the regex itself stays fast at and below that cap.
    adversarial_text = "a." * 5_000  # 10,000 chars: the API's per-message cap
    start = time.perf_counter()
    detector.detect(adversarial_text)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"EMAIL detection took {elapsed:.2f}s at the size cap"
