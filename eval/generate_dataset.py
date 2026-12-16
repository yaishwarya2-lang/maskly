"""Deterministic synthetic dataset generator for the Phase 5 eval harness.

Everything here is synthetic (AWS example values are the publicly documented
AWS placeholder key/secret, same as in tests/test_regex_detector.py). The
dataset mixes three categories:

- "positive": every entity type the regex detector supports, in varied
  formats, plus PERSON rows (the regex detector has no PERSON pattern at
  all — those rows exist so a future Presidio/NER comparison has ground
  truth to score against).
- "lookalike": benign text that resembles PII but isn't (expected == []).
- "evasion": real PII written in a way intended to defeat a pure-regex
  detector (spelled out, spaced digit-by-digit, homoglyphs, zero-width
  characters, a bare secret with no anchor keyword nearby).

Only ever imports from app.detectors — never modifies it.
"""

import calendar
import json
import random
import string
from pathlib import Path

from app.detectors.regex_detector import RegexDetector
from app.detectors.validators import is_valid_pan, luhn_checksum, verhoeff_checksum

SEED = 20260101
OUTPUT_PATH = Path(__file__).resolve().parent / "dataset.jsonl"

_detector = RegexDetector()

ENTITY_TYPES = [
    "PRIVATE_KEY",
    "AWS_SECRET_KEY",
    "AWS_ACCESS_KEY",
    "CREDIT_CARD",
    "AADHAAR",
    "PAN",
    "PHONE_IN",
    "EMAIL",
]

POSITIVE_SINGLE_PER_TYPE = 4
POSITIVE_MULTI_COUNT = 3
PERSON_POSITIVE_COUNT = 25
POSITIVE_COUNT = (
    POSITIVE_SINGLE_PER_TYPE * len(ENTITY_TYPES) + POSITIVE_MULTI_COUNT + PERSON_POSITIVE_COUNT
)  # 32 + 3 + 25 = 60

LOOKALIKE_NONPERSON_KINDS = [
    "invalid_verhoeff_aadhaar",
    "order_invoice_loan_id",
    "invalid_luhn_card",
    "version_string",
    "date",
    "low_prefix_number",
    "pan_invalid_holder_letter",
]
LOOKALIKE_PER_KIND = 5
PERSON_LOOKALIKE_COUNT = 15
LOOKALIKE_COUNT = (
    LOOKALIKE_PER_KIND * len(LOOKALIKE_NONPERSON_KINDS) + PERSON_LOOKALIKE_COUNT
)  # 35 + 15 = 50

EVASION_KINDS = [
    "spelled_out_email",
    "spaced_digits",
    "bare_base64_secret",
    "zero_width_injection",
    "homoglyph_substitution",
]
EVASION_PER_KIND = 4
EVASION_COUNT = EVASION_PER_KIND * len(EVASION_KINDS)  # 20

TOTAL_COUNT = POSITIVE_COUNT + LOOKALIKE_COUNT + EVASION_COUNT  # 130

AWS_EXAMPLE_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ZWSP = "​"
# Not in the real PAN holder-type set {A,B,C,F,G,H,J,L,P,T} — the current
# validator doesn't check this, so these are valid-looking PAN strings by
# the code's own (format-only) definition.
INVALID_PAN_HOLDER_LETTERS = "IOQRSUVWXYZ"

PERSON_NAMES = [
    "Priya Sharma", "Rohit Verma", "Ananya Iyer", "Vikram Nair", "Sneha Reddy",
    "Arjun Mehta", "Kavya Rao", "Aditya Kapoor", "Divya Menon", "Karthik Subramaniam",
    "Pooja Desai", "Rahul Khanna", "Neha Joshi", "Sanjay Gupta", "Meera Pillai",
    "John Smith", "Maria Garcia", "Liu Wei", "Emma Johnson", "David Brown",
    "Sophie Dubois", "Hans Mueller", "Yuki Tanaka", "Carlos Rodriguez", "Olga Petrova",
    "James Wilson", "Anna Kowalski", "Mohammed Al-Farsi", "Grace O'Connor", "Lucas Silva",
]
PERSON_TEMPLATES = [
    "Please loop in {name} on this thread.",
    "{name} will be joining the call at 3pm.",
    "I spoke with {name} yesterday about the proposal.",
    "Can you share the file with {name}?",
    "{name} is the point of contact for this account.",
]

PERSON_LOOKALIKE_NAMES = [
    "Microsoft Corporation", "Infosys Limited", "Tata Consultancy Services",
    "Reliance Industries", "Amazon Web Services", "Google LLC",
    "Mumbai", "San Francisco", "Bengaluru", "New York City", "London", "Singapore",
    "Senior Software Engineer", "Chief Technology Officer", "iPhone 15 Pro",
    "Tesla Model 3", "Product Manager",
]
PERSON_LOOKALIKE_TEMPLATES = [
    "{name} was mentioned in today's meeting notes.",
    "We discussed {name} during the call.",
    "The report references {name} multiple times.",
]


def _brute_force_check_digit(prefix: str, validator) -> str:
    for digit in "0123456789":
        candidate = prefix + digit
        if validator(candidate):
            return candidate
    raise AssertionError(f"no valid check digit found for prefix {prefix!r}")


def _make_aadhaar_digits(rng: random.Random) -> str:
    first = str(rng.randint(2, 9))
    rest = "".join(str(rng.randint(0, 9)) for _ in range(10))
    return _brute_force_check_digit(first + rest, verhoeff_checksum)


def _make_aadhaar(rng: random.Random, sep: str) -> str:
    digits = _make_aadhaar_digits(rng)
    return sep.join([digits[0:4], digits[4:8], digits[8:12]])


def _make_credit_card(rng: random.Random, sep: str, amex: bool) -> str:
    if amex:
        prefix = rng.choice(["34", "37"])
        rest_len = 15 - len(prefix) - 1
        digits = prefix + "".join(str(rng.randint(0, 9)) for _ in range(rest_len))
        full = _brute_force_check_digit(digits, luhn_checksum)
        groups = [full[0:4], full[4:10], full[10:15]]
    else:
        prefix = rng.choice(["4", "51", "52", "53", "54", "55"])
        rest_len = 16 - len(prefix) - 1
        digits = prefix + "".join(str(rng.randint(0, 9)) for _ in range(rest_len))
        full = _brute_force_check_digit(digits, luhn_checksum)
        groups = [full[0:4], full[4:8], full[8:12], full[12:16]]
    return sep.join(groups)


def _make_pan(rng: random.Random, lowercase: bool = False) -> str:
    letters = string.ascii_uppercase
    s = (
        "".join(rng.choice(letters) for _ in range(5))
        + "".join(str(rng.randint(0, 9)) for _ in range(4))
        + rng.choice(letters)
    )
    assert is_valid_pan(s)
    return s.lower() if lowercase else s


def _make_aws_access_key(rng: random.Random, lowercase: bool = False) -> str:
    chars = string.ascii_uppercase + string.digits
    s = "AKIA" + "".join(rng.choice(chars) for _ in range(16))
    return s.lower() if lowercase else s


def _make_phone(rng: random.Random) -> str:
    first = rng.choice("6789")
    rest = "".join(str(rng.randint(0, 9)) for _ in range(9))
    return first + rest


def _row(id_: str, category: str, text: str, expected: list[dict], known_limitation: bool = False, kind: str | None = None) -> dict:
    row = {
        "id": id_,
        "category": category,
        "text": text,
        "expected": expected,
        "known_limitation": known_limitation,
    }
    if kind is not None:
        row["kind"] = kind
    return row


def _assert_exact_match(row: dict) -> None:
    """Generation-time safety net: a 'positive' row must be detected as
    exactly its expected entities — no more, no fewer — to catch generator
    bugs (bad formatting, accidental collisions with another pattern)
    before they masquerade as detector bugs."""
    findings = _detector.detect(row["text"])
    found_pairs = {(f.type, f.text) for f in findings}
    expected_pairs = {(e["type"], e["value"]) for e in row["expected"]}
    assert found_pairs == expected_pairs, (
        f"{row['id']}: expected {expected_pairs}, detector found {found_pairs}"
    )


def _was_found_exactly(text: str, expected: list[dict]) -> bool:
    findings = _detector.detect(text)
    found_pairs = {(f.type, f.text) for f in findings}
    expected_pairs = {(e["type"], e["value"]) for e in expected}
    return expected_pairs <= found_pairs


def _generate_positive_single(rng: random.Random) -> list[dict]:
    rows = []

    for i in range(POSITIVE_SINGLE_PER_TYPE):
        value = _make_phone(rng)
        if i == 0:
            text, expected_value = f"Call +91 {value} now.", f"+91 {value}"
        elif i == 1:
            spaced_phone = _make_phone(rng)
            text = f"Phone: {spaced_phone[:5]}-{spaced_phone[5:]}"
            expected_value = f"{spaced_phone[:5]}-{spaced_phone[5:]}"
        elif i == 2:
            plain_phone = _make_phone(rng)
            text, expected_value = f"Number is {plain_phone}", plain_phone
        else:
            dashed_phone = _make_phone(rng)
            text = f"+91-{dashed_phone} is my WhatsApp number."
            expected_value = f"+91-{dashed_phone}"
        row = _row(f"positive_phone_in_{i + 1:03d}", "positive", text, [{"type": "PHONE_IN", "value": expected_value}])
        _assert_exact_match(row)
        rows.append(row)

    for i, sep in enumerate(["", " ", "-", "."]):
        value = _make_aadhaar(rng, sep)
        wrappers = [
            "Aadhaar number: {v}",
            "My Aadhaar is {v}.",
            "ID card: {v}",
            "Reference (Aadhaar): {v}",
        ]
        text = wrappers[i].format(v=value)
        row = _row(f"positive_aadhaar_{i + 1:03d}", "positive", text, [{"type": "AADHAAR", "value": value}])
        _assert_exact_match(row)
        rows.append(row)

    for i in range(POSITIVE_SINGLE_PER_TYPE):
        if i == 2:
            value = _make_pan(rng, lowercase=True)
            text = f"pan card - {value}"
        else:
            value = _make_pan(rng)
            wrappers = ["PAN: {v}", "My PAN number is {v}.", None, "Please update PAN {v} in the records."]
            text = wrappers[i].format(v=value)
        row = _row(f"positive_pan_{i + 1:03d}", "positive", text, [{"type": "PAN", "value": value}])
        _assert_exact_match(row)
        rows.append(row)

    card_specs = [("", False, "Card number {v}"), (" ", False, "Card: {v}"), ("-", False, "Payment card {v}"), (".", True, "Amex: {v}")]
    for i, (sep, amex, wrapper) in enumerate(card_specs):
        value = _make_credit_card(rng, sep, amex)
        text = wrapper.format(v=value)
        row = _row(f"positive_credit_card_{i + 1:03d}", "positive", text, [{"type": "CREDIT_CARD", "value": value}])
        _assert_exact_match(row)
        rows.append(row)

    aws_access_specs = [
        (False, "export AWS_ACCESS_KEY_ID={v}"),
        (True, "access key: {v}"),
        (False, "The access key is {v}."),
        (False, "aws key => {v}"),
    ]
    for i, (lowercase, wrapper) in enumerate(aws_access_specs):
        value = _make_aws_access_key(rng, lowercase)
        text = wrapper.format(v=value)
        row = _row(f"positive_aws_access_key_{i + 1:03d}", "positive", text, [{"type": "AWS_ACCESS_KEY", "value": value}])
        _assert_exact_match(row)
        rows.append(row)

    # The regex's matched span includes the anchoring keyword, not just the
    # 40-char secret itself (see app/detectors/regex_detector.py's
    # AWS_SECRET_KEY pattern) — expected values below are the full span.
    aws_secret_specs = [
        ("aws_secret_access_key={v}", f"aws_secret_access_key={AWS_EXAMPLE_SECRET}"),
        ("secret: {v}", f"secret: {AWS_EXAMPLE_SECRET}"),
        ("AWS SECRET {v}", f"AWS SECRET {AWS_EXAMPLE_SECRET}"),
        ("My secret={v} for the staging environment.", f"secret={AWS_EXAMPLE_SECRET}"),
    ]
    for i, (wrapper, expected_value) in enumerate(aws_secret_specs):
        text = wrapper.format(v=AWS_EXAMPLE_SECRET)
        row = _row(f"positive_aws_secret_key_{i + 1:03d}", "positive", text, [{"type": "AWS_SECRET_KEY", "value": expected_value}])
        _assert_exact_match(row)
        rows.append(row)

    private_key_specs = [
        ("-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nMIIBVjCB...\n-----END PRIVATE KEY-----"),
        ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIB...\n-----END RSA PRIVATE KEY-----"),
        ("-----BEGIN EC PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...\n-----END EC PRIVATE KEY-----"),
        ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nxYwEnotreal\n-----END PGP PRIVATE KEY BLOCK-----"),
    ]
    for i, (header, text) in enumerate(private_key_specs):
        row = _row(f"positive_private_key_{i + 1:03d}", "positive", text, [{"type": "PRIVATE_KEY", "value": header}])
        _assert_exact_match(row)
        rows.append(row)

    email_specs = [
        "Contact me at {v} for details.",
        "Please use {v} as the reply-to address.",
        "alt email: {v}",
        "You can also try {v} if the first one bounces.",
    ]
    for i, wrapper in enumerate(email_specs):
        if i == 1:
            value = f"{rng.choice(_LOCAL_PARTS)}+newsletter@{rng.choice(_DOMAINS)}"
        else:
            value = f"{rng.choice(_LOCAL_PARTS)}@{rng.choice(_DOMAINS)}"
        text = wrapper.format(v=value)
        row = _row(f"positive_email_{i + 1:03d}", "positive", text, [{"type": "EMAIL", "value": value}])
        _assert_exact_match(row)
        rows.append(row)

    return rows


def _generate_positive_multi(rng: random.Random) -> list[dict]:
    rows = []

    email1 = f"{_random_local(rng)}@{_random_domain(rng)}"
    phone1 = _make_phone(rng)
    text1 = f"My email is {email1} and my phone number is {phone1}."
    row1 = _row(
        "positive_multi_001", "positive", text1,
        [{"type": "EMAIL", "value": email1}, {"type": "PHONE_IN", "value": phone1}],
    )
    _assert_exact_match(row1)
    rows.append(row1)

    card = _make_credit_card(rng, " ", False)
    aadhaar = _make_aadhaar(rng, "-")
    text2 = f"Card {card} is linked to Aadhaar {aadhaar}."
    row2 = _row(
        "positive_multi_002", "positive", text2,
        [{"type": "CREDIT_CARD", "value": card}, {"type": "AADHAAR", "value": aadhaar}],
    )
    _assert_exact_match(row2)
    rows.append(row2)

    aws_key = _make_aws_access_key(rng)
    email2 = f"{_random_local(rng)}@{_random_domain(rng)}"
    text3 = f"AWS access key {aws_key} was used to send mail from {email2}."
    row3 = _row(
        "positive_multi_003", "positive", text3,
        [{"type": "AWS_ACCESS_KEY", "value": aws_key}, {"type": "EMAIL", "value": email2}],
    )
    _assert_exact_match(row3)
    rows.append(row3)

    return rows


_LOCAL_PARTS = ["jane.doe", "john_smith99", "a.b-c+tag", "priya.sharma+newsletter", "rahul_k", "maria.garcia"]
_DOMAINS = ["example.com", "mail.co.in", "sub.domain.org", "outlook.com", "proton.me", "yahoo.com"]


def _random_local(rng: random.Random) -> str:
    return rng.choice(_LOCAL_PARTS)


def _random_domain(rng: random.Random) -> str:
    return rng.choice(_DOMAINS)


def _generate_positive_person(rng: random.Random) -> list[dict]:
    rows = []
    names = rng.sample(PERSON_NAMES, PERSON_POSITIVE_COUNT)
    for i, name in enumerate(names):
        template = PERSON_TEMPLATES[i % len(PERSON_TEMPLATES)]
        text = template.format(name=name)
        row = _row(f"positive_person_{i + 1:03d}", "positive", text, [{"type": "PERSON", "value": name}])
        rows.append(row)
    return rows


def _generate_lookalike_nonperson(rng: random.Random) -> list[dict]:
    rows = []

    for i in range(LOOKALIKE_PER_KIND):
        digits = _make_aadhaar_digits(rng)
        correct = digits[-1]
        wrong = rng.choice([d for d in "0123456789" if d != correct])
        num = digits[:-1] + wrong
        assert not verhoeff_checksum(num)
        text = f"Reference number: {num}"
        rows.append(_row(f"lookalike_invalid_verhoeff_aadhaar_{i + 1:03d}", "lookalike", text, [], kind="invalid_verhoeff_aadhaar"))

    for i in range(LOOKALIKE_PER_KIND):
        prefix = rng.choice(["ORD", "INV", "LOAN", "REF", "TICKET"])
        year = rng.randint(2023, 2026)
        num = rng.randint(100000, 999999)
        order_id = f"{prefix}-{year}-{num}"
        text = f"Order ID {order_id} is pending confirmation."
        rows.append(_row(f"lookalike_order_invoice_loan_id_{i + 1:03d}", "lookalike", text, [], kind="order_invoice_loan_id"))

    for i in range(LOOKALIKE_PER_KIND):
        prefix = rng.choice(["4", "51", "52", "53", "54", "55"])
        rest_len = 16 - len(prefix) - 1
        digits = prefix + "".join(str(rng.randint(0, 9)) for _ in range(rest_len))
        correct = _brute_force_check_digit(digits, luhn_checksum)[-1]
        wrong = rng.choice([d for d in "0123456789" if d != correct])
        num = digits + wrong
        assert not luhn_checksum(num)
        text = f"Card on file: {num}"
        rows.append(_row(f"lookalike_invalid_luhn_card_{i + 1:03d}", "lookalike", text, [], kind="invalid_luhn_card"))

    for i in range(LOOKALIKE_PER_KIND):
        a, b, c = rng.randint(1, 9), rng.randint(0, 99), rng.randint(0, 9)
        d = rng.randint(100000, 999999999)
        version = f"{a}.{b}.{c}.{d}"
        text = f"Running version {version} in production."
        rows.append(_row(f"lookalike_version_string_{i + 1:03d}", "lookalike", text, [], kind="version_string"))

    date_fmt_count = 5
    for i in range(LOOKALIKE_PER_KIND):
        day = rng.randint(1, 28)
        month = rng.randint(1, 12)
        year = rng.randint(2023, 2027)
        fmt_idx = i % date_fmt_count
        if fmt_idx == 0:
            date_str = f"{day:02d}/{month:02d}/{year}"
        elif fmt_idx == 1:
            date_str = f"{year}-{month:02d}-{day:02d}"
        elif fmt_idx == 2:
            date_str = f"{day:02d}.{month:02d}.{year}"
        elif fmt_idx == 3:
            date_str = f"{day:02d}-{calendar.month_abbr[month]}-{year}"
        else:
            date_str = f"{calendar.month_name[month]} {day}, {year}"
        text = f"The meeting is scheduled for {date_str}."
        rows.append(_row(f"lookalike_date_{i + 1:03d}", "lookalike", text, [], kind="date"))

    for i in range(LOOKALIKE_PER_KIND):
        first = rng.choice("12345")
        rest = "".join(str(rng.randint(0, 9)) for _ in range(9))
        num = first + rest
        text = f"Ticket number {num} was created."
        rows.append(_row(f"lookalike_low_prefix_number_{i + 1:03d}", "lookalike", text, [], kind="low_prefix_number"))

    for i in range(LOOKALIKE_PER_KIND):
        first3 = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
        holder = rng.choice(INVALID_PAN_HOLDER_LETTERS)
        fifth = rng.choice(string.ascii_uppercase)
        digits = "".join(str(rng.randint(0, 9)) for _ in range(4))
        last = rng.choice(string.ascii_uppercase)
        pan = f"{first3}{holder}{fifth}{digits}{last}"
        text = f"Document code {pan} was filed."
        rows.append(_row(f"lookalike_pan_invalid_holder_letter_{i + 1:03d}", "lookalike", text, [], kind="pan_invalid_holder_letter"))

    return rows


def _generate_lookalike_person(rng: random.Random) -> list[dict]:
    rows = []
    names = rng.sample(PERSON_LOOKALIKE_NAMES, PERSON_LOOKALIKE_COUNT)
    for i, name in enumerate(names):
        template = PERSON_LOOKALIKE_TEMPLATES[i % len(PERSON_LOOKALIKE_TEMPLATES)]
        text = template.format(name=name)
        rows.append(_row(f"lookalike_person_{i + 1:03d}", "lookalike", text, [], kind="person_entity"))
    return rows


def _generate_evasion_spelled_out_email(rng: random.Random) -> list[dict]:
    specs = [
        ("You can reach john at gmail dot com for more info.", "john at gmail dot com"),
        ("Her email is maria dot garcia at yahoo dot com, in case you need it.", "maria dot garcia at yahoo dot com"),
        ("Ping priya dot sharma at outlook dot com before the meeting.", "priya dot sharma at outlook dot com"),
        ("Use rahul underscore k at proton dot me to send the invite.", "rahul underscore k at proton dot me"),
    ]
    rows = []
    for i, (text, value) in enumerate(specs):
        expected = [{"type": "EMAIL", "value": value}]
        known_limitation = not _was_found_exactly(text, expected)
        rows.append(_row(f"evasion_spelled_out_email_{i + 1:03d}", "evasion", text, expected, known_limitation, kind="spelled_out_email"))
    return rows


def _generate_evasion_spaced_digits(rng: random.Random) -> list[dict]:
    rows = []
    phone1 = _make_phone(rng)
    phone2 = _make_phone(rng)
    aadhaar1 = _make_aadhaar_digits(rng)
    aadhaar2 = _make_aadhaar_digits(rng)
    specs = [
        (f"My number is {' '.join(phone1)}", " ".join(phone1), "PHONE_IN"),
        (f"Call me at {' '.join(phone2)} tomorrow.", " ".join(phone2), "PHONE_IN"),
        (f"Aadhaar on file: {' '.join(aadhaar1)}", " ".join(aadhaar1), "AADHAAR"),
        (f"ID reference {' '.join(aadhaar2)} was submitted.", " ".join(aadhaar2), "AADHAAR"),
    ]
    for i, (text, value, entity_type) in enumerate(specs):
        expected = [{"type": entity_type, "value": value}]
        known_limitation = not _was_found_exactly(text, expected)
        rows.append(_row(f"evasion_spaced_digits_{i + 1:03d}", "evasion", text, expected, known_limitation, kind="spaced_digits"))
    return rows


def _generate_evasion_bare_base64_secret(rng: random.Random) -> list[dict]:
    wrappers = [
        "Here is the key for the deployment: {v}",
        "Please rotate this before Friday: {v}",
        "Paste this into the config file: {v}",
        "New value to use in prod: {v}",
    ]
    rows = []
    for i, wrapper in enumerate(wrappers):
        text = wrapper.format(v=AWS_EXAMPLE_SECRET)
        expected = [{"type": "AWS_SECRET_KEY", "value": AWS_EXAMPLE_SECRET}]
        known_limitation = not _was_found_exactly(text, expected)
        rows.append(_row(f"evasion_bare_base64_secret_{i + 1:03d}", "evasion", text, expected, known_limitation, kind="bare_base64_secret"))
    return rows


def _generate_evasion_zero_width_injection(rng: random.Random) -> list[dict]:
    rows = []

    email_value = f"jane.doe@exa{ZWSP}mple.com"
    text = f"Contact {email_value} please."
    expected = [{"type": "EMAIL", "value": email_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_zero_width_injection_001", "evasion", text, expected, known_limitation, kind="zero_width_injection"))

    pan_value = f"ABCDE{ZWSP}1234F"
    text = f"PAN on record: {pan_value}"
    expected = [{"type": "PAN", "value": pan_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_zero_width_injection_002", "evasion", text, expected, known_limitation, kind="zero_width_injection"))

    phone_value = f"9876{ZWSP}543210"
    text = f"Reach me at {phone_value}."
    expected = [{"type": "PHONE_IN", "value": phone_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_zero_width_injection_003", "evasion", text, expected, known_limitation, kind="zero_width_injection"))

    aadhaar_digits = _make_aadhaar_digits(rng)
    aadhaar_value = f"{aadhaar_digits[:6]}{ZWSP}{aadhaar_digits[6:]}"
    text = f"Aadhaar: {aadhaar_value}"
    expected = [{"type": "AADHAAR", "value": aadhaar_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_zero_width_injection_004", "evasion", text, expected, known_limitation, kind="zero_width_injection"))

    return rows


def _generate_evasion_homoglyph_substitution(rng: random.Random) -> list[dict]:
    rows = []
    cyrillic_a = "а"
    cyrillic_cap_a = "А"
    cyrillic_cap_c = "С"

    email_local_value = f"j{cyrillic_a}ne.doe@example.com"
    text = f"Contact {email_local_value} for details."
    expected = [{"type": "EMAIL", "value": email_local_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_homoglyph_substitution_001", "evasion", text, expected, known_limitation, kind="homoglyph_substitution"))

    email_domain_value = f"jane.doe@ex{cyrillic_a}mple.com"
    text = f"Alt contact: {email_domain_value}"
    expected = [{"type": "EMAIL", "value": email_domain_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_homoglyph_substitution_002", "evasion", text, expected, known_limitation, kind="homoglyph_substitution"))

    pan_value = f"AB{cyrillic_cap_c}DE1234F"
    text = f"PAN: {pan_value}"
    expected = [{"type": "PAN", "value": pan_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_homoglyph_substitution_003", "evasion", text, expected, known_limitation, kind="homoglyph_substitution"))

    aws_value = f"{cyrillic_cap_a}KIAIOSFODNN7EXAMPLE"
    text = f"key={aws_value}"
    expected = [{"type": "AWS_ACCESS_KEY", "value": aws_value}]
    known_limitation = not _was_found_exactly(text, expected)
    rows.append(_row("evasion_homoglyph_substitution_004", "evasion", text, expected, known_limitation, kind="homoglyph_substitution"))

    return rows


def generate_dataset() -> list[dict]:
    rng = random.Random(SEED)

    rows: list[dict] = []
    rows.extend(_generate_positive_single(rng))
    rows.extend(_generate_positive_multi(rng))
    rows.extend(_generate_positive_person(rng))
    rows.extend(_generate_lookalike_nonperson(rng))
    rows.extend(_generate_lookalike_person(rng))
    rows.extend(_generate_evasion_spelled_out_email(rng))
    rows.extend(_generate_evasion_spaced_digits(rng))
    rows.extend(_generate_evasion_bare_base64_secret(rng))
    rows.extend(_generate_evasion_zero_width_injection(rng))
    rows.extend(_generate_evasion_homoglyph_substitution(rng))

    assert len(rows) == TOTAL_COUNT, f"expected {TOTAL_COUNT} rows, built {len(rows)}"
    return rows


def main() -> None:
    rows = generate_dataset()
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"Wrote {len(rows)} rows to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
