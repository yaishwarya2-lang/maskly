import re

from app.detectors.base import Finding
from app.detectors.validators import is_valid_pan, luhn_checksum, verhoeff_checksum

# Priority order for overlap resolution: earlier entries win over later ones.
_PRIORITY = [
    "PRIVATE_KEY",
    "AWS_ACCESS_KEY",
    "CREDIT_CARD",
    "AADHAAR",
    "PAN",
    "PHONE_IN",
    "EMAIL",
]
_PRIORITY_RANK = {name: rank for rank, name in enumerate(_PRIORITY)}

_PATTERNS = {
    "PRIVATE_KEY": re.compile(r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----"),
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "CREDIT_CARD": re.compile(
        r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"
        r"|(?<!\d)\d{4}[\s-]?\d{6}[\s-]?\d{5}(?!\d)"
    ),
    "AADHAAR": re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "PHONE_IN": re.compile(r"(?<!\d)(?:\+91[-\s]?)?[6-9]\d{4}[-\s]?\d{5}(?!\d)"),
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}


def _strip_separators(value: str) -> str:
    return value.replace(" ", "").replace("-", "")


def _is_valid(entity_type: str, matched_text: str) -> bool:
    if entity_type == "CREDIT_CARD":
        return luhn_checksum(matched_text)
    if entity_type == "AADHAAR":
        return verhoeff_checksum(matched_text)
    if entity_type == "PAN":
        return is_valid_pan(matched_text)
    return True


def merge_findings(findings: list[Finding]) -> list[Finding]:
    def sort_key(f: Finding) -> tuple[int, int, int]:
        return (_PRIORITY_RANK[f.type], -(f.end - f.start), f.start)

    ordered = sorted(findings, key=sort_key)
    accepted: list[Finding] = []

    for finding in ordered:
        if any(finding.start < a.end and a.start < finding.end for a in accepted):
            continue
        accepted.append(finding)

    return sorted(accepted, key=lambda f: f.start)


class RegexDetector:
    def detect(self, text: str) -> list[Finding]:
        findings: list[Finding] = []

        for entity_type in _PRIORITY:
            pattern = _PATTERNS[entity_type]
            for match in pattern.finditer(text):
                matched_text = match.group(0)
                if not _is_valid(entity_type, matched_text):
                    continue
                findings.append(
                    Finding(
                        type=entity_type,
                        start=match.start(),
                        end=match.end(),
                        score=1.0,
                        text=matched_text,
                    )
                )

        return merge_findings(findings)
