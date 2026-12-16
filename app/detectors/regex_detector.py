import re

from app.detectors.base import Finding
from app.detectors.validators import is_valid_pan, luhn_checksum, verhoeff_checksum

# Priority order for overlap resolution: earlier entries win over later ones.
_PRIORITY = [
    "PRIVATE_KEY",
    "AWS_SECRET_KEY",
    "AWS_ACCESS_KEY",
    "CREDIT_CARD",
    "AADHAAR",
    "PAN",
    "PHONE_IN",
    "EMAIL",
]
_PRIORITY_RANK = {name: rank for rank, name in enumerate(_PRIORITY)}

# Separators accepted between digit groups (AADHAAR, CREDIT_CARD): space,
# hyphen or dot — matches how people actually type these in practice.
_SEP = r"[\s.-]"

_PATTERNS = {
    # Allows an OpenSSL-style prefix (RSA/EC/...) and/or a PGP-style
    # trailing "BLOCK" (-----BEGIN PGP PRIVATE KEY BLOCK-----).
    "PRIVATE_KEY": re.compile(r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY(?: BLOCK)?-----"),
    # Real AWS secret access keys are unlabeled 40-char base64-ish strings,
    # which would be far too noisy to flag on their own — anchor on a nearby
    # "secret" keyword to keep false positives down.
    "AWS_SECRET_KEY": re.compile(
        r"(?:aws[\s_-]?secret(?:[\s_-]?access[\s_-]?key)?|secret)"
        r"[\s:=]+[\"']?[A-Za-z0-9/+=]{40}[\"']?",
        re.IGNORECASE,
    ),
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b", re.IGNORECASE),
    "CREDIT_CARD": re.compile(
        rf"(?<!\d)\d{{4}}{_SEP}?\d{{4}}{_SEP}?\d{{4}}{_SEP}?\d{{4}}(?!\d)"
        rf"|(?<!\d)\d{{4}}{_SEP}?\d{{6}}{_SEP}?\d{{5}}(?!\d)"
    ),
    "AADHAAR": re.compile(rf"(?<!\d)\d{{4}}{_SEP}?\d{{4}}{_SEP}?\d{{4}}(?!\d)"),
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE),
    "PHONE_IN": re.compile(r"(?<!\d)(?:\+91[-\s]?)?[6-9]\d{4}[-\s]?\d{5}(?!\d)"),
    # The local part before "@" is a possessive match (Python 3.11+ syntax):
    # for input with no "@" anywhere nearby, a plain greedy "+" here forces
    # the engine to backtrack character-by-character at every scan position,
    # which is O(n^2) on a long run of allowed characters (confirmed: froze
    # the server for 5+ minutes on a 400KB adversarial payload). The local
    # part never legitimately needs to backtrack — "@" isn't in its character
    # class, so a maximal greedy match already stops right before any "@" —
    # so making it possessive is free for correctness and closes the DoS.
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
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
