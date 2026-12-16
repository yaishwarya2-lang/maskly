from app.detectors.base import Finding
from app.policy import action_for


def redact(
    text: str, findings: list[Finding], policy: dict[str, str]
) -> tuple[str, dict[str, str]]:
    redact_findings = [f for f in findings if action_for(f.type, policy) == "redact"]

    vault: dict[str, str] = {}
    value_to_placeholder: dict[tuple[str, str], str] = {}
    type_counts: dict[str, int] = {}
    placeholder_by_span: dict[tuple[int, int], str] = {}

    for finding in sorted(redact_findings, key=lambda f: f.start):
        key = (finding.type, finding.text)
        placeholder = value_to_placeholder.get(key)
        if placeholder is None:
            type_counts[finding.type] = type_counts.get(finding.type, 0) + 1
            placeholder = f"<{finding.type}_{type_counts[finding.type]}>"
            value_to_placeholder[key] = placeholder
            vault[placeholder] = finding.text
        placeholder_by_span[(finding.start, finding.end)] = placeholder

    clean_text = text
    for finding in sorted(redact_findings, key=lambda f: f.start, reverse=True):
        placeholder = placeholder_by_span[(finding.start, finding.end)]
        clean_text = clean_text[: finding.start] + placeholder + clean_text[finding.end :]

    return clean_text, vault


def restore(text: str, vault: dict[str, str]) -> str:
    result = text
    for placeholder, original in vault.items():
        result = result.replace(placeholder, original)
    return result
