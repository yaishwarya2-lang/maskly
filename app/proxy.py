import os
import secrets

import httpx

from app.detectors.base import Finding
from app.detectors.regex_detector import RegexDetector
from app.policy import action_for, overall_action

detector = RegexDetector()

# Deliberately vague about the exact placeholder shape: naming the literal
# format (e.g. "<EMAIL_1>") in a disclosed system prompt lets an upstream
# model — malicious, prompt-injected, or just obedient — emit a guessed
# token and have restore() blindly fill it in with a real secret it never
# legitimately saw. The per-request nonce in the real tokens (see
# _redact_conversation) is what actually makes guessing infeasible; this
# notice only needs to tell the model to leave such tokens alone.
PLACEHOLDER_NOTICE = (
    "Some values in the following messages have been replaced with opaque "
    "placeholder tokens wrapped in angle brackets. Keep every such token exactly "
    "as written in your response; do not alter, remove, or output a token of "
    "this shape that was not present in the input."
)


class BlockedError(Exception):
    def __init__(self, categories: list[str], findings: list[Finding] | None = None):
        self.categories = categories
        self.findings = findings or []
        super().__init__(f"blocked: {categories}")


def scan_messages(messages: list[dict]) -> list[list[Finding]]:
    return [detector.detect(m["content"]) for m in messages]


# Entity types checked for cross-message splitting. Deliberately excludes
# EMAIL (and PHONE_IN): EMAIL's domain/TLD match is open-ended
# ([A-Za-z]{2,} with no upper bound), so concatenating messages with no
# separator makes it "bleed" into whatever letters happen to start the next
# message, producing false positives on completely ordinary conversations
# (confirmed in testing — ordinary email-then-reply turns tripped this).
# The types below are fixed-width or keyword-anchored, so a concatenated
# match only happens when the pieces genuinely line up.
_CROSS_MESSAGE_TYPES = {
    "PAN",
    "AADHAAR",
    "CREDIT_CARD",
    "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "PRIVATE_KEY",
}


def find_cross_message_findings(
    messages: list[dict], findings_per_message: list[list[Finding]]
) -> list[Finding]:
    """Findings visible only when the conversation is read as one block of
    text — e.g. a sensitive value split across adjacent messages ("ABCPE"
    then "1234F") specifically to dodge per-message scanning.

    These can't be safely redacted in place (the value doesn't exist as a
    single span in any one message), so callers should treat their presence
    as block-worthy regardless of the entity type's own configured policy
    action: failing closed beats silently letting a detected value through.

    Checks two concatenations, not just one: every message in order (catches
    a split across consecutive messages in a single request, any role), and
    user messages only, in order (catches the same split across real
    conversation turns — a real chat always has an assistant reply between
    user turns, which breaks naive whole-conversation concatenation and let
    a user-authored split through undetected; confirmed with
    "ABCPE" / assistant reply / "1234F" slipping past the single
    whole-conversation check entirely). Still only a best-effort mitigation
    for splits with no gap between the pieces, not a complete defense
    against every way text could be split across turns — and the user-only
    check trades a small amount of extra false positives (two unrelated user
    turns whose boundary coincidentally looks like PII) for closing that gap,
    consistent with failing closed.
    """
    flat_findings = [f for fs in findings_per_message for f in fs]
    seen = {(f.type, f.text) for f in flat_findings}

    combined_texts = [
        "".join(m["content"] for m in messages),
        "".join(m["content"] for m in messages if m["role"] == "user"),
    ]

    results: list[Finding] = []
    found_pairs: set[tuple[str, str]] = set()
    for combined_text in combined_texts:
        for f in detector.detect(combined_text):
            key = (f.type, f.text)
            if f.type in _CROSS_MESSAGE_TYPES and key not in seen and key not in found_pairs:
                found_pairs.add(key)
                results.append(f)
    return results


def _redact_conversation(
    texts: list[str],
    findings_per_message: list[list[Finding]],
    policy: dict[str, str],
    nonce: str,
) -> tuple[list[str], dict[str, str]]:
    vault: dict[str, str] = {}
    value_to_placeholder: dict[tuple[str, str], str] = {}
    type_counts: dict[str, int] = {}
    clean_texts: list[str] = []

    for text, findings in zip(texts, findings_per_message):
        # Anything not explicitly "allow" gets redacted before it reaches the
        # upstream model — not just "redact". A finding can't be "block" here
        # (that raises before this function is ever called), so the only
        # other values are "redact" and any future/unrecognized action (e.g.
        # "warn"): defaulting those to pass through raw would silently leak
        # PII upstream the first time such an action is ever configured.
        redact_findings = [f for f in findings if action_for(f.type, policy) != "allow"]
        placeholder_by_span: dict[tuple[int, int], str] = {}

        for finding in sorted(redact_findings, key=lambda f: f.start):
            key = (finding.type, finding.text)
            placeholder = value_to_placeholder.get(key)
            if placeholder is None:
                type_counts[finding.type] = type_counts.get(finding.type, 0) + 1
                # Nonce makes the token unguessable: without it, a model told
                # (or prompt-injected into guessing) the naming convention
                # could emit "<EMAIL_1>" blind and have restore() fill in a
                # real secret it never actually round-tripped.
                placeholder = f"<{finding.type}_{nonce}_{type_counts[finding.type]}>"
                value_to_placeholder[key] = placeholder
                vault[placeholder] = finding.text
            placeholder_by_span[(finding.start, finding.end)] = placeholder

        clean_text = text
        for finding in sorted(redact_findings, key=lambda f: f.start, reverse=True):
            placeholder = placeholder_by_span[(finding.start, finding.end)]
            clean_text = clean_text[: finding.start] + placeholder + clean_text[finding.end :]
        clean_texts.append(clean_text)

    return clean_texts, vault


def build_upstream_messages(
    messages: list[dict], policy: dict[str, str]
) -> tuple[list[dict], dict[str, str], str, list[Finding]]:
    """Returns (upstream_messages, vault, action, findings_for_logging) on
    success. Raises BlockedError (carrying categories and findings, for
    logging) when the request is blocked, including when a value is split
    across message boundaries.
    """
    findings_per_message = scan_messages(messages)
    flat_findings = [f for fs in findings_per_message for f in fs]

    cross_message_findings = find_cross_message_findings(messages, findings_per_message)
    all_findings = flat_findings + cross_message_findings

    action = overall_action(flat_findings, policy)

    if action == "block" or cross_message_findings:
        categories = sorted(
            {f.type for f in flat_findings if action_for(f.type, policy) == "block"}
            | {f.type for f in cross_message_findings}
        )
        raise BlockedError(categories, all_findings)

    if action != "allow":
        texts = [m["content"] for m in messages]
        nonce = secrets.token_hex(4)
        clean_texts, vault = _redact_conversation(texts, findings_per_message, policy, nonce)
        upstream_messages = [{"role": "system", "content": PLACEHOLDER_NOTICE}]
        upstream_messages += [
            {**m, "content": clean_text} for m, clean_text in zip(messages, clean_texts)
        ]
        return upstream_messages, vault, action, all_findings

    return list(messages), {}, action, all_findings


class MockUpstream:
    async def chat(self, model: str, messages: list[dict]) -> str:
        last_user_content = ""
        for message in reversed(messages):
            if message["role"] == "user":
                last_user_content = message["content"]
                break
        return f"You said: {last_user_content}"


class RealUpstream:
    def __init__(self):
        self.provider = os.environ.get("PROVIDER", "openai")

    async def chat(self, model: str, messages: list[dict]) -> str:
        if self.provider == "anthropic":
            return await self._chat_anthropic(model, messages)
        return await self._chat_openai(model, messages)

    async def _chat_openai(self, model: str, messages: list[dict]) -> str:
        base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
        api_key = os.environ.get("OPENAI_API_KEY", "")
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"model": model, "messages": messages},
                timeout=60.0,
            )
            response.raise_for_status()
            data = response.json()
        return data["choices"][0]["message"]["content"]

    async def _chat_anthropic(self, model: str, messages: list[dict]) -> str:
        base_url = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        chat_messages = [m for m in messages if m["role"] != "system"]
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{base_url}/v1/messages",
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                },
                json={
                    "model": model,
                    "system": system,
                    "messages": chat_messages,
                    "max_tokens": 1024,
                },
                timeout=60.0,
            )
            response.raise_for_status()
            data = response.json()
        return "".join(block["text"] for block in data["content"] if block["type"] == "text")


def get_upstream():
    if os.environ.get("UPSTREAM", "mock") == "real":
        return RealUpstream()
    return MockUpstream()
