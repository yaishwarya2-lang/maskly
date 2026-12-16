import os

import httpx

from app.detectors.base import Finding
from app.detectors.regex_detector import RegexDetector
from app.policy import action_for, overall_action

detector = RegexDetector()

PLACEHOLDER_NOTICE = (
    "Some values in the following messages have been replaced with placeholders "
    "like <EMAIL_1> or <PHONE_IN_1>. Keep every placeholder exactly as written in "
    "your response; do not alter, remove, or attempt to guess the original value."
)


class BlockedError(Exception):
    def __init__(self, categories: list[str]):
        self.categories = categories
        super().__init__(f"blocked: {categories}")


def scan_messages(messages: list[dict]) -> list[list[Finding]]:
    return [detector.detect(m["content"]) for m in messages]


def _redact_conversation(
    texts: list[str],
    findings_per_message: list[list[Finding]],
    policy: dict[str, str],
) -> tuple[list[str], dict[str, str]]:
    vault: dict[str, str] = {}
    value_to_placeholder: dict[tuple[str, str], str] = {}
    type_counts: dict[str, int] = {}
    clean_texts: list[str] = []

    for text, findings in zip(texts, findings_per_message):
        redact_findings = [f for f in findings if action_for(f.type, policy) == "redact"]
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
        clean_texts.append(clean_text)

    return clean_texts, vault


def build_upstream_messages(
    messages: list[dict], policy: dict[str, str]
) -> tuple[list[dict], dict[str, str]]:
    findings_per_message = scan_messages(messages)
    flat_findings = [f for fs in findings_per_message for f in fs]
    action = overall_action(flat_findings, policy)

    if action == "block":
        categories = sorted(
            {f.type for f in flat_findings if action_for(f.type, policy) == "block"}
        )
        raise BlockedError(categories)

    if action == "redact":
        texts = [m["content"] for m in messages]
        clean_texts, vault = _redact_conversation(texts, findings_per_message, policy)
        upstream_messages = [{"role": "system", "content": PLACEHOLDER_NOTICE}]
        upstream_messages += [
            {**m, "content": clean_text} for m, clean_text in zip(messages, clean_texts)
        ]
        return upstream_messages, vault

    return list(messages), {}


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
