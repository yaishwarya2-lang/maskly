from pathlib import Path

import yaml

from app.detectors.base import Finding

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"

_ACTION_RANK = {"allow": 0, "warn": 1, "redact": 2, "block": 3}


def load_policy(path: Path | str = DEFAULT_POLICY_PATH) -> dict[str, str]:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("entities", {})


def action_for(entity_type: str, policy: dict[str, str]) -> str:
    return policy.get(entity_type, "block")


def overall_action(findings: list[Finding], policy: dict[str, str]) -> str:
    if not findings:
        return "allow"
    actions = (action_for(f.type, policy) for f in findings)
    return max(actions, key=lambda a: _ACTION_RANK[a])
