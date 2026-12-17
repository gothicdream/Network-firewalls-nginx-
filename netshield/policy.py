import json
from dataclasses import dataclass
from pathlib import Path

from netshield.asn import rules_from_asn
from netshield.rule import Action, Rule


@dataclass(frozen=True)
class Policy:
    rules: list[Rule]
    default: Action = Action.DENY


def parse_action(value: object) -> Action:
    """Parse a string action ('allow' or 'deny') into an Action enum."""
    if not isinstance(value, str):
        raise ValueError("Action must be a string ('allow' or 'deny')")
    normalized = value.strip().lower()
    for member in Action:
        if member.value == normalized:
            return member
    raise ValueError(f"Unsupported action: {value!r}")


def load_policy(path: str | Path) -> Policy:
    """Load and validate a JSON policy file into ordered Rules and a default Action."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)

    if not isinstance(data, dict):
        raise ValueError("Policy file must contain a JSON object")

    default = parse_action(data.get("default", "deny"))

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("Policy 'rules' must be a list")

    rules: list[Rule] = []
    for index, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule at index {index} must be an object")

        if "action" not in entry:
            raise ValueError(f"Rule at index {index} is missing 'action'")
        action = parse_action(entry["action"])

        has_cidr = "cidr" in entry
        has_asn = "asn" in entry
        if has_cidr == has_asn:
            raise ValueError(
                f"Rule at index {index} must specify exactly one of 'cidr' or 'asn'"
            )

        if has_cidr:
            if not isinstance(entry["cidr"], str):
                raise ValueError(f"Rule at index {index} 'cidr' must be a string")
            rules.append(Rule(entry["cidr"], action))
        else:
            rules.extend(rules_from_asn(entry["asn"], action))

    return Policy(rules=rules, default=default)
