from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_address

from netshield.network import parse_network


class Action(Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class Rule:
    cidr: str
    action: Action
    network: IPv4Network | IPv6Network = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.action, Action):
            raise ValueError("Rule action must be an Action")

        object.__setattr__(self, "network", parse_network(self.cidr))


@dataclass(frozen=True)
class Decision:
    action: Action
    matched_rule: Rule | None


@dataclass(frozen=True)
class ShadowedRule:
    index: int
    rule: Rule
    shadowed_by_index: int
    shadowed_by: Rule


def evaluate(
    client_ip: str,
    rules: Sequence[Rule],
    *,
    default: Action = Action.DENY,
) -> Decision:
    """Evaluate an ordered sequence of validated rules; first match wins."""
    if not isinstance(default, Action):
        raise ValueError("Default policy must be an Action")

    address = ip_address(client_ip)

    for rule in rules:
        if address in rule.network:
            return Decision(rule.action, rule)

    return Decision(default, None)


def find_shadowed_rules(rules: Sequence[Rule]) -> list[ShadowedRule]:
    """Return rules that are completely shadowed by an earlier rule."""
    shadowed: list[ShadowedRule] = []
    for idx, rule in enumerate(rules):
        for prev_idx in range(idx):
            prev = rules[prev_idx]
            if (
                prev.network.version == rule.network.version
                and prev.network.supernet_of(rule.network)
            ):
                shadowed.append(
                    ShadowedRule(
                        index=idx,
                        rule=rule,
                        shadowed_by_index=prev_idx,
                        shadowed_by=prev,
                    )
                )
                break
    return shadowed
