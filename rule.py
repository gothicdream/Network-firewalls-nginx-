from dataclasses import dataclass, field
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_address
from typing import Sequence

from network import parse_network


class Action(Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class Rule:
    cidr: str
    action: Action

    network: IPv4Network | IPv6Network = field(
        init=False,
        repr=False
    )

    def __post_init__(self) -> None:

        if not isinstance(self.action, Action):
            raise ValueError("Rule action must be an Action")

        object.__setattr__(
            self,
            "network",
            parse_network(self.cidr)
        )


@dataclass(frozen=True)
class Decision:
    action: Action
    matched_rule: Rule | None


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