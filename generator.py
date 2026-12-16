from collections.abc import Sequence

from rule import Action, Rule


def generate_acl(
    rules: Sequence[Rule],
    *,
    default: Action = Action.DENY,
) -> str:
    """Render an ordered policy as an NGINX HTTP ACL fragment."""

    if not isinstance(default, Action):
        raise ValueError("Default policy must be an Action")

    if not isinstance(rules, Sequence) or isinstance(
        rules, (str, bytes, bytearray)
    ):
        raise TypeError("Rules must be an ordered sequence")

    lines = []

    for rule in rules:

        if not isinstance(rule, Rule):
            raise TypeError("Each entry must be a Rule")

        lines.append(
            f"{rule.action.value} {rule.network.with_prefixlen};"
        )

    lines.append(f"{default.value} all;")

    return "\n".join(lines) + "\n"