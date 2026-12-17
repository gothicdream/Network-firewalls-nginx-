import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from netshield.asn import ASNLookupError, fetch_prefixes, normalize_asn, rules_from_asn
from netshield.generator import generate_acl
from netshield.policy import Policy, load_policy, parse_action
from netshield.rule import Action, Rule, evaluate, find_shadowed_rules
from netshield.web import serve_ui


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netshield",
        description="NetShield NGINX firewall policy engine and ACL generator.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # generate
    gen_parser = subparsers.add_parser(
        "generate",
        help="Generate an NGINX HTTP ACL fragment from a policy file and/or ASNs.",
    )
    gen_parser.add_argument(
        "-p", "--policy", type=Path, help="Path to a JSON policy file."
    )
    gen_parser.add_argument(
        "--asn",
        action="append",
        default=[],
        help="ASN to include (can be specified multiple times).",
    )
    gen_parser.add_argument(
        "--asn-action",
        default="allow",
        choices=["allow", "deny"],
        help="Action for --asn rules (default: allow).",
    )
    gen_parser.add_argument(
        "--default",
        dest="default_action",
        choices=["allow", "deny"],
        help="Override default policy action.",
    )
    gen_parser.add_argument(
        "-o", "--output", type=Path, help="Write ACL output to this file instead of stdout."
    )
    gen_parser.add_argument(
        "--check-shadows",
        action="store_true",
        help="Warn on stderr if any rule is shadowed by an earlier rule.",
    )

    # eval
    eval_parser = subparsers.add_parser(
        "eval",
        help="Evaluate a client IP against a policy file and/or ASNs.",
    )
    eval_parser.add_argument("ip", help="Client IPv4 or IPv6 address to test.")
    eval_parser.add_argument(
        "-p", "--policy", type=Path, help="Path to a JSON policy file."
    )
    eval_parser.add_argument(
        "--asn",
        action="append",
        default=[],
        help="ASN to include (can be specified multiple times).",
    )
    eval_parser.add_argument(
        "--asn-action",
        default="allow",
        choices=["allow", "deny"],
        help="Action for --asn rules (default: allow).",
    )
    eval_parser.add_argument(
        "--default",
        dest="default_action",
        choices=["allow", "deny"],
        help="Override default policy action.",
    )
    eval_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output decision as JSON.",
    )

    # asn
    asn_parser = subparsers.add_parser(
        "asn",
        help="Fetch announced prefixes for an ASN from RIPEstat.",
    )
    asn_parser.add_argument("asn", help="ASN to query (e.g. AS64496 or 64496).")
    asn_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output prefixes as JSON.",
    )

    # ui
    ui_parser = subparsers.add_parser(
        "ui",
        help="Launch the interactive NetShield web interface.",
    )
    ui_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1).",
    )
    ui_parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Bind port (default: 8080).",
    )
    ui_parser.add_argument(
        "-p",
        "--policy",
        type=Path,
        default=Path("policy.example.json"),
        help="Policy JSON file to load/save (default: policy.example.json).",
    )

    return parser


def _resolve_policy(
    policy_path: Path | None,
    asns: list[str],
    asn_action_str: str,
    default_override: str | None,
) -> Policy:
    if policy_path is None and not asns:
        raise ValueError("Specify at least --policy or --asn")

    rules: list[Rule] = []
    default = Action.DENY

    if policy_path is not None:
        loaded = load_policy(policy_path)
        rules.extend(loaded.rules)
        default = loaded.default

    asn_action = parse_action(asn_action_str)
    for asn_value in asns:
        rules.extend(rules_from_asn(asn_value, asn_action))

    if default_override is not None:
        default = parse_action(default_override)

    return Policy(rules=rules, default=default)


def _cmd_generate(args: argparse.Namespace) -> int:
    policy = _resolve_policy(
        args.policy, args.asn, args.asn_action, args.default_action
    )

    if args.check_shadows:
        for item in find_shadowed_rules(policy.rules):
            print(
                f"WARNING: rule #{item.index + 1} ({item.rule.action.value} {item.rule.cidr}) "
                f"is shadowed by rule #{item.shadowed_by_index + 1} "
                f"({item.shadowed_by.action.value} {item.shadowed_by.cidr})",
                file=sys.stderr,
            )

    acl_text = generate_acl(policy.rules, default=policy.default)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(acl_text, encoding="utf-8")
    else:
        sys.stdout.write(acl_text)
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    policy = _resolve_policy(
        args.policy, args.asn, args.asn_action, args.default_action
    )
    decision = evaluate(args.ip, policy.rules, default=policy.default)

    if args.as_json:
        payload = {
            "ip": args.ip,
            "action": decision.action.value,
            "matched_rule": (
                {
                    "cidr": decision.matched_rule.cidr,
                    "action": decision.matched_rule.action.value,
                }
                if decision.matched_rule is not None
                else None
            ),
        }
        print(json.dumps(payload))
    else:
        reason = (
            f"matched {decision.matched_rule.action.value} {decision.matched_rule.cidr}"
            if decision.matched_rule is not None
            else "default policy"
        )
        print(f"{args.ip}: {decision.action.value.upper()} ({reason})")

    return 0 if decision.action is Action.ALLOW else 1


def _cmd_asn(args: argparse.Namespace) -> int:
    normalized = normalize_asn(args.asn)
    prefixes = fetch_prefixes(normalized)
    if args.as_json:
        print(json.dumps({"asn": normalized, "prefixes": prefixes}))
    else:
        for prefix in prefixes:
            print(prefix)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            return _cmd_generate(args)
        if args.command == "eval":
            return _cmd_eval(args)
        if args.command == "asn":
            return _cmd_asn(args)
        if args.command == "ui":
            serve_ui(host=args.host, port=args.port, policy_path=args.policy)
            return 0
    except (ValueError, OSError, ASNLookupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 2
