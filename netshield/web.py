import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from netshield.asn import ASNLookupError, normalize_asn, rules_from_asn
from netshield.generator import generate_acl
from netshield.policy import Policy, load_policy, parse_action
from netshield.rule import Action, Rule, evaluate, find_shadowed_rules

DEFAULT_APP_DIR = Path(__file__).resolve().parent.parent / "App"


def _serialize_rules(rules: list[Rule]) -> list[dict[str, str]]:
    return [{"cidr": rule.network.with_prefixlen, "action": rule.action.value} for rule in rules]


def _serialize_shadows(rules: list[Rule]) -> list[dict[str, Any]]:
    return [
        {
            "index": item.index,
            "cidr": item.rule.network.with_prefixlen,
            "action": item.rule.action.value,
            "shadowed_by_index": item.shadowed_by_index,
            "shadowed_by_cidr": item.shadowed_by.network.with_prefixlen,
            "shadowed_by_action": item.shadowed_by.action.value,
        }
        for item in find_shadowed_rules(rules)
    ]


def compile_policy_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate rules/default from JSON and return compiled ACL + shadow diagnostics."""
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    default = parse_action(payload.get("default", "deny"))
    raw_rules = payload.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("'rules' must be a list")

    rules: list[Rule] = []
    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule #{idx + 1} must be an object")
        cidr = entry.get("cidr")
        if not isinstance(cidr, str):
            raise ValueError(f"Rule #{idx + 1} must include a string 'cidr'")
        action = parse_action(entry.get("action"))
        rules.append(Rule(cidr.strip(), action))

    return {
        "default": default.value,
        "rules": _serialize_rules(rules),
        "shadows": _serialize_shadows(rules),
        "acl": generate_acl(rules, default=default),
    }


def evaluate_ip_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a client IP against a JSON rule list and return match details."""
    compiled = compile_policy_payload(payload)
    ip_str = payload.get("ip")
    if not isinstance(ip_str, str) or not ip_str.strip():
        raise ValueError("Provide a valid IPv4 or IPv6 address")

    default = parse_action(compiled["default"])
    rules = [Rule(item["cidr"], parse_action(item["action"])) for item in compiled["rules"]]
    decision = evaluate(ip_str.strip(), rules, default=default)

    matched_index: int | None = None
    if decision.matched_rule is not None:
        for idx, rule in enumerate(rules):
            if rule == decision.matched_rule:
                matched_index = idx
                break

    return {
        "ip": ip_str.strip(),
        "action": decision.action.value,
        "matched_index": matched_index,
        "matched_rule": (
            {
                "cidr": decision.matched_rule.network.with_prefixlen,
                "action": decision.matched_rule.action.value,
            }
            if decision.matched_rule is not None
            else None
        ),
    }


def fetch_asn_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Fetch RIPEstat prefixes for an ASN and return them as rule entries."""
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    asn_raw = payload.get("asn")
    if asn_raw is None:
        raise ValueError("Missing 'asn'")
    action = parse_action(payload.get("action", "allow"))
    normalized = normalize_asn(asn_raw)
    rules = rules_from_asn(normalized, action)
    return {"asn": normalized, "rules": _serialize_rules(rules)}


def make_handler(app_dir: Path, policy_path: Path | None) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to the given static app dir and policy file."""
    resolved_app_dir = app_dir.resolve()

    class NetShieldHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length <= 0 or length > 2 * 1024 * 1024:
                raise ValueError("Request body size out of bounds")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError("Invalid JSON payload") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON payload must be an object")
            return data

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/api/policy":
                try:
                    if policy_path is not None and policy_path.exists():
                        loaded = load_policy(policy_path)
                    else:
                        loaded = Policy(rules=[], default=Action.DENY)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "policy_file": str(policy_path) if policy_path else None,
                            "default": loaded.default.value,
                            "rules": _serialize_rules(loaded.rules),
                            "shadows": _serialize_shadows(loaded.rules),
                            "acl": generate_acl(loaded.rules, default=loaded.default),
                        },
                    )
                except (ValueError, OSError, ASNLookupError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            rel = "index.html" if path == "/" else path.lstrip("/")
            target = (resolved_app_dir / rel).resolve()
            if not target.is_relative_to(resolved_app_dir) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                return

            mime, _ = mimetypes.guess_type(str(target))
            content = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                payload = self._read_json()
                if path == "/api/compile":
                    self._send_json(HTTPStatus.OK, compile_policy_payload(payload))
                    return
                if path == "/api/eval":
                    self._send_json(HTTPStatus.OK, evaluate_ip_payload(payload))
                    return
                if path == "/api/asn":
                    self._send_json(HTTPStatus.OK, fetch_asn_payload(payload))
                    return
                if path == "/api/save":
                    if policy_path is None:
                        raise ValueError("No policy file configured for saving")
                    compiled = compile_policy_payload(payload)
                    policy_path.write_text(
                        json.dumps(
                            {"default": compiled["default"], "rules": compiled["rules"]},
                            indent=2,
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"saved": str(policy_path), **compiled},
                    )
                    return
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown API endpoint")
            except (ValueError, OSError, ASNLookupError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return NetShieldHandler


def serve_ui(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    policy_path: Path | None = None,
    app_dir: Path = DEFAULT_APP_DIR,
) -> None:
    """Start the NetShield web interface HTTP server."""
    handler = make_handler(app_dir, policy_path)
    server = ThreadingHTTPServer((host, port), handler)
    actual_port = server.server_address[1]
    print(f"NetShield UI running at http://{host}:{actual_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down NetShield UI.")
    finally:
        server.server_close()
