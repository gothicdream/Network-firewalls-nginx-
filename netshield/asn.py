import json
import re
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import urlopen

from netshield.network import parse_network
from netshield.rule import Action, Rule

ENDPOINT = "https://stat.ripe.net/data/announced-prefixes/data.json"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class ASNLookupError(RuntimeError):
    """The routing data could not be retrieved or validated."""


def normalize_asn(asn: int | str) -> str:
    """Return an AS-prefixed decimal identifier."""
    if type(asn) is int:
        number = asn
    elif isinstance(asn, str):
        match = re.fullmatch(r"(?:AS)?([0-9]{1,10})", asn.strip().upper())
        if match is None:
            raise ValueError("Invalid ASN format")
        number = int(match.group(1))
    else:
        raise ValueError("ASN must be an integer or string")

    if not 1 <= number < 2**32 - 1:
        raise ValueError("ASN is outside the supported range")
    return f"AS{number}"


def parse_prefixes(payload: object, asn: int | str) -> list[str]:
    """Validate a RIPEstat response and return canonical unique prefixes."""
    expected = normalize_asn(asn)
    if (
        not isinstance(payload, dict)
        or payload.get("status") != "ok"
        or payload.get("status_code") != 200
    ):
        raise ASNLookupError("RIPEstat did not report success")

    data = payload.get("data")
    if not isinstance(data, dict):
        raise ASNLookupError("Missing response data")

    try:
        actual = normalize_asn(data.get("resource"))
    except ValueError as exc:
        raise ASNLookupError("Invalid response resource") from exc
    if actual != expected:
        raise ASNLookupError("Response resource does not match request")

    entries = data.get("prefixes")
    if not isinstance(entries, list) or not entries:
        raise ASNLookupError("No usable prefix list returned")

    seen: set[str] = set()
    prefixes: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("prefix"), str):
            raise ASNLookupError("Invalid prefix entry")
        try:
            network = parse_network(entry["prefix"])
        except ValueError as exc:
            raise ASNLookupError("Invalid announced network") from exc
        if network.prefixlen == 0:
            raise ASNLookupError("Default routes are not accepted")

        canonical = network.with_prefixlen
        if canonical not in seen:
            seen.add(canonical)
            prefixes.append(canonical)
    return prefixes


def fetch_prefixes(asn: int | str) -> list[str]:
    """Fetch routing observations from the fixed RIPEstat endpoint."""
    resource = normalize_asn(asn)
    url = f"{ENDPOINT}?{urlencode({'resource': resource})}"

    try:
        with urlopen(url, timeout=10) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except (URLError, OSError) as exc:
        raise ASNLookupError("RIPEstat request failed") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise ASNLookupError("RIPEstat response exceeds size limit")
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ASNLookupError("Invalid RIPEstat JSON") from exc

    return parse_prefixes(payload, resource)


def rules_from_asn(asn: int | str, action: Action) -> list[Rule]:
    """Build a reviewable policy; never deploy it automatically."""
    if not isinstance(action, Action):
        raise ValueError("Action must be an Action")
    return [Rule(prefix, action) for prefix in fetch_prefixes(asn)]
