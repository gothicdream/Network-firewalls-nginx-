# NetShield — Detailed Architecture, Use Cases & Code Documentation

## 1. What Does This Firewall Do?

**NetShield** is an **application-layer network access control (ACL) policy engine, simulator, and NGINX configuration generator**.

Rather than intercepting raw packets in the kernel (like `iptables` or `nftables`), NetShield acts as the **control plane** for **NGINX's HTTP access module** (`ngx_http_access_module`):

1. **Validates** IPv4 and IPv6 CIDR network ranges strictly (rejecting host bits, missing prefixes, or scoped IPv6 zones).
2. **Evaluates** ordered firewall rules using **first-match-wins** semantics (matching NGINX's exact runtime behavior) with a **default-deny** security posture.
3. **Detects shadowed rules** where a broader earlier rule makes a later, more specific rule unreachable.
4. **Fetches ASN routing prefixes** from the RIPEstat BGP routing database (`stat.ripe.net`) with strict response, size, and default-route (`0.0.0.0/0`, `::/0`) safety checks.
5. **Compiles** validated policies into deterministic NGINX `allow` / `deny` configuration fragments (e.g. `acl.conf`).
6. **Deploys safely** via Bash and PowerShell scripts that diff changes, back up existing configs, validate syntax with `nginx -t`, **roll back automatically** on failure, and reload NGINX with zero downtime.

---

## 2. Real-World Use Cases

| Use Case | How NetShield Helps |
|---|---|
| **Admin / Internal API Allowlisting** | Restrict `/admin`, `/metrics`, or staging environments to corporate VPN/office IPs and IPv6 blocks, denying everyone else (`deny all;`). |
| **ASN-Based Allow/Block Lists** | Allowlist a trusted CDN/cloud provider (e.g. Cloudflare, Fastly) or block a noisy/abusive network by its Autonomous System Number (`AS13335`, `AS64496`) without manually tracking hundreds of CIDR prefixes. |
| **Pre-Deployment Policy Simulation** | Use `netshield eval <ip>` in CI/CD or locally to verify whether a specific client IP is allowed or denied *and see which exact rule matched* before pushing to production. |
| **Rule Auditing & Shadow Detection** | Catch misconfigurations such as placing `deny 192.0.2.0/24` before `allow 192.0.2.25/32`, which would silently lock out `192.0.2.25`. |
| **Safe Automated NGINX Rollouts** | Run `deploy_acl.sh` (Linux) or `deploy_acl.ps1` (Windows) from cron or CI/CD to update ACLs only when changed, test with `nginx -t`, and roll back if anything is invalid. |

---

## 3. System Architecture & Data Flow

```text
  policy.example.json ──┐
                        ├──► netshield/policy.py ──► netshield/rule.py (Rule, evaluate, shadow check)
  RIPEstat API (ASN) ───┴──► netshield/asn.py    ──┘         │
                                                             ▼
                                                  netshield/generator.py ──► acl.conf
                                                             │
                                                             ▼
                                           scripts/deploy_acl.{sh,ps1}
                                           (diff -> backup -> nginx -t -> reload / rollback)
```

---

## 4. Block-by-Block Code Documentation

### 4.1 `netshield/network.py` — IP & CIDR Validation

- **`parse_network(cidr: str) -> IPv4Network | IPv6Network`**
  - **Prefix check (`if "/" not in cidr`):** Rejects bare IPs like `"192.168.1.1"` so every rule must explicitly state its subnet mask (e.g., `/32` for a single host).
  - **Scoped IPv6 check (`if "%" in cidr`):** Rejects link-local zone IDs (e.g., `fe80::1%eth0/64`), which NGINX ACLs do not accept.
  - **Strict parsing (`ip_network(cidr, strict=True)`):** Rejects networks with host bits set (e.g., `192.168.1.25/24` fails; `192.168.1.0/24` succeeds), preventing ambiguous rules.

- **`matches_network(client_ip: str, cidr: str) -> bool`**
  - Parses `client_ip` with `ip_address()` and `cidr` with `parse_network()`.
  - **IP version guard (`address.version != network.version`):** Returns `False` immediately when comparing IPv4 against IPv6 (e.g., `2001:db8::1` vs `0.0.0.0/0`).
  - Returns `address in network`.

---

### 4.2 `netshield/rule.py` — Firewall Rule Engine

- **`Action` (Enum)**
  - Defines the only two valid firewall actions: `Action.ALLOW = "allow"` and `Action.DENY = "deny"`. Prevents typos like `"alow"` or `"accept"`.

- **`Rule` (`@dataclass(frozen=True)`)**
  - Immutable representation of a single firewall rule (`cidr: str`, `action: Action`, and derived `network: IPv4Network | IPv6Network`).
  - **`__post_init__()`:** Validates that `action` is an `Action` enum member, parses `cidr` once via `parse_network()`, and stores the compiled network object in `self.network` using `object.__setattr__()` (required because the dataclass is frozen). Pre-parsing avoids re-parsing CIDRs on every IP evaluation.

- **`Decision` (`@dataclass(frozen=True)`)**
  - Holds the evaluation outcome: `action: Action` and `matched_rule: Rule | None` (`None` means no rule matched and the default policy applied).

- **`ShadowedRule` (`@dataclass(frozen=True)`)**
  - Records a shadowed rule's index and object along with the earlier rule (`shadowed_by_index`, `shadowed_by`) that completely covers it.

- **`evaluate(client_ip: str, rules: Sequence[Rule], *, default: Action = Action.DENY) -> Decision`**
  - Validates `default` is an `Action` first (even if `rules` is empty or a rule would match).
  - Parses `client_ip` once with `ip_address()`.
  - Iterates through `rules` in order; the **first rule** whose `network` contains `address` wins and returns `Decision(rule.action, rule)`.
  - If no rule matches, returns `Decision(default, None)`.

- **`find_shadowed_rules(rules: Sequence[Rule]) -> list[ShadowedRule]`**
  - Compares each rule against all earlier rules (`prev_idx < idx`).
  - If an earlier rule has the same IP version and `prev.network.supernet_of(rule.network)` is true, the later rule can never be reached and is recorded in the returned list.

---

### 4.3 `netshield/generator.py` — NGINX ACL Renderer

- **`generate_acl(rules: Sequence[Rule], *, default: Action = Action.DENY) -> str`**
  - **Input validation:** Verifies `default` is an `Action`, `rules` is an ordered `Sequence` (explicitly rejecting `str`, `bytes`, `bytearray` which are technically `Sequence`s in Python), and every item is a `Rule` instance.
  - **Rendering loop:** Formats each rule in order as `<allow|deny> <canonical_cidr>;` using `rule.network.with_prefixlen` (canonicalizes IPv6 like `2001:0DB8::/32` → `2001:db8::/32`).
  - **Catch-all footer:** Appends `deny all;` (or `allow all;`) at the end and terminates with `\n` so the output is deterministic and valid for NGINX `http`/`server`/`location` blocks.

---

### 4.4 `netshield/asn.py` — RIPEstat ASN Prefix Lookup

- **`ENDPOINT` & `MAX_RESPONSE_BYTES`**
  - Pins lookups to `https://stat.ripe.net/data/announced-prefixes/data.json` and caps responses at **8 MiB** to prevent memory exhaustion from oversized/malicious payloads.

- **`normalize_asn(asn: int | str) -> str`**
  - Rejects `bool` (`type(asn) is int` check, since `bool` subclasses `int` in Python), validates `AS` prefix + digits (`1..10` digits), and enforces the valid 32-bit ASN range `1 <= number < 2^32 - 1`. Returns `"AS<number>"`.

- **`parse_prefixes(payload: object, asn: int | str) -> list[str]`**
  - Verifies the RIPEstat JSON envelope (`status == "ok"`, `status_code == 200`, `data` is a dict).
  - Verifies `data["resource"]` normalizes to the *same* ASN that was requested (prevents response/cache mix-ups).
  - Iterates over `data["prefixes"]`: validates every prefix with `parse_network()`, **rejects default routes (`prefixlen == 0`)** so a bad feed can never accidentally allow/deny `0.0.0.0/0` or `::/0`, and deduplicates using canonical `with_prefixlen` while preserving order.

- **`fetch_prefixes(asn: int | str) -> list[str]`**
  - Calls `urlopen(url, timeout=10)` and reads `MAX_RESPONSE_BYTES + 1` bytes to detect oversized responses before `json.loads()`, wrapping network/JSON errors in `ASNLookupError`.

- **`rules_from_asn(asn: int | str, action: Action) -> list[Rule]`**
  - Validates `action` *before* making any network request, then maps each fetched prefix into a `Rule(prefix, action)`.

---

### 4.5 `netshield/policy.py` — JSON Policy Loader

- **`Policy` (`@dataclass(frozen=True)`)**
  - Container holding `rules: list[Rule]` and `default: Action`.

- **`parse_action(value: object) -> Action`**
  - Case-insensitive parser converting `"allow"` / `"deny"` strings to `Action` enum members.

- **`load_policy(path: str | Path) -> Policy`**
  - Reads and parses a JSON file.
  - Validates the root is a JSON object, parses `"default"` (defaults to `"deny"` if omitted), and iterates over `"rules"`.
  - Each rule entry must have `"action"` and **exactly one** of `"cidr"` (creates a single `Rule`) or `"asn"` (expands via `rules_from_asn()`).

---

### 4.6 `netshield/cli.py` & `netshield/__main__.py` — Command-Line Interface

- **`_build_parser()`**
  - Defines three subcommands:
    - `generate`: Accepts `-p/--policy`, repeatable `--asn`, `--asn-action`, `--default`, `-o/--output`, and `--check-shadows`.
    - `eval`: Accepts positional `ip`, `-p/--policy`, `--asn`, `--asn-action`, `--default`, and `--json`.
    - `asn`: Accepts positional `asn` and `--json`.

- **`_resolve_policy(...)`**
  - Combines rules from `--policy` (if provided) and any `--asn` flags in order, then applies `--default` override if specified.

- **`_cmd_generate`, `_cmd_eval`, `_cmd_asn`**
  - `_cmd_generate`: Runs shadow detection if `--check-shadows` is set (printing warnings to `stderr`), renders the ACL, and writes to `--output` (creating parent directories) or `stdout`.
  - `_cmd_eval`: Evaluates the IP and prints human-readable or JSON output; returns exit code `0` for `ALLOW` and `1` for `DENY` (useful in shell scripts).
  - `_cmd_asn`: Normalizes the ASN, fetches prefixes, and prints them as plain lines or JSON.

- **`main(argv)`**
  - Dispatches to the subcommand and catches `ValueError`, `OSError`, and `ASNLookupError`, printing clean errors to `stderr` with exit code `2`.

---

### 4.7 `scripts/deploy_acl.sh` (Bash) & `scripts/deploy_acl.ps1` (PowerShell)

Both scripts implement the exact same safe deployment pipeline for Linux/macOS and Windows:

1. **Argument Parsing & Validation:**
   - Requires at least `--policy`/`-Policy` or `--asn`/`-Asn`, and requires `--output`/`-Output` unless `--dry-run`/`-DryRun` is enabled.
2. **Isolated Generation:**
   - Sets `PYTHONPATH` to include the repository root so it works even without `pip install -e .`.
   - Runs `netshield generate` into a **temporary file** (`mktemp` in Bash, `[System.IO.Path]::GetTempFileName()` in PowerShell).
3. **Dry-Run Mode:**
   - If `--dry-run` / `-DryRun` is set, prints the generated ACL to stdout and exits without touching the target file.
4. **Change Detection (Idempotency):**
   - Compares the temp file with the existing target file (`cmp -s` in Bash, SHA-256 `Get-FileHash` in PowerShell). If identical, skips writing and skips reloading NGINX.
5. **Backup & Atomic-Style Replace:**
   - If the target file exists, copies it to a temporary backup before overwriting it with the newly generated ACL.
6. **Syntax Check & Automatic Rollback:**
   - If `nginx` is installed, runs `nginx -t`. If `nginx -t` fails, **restores the backup** (or removes the newly created file if none existed) and exits non-zero.
   - If `nginx` is not installed, warns and skips reload (or fails and rolls back if `--require-nginx` / `-RequireNginx` is set).
7. **Reload & Cleanup:**
   - Runs `nginx -s reload` (unless `--no-reload` / `-NoReload` is set) and removes all temporary files in a `trap ... EXIT` (Bash) / `finally` block (PowerShell).
