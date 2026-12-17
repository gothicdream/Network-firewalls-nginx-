<div align="center">

# 🛡️ Network Firewall & NGINX Access Control

**A modular Python engine for IP-based access decisions and reviewable NGINX policies.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![NGINX](https://img.shields.io/badge/NGINX-ACL%20Generator-009639?style=for-the-badge&logo=nginx&logoColor=white)](https://nginx.org/)
[![RIPEstat](https://img.shields.io/badge/RIPEstat-ASN%20Lookup-087EA4?style=for-the-badge)](https://stat.ripe.net/)
[![Tests](https://img.shields.io/badge/Testing-unittest-6366F1?style=for-the-badge)](#testing)
[![Status](https://img.shields.io/badge/Status-Prototype-EAA53B?style=for-the-badge)](#roadmap)

[Overview](#overview) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Testing](#testing) • [Roadmap](#roadmap)

</div>

---

## Overview

This project explores how network access control can be expressed as reusable Python policies and translated into NGINX configuration. It uses the Python standard library to validate IP networks, evaluate ordered rules and generate ACL fragments. An ASN lookup module can turn publicly announced routing prefixes into candidate rules for manual review.

The aim is to separate **policy definition**, **decision logic** and **configuration generation** so that each can be tested independently.

> [!IMPORTANT]
> This is a development-stage access-control library, not a standalone packet-filtering firewall or a deployed web application firewall (WAF). Python evaluates policies when called; NGINX enforces a generated fragment only after an operator integrates it into a running server. No automatic deployment or continuous traffic monitoring is implemented.

## Features

| Capability | What it does |
| :--- | :--- |
| 🌐 Dual-stack networking | Parses IPv4 and IPv6 networks and checks address membership. |
| 🎯 CIDR validation | Requires an explicit prefix, rejects host bits in network definitions and rejects scoped IPv6 networks. |
| 🧱 Immutable policy objects | Represents allow/deny actions and validated networks as frozen dataclasses. |
| ⚙️ Ordered rule evaluation | Uses first-match semantics and returns the matched rule alongside the action. |
| 🔒 Default-deny policy | Denies unmatched addresses by default; the caller can explicitly change the fallback. |
| 🔗 ASN lookup | Fetches routing observations through RIPEstat, validates the response and deduplicates canonical prefixes. |
| 📄 NGINX configuration | Generates ordered HTTP access directives with a final fallback directive. |
| 🧪 Automated tests | Covers core policy logic, ASN handling and ACL generation, with an optional NGINX syntax check. |

## Architecture

The engine has two distinct paths: **local policy evaluation** and **configuration generation**. ASN lookup is an optional source of candidate policy rules, not a live request-time dependency.

```mermaid
flowchart TD
    A[Manual CIDR policies] --> C[Validated Rule objects]
    B[ASN input] --> D[asn.py / RIPEstat lookup]
    D --> E[Validate and deduplicate prefixes]
    E --> C
    N[network.py / CIDR parser] --> C
    C --> F[rule.py / evaluate]
    I[Client IP] --> F
    F --> G[Decision / Allow or Deny]
    C --> H[generator.py / generate_acl]
    H --> J[NGINX ACL fragment]
    J -.-> K[Operator review and integration]
    K -.-> L[NGINX HTTP access enforcement]
    classDef input fill:#153047,stroke:#68c8f6,color:#eef7ff;
    classDef core fill:#163b38,stroke:#56dcb2,color:#eefbf6;
    classDef output fill:#24354c,stroke:#a2bbd6,color:#eef7ff;
    classDef manual fill:#453524,stroke:#eab75c,color:#fff5dd;
    class A,B,I input;
    class C,D,E,N,F,H core;
    class G,J output;
    class K,L manual;
```

*Solid arrows represent library operations; dashed arrows represent operator-controlled integration outside the library.*

### Policy evaluation lifecycle

```mermaid
flowchart TD
    A[Client IP and ordered rules] --> B[Parse IP address]
    B --> C{Any rules left?}
    C -->|Yes| D{Address belongs to current network?}
    D -->|Yes| E[Return action and matched rule]
    D -->|No| F[Advance to next rule]
    F --> C
    C -->|No| G[Return default action and no matched rule]
    classDef step fill:#153047,stroke:#68c8f6,color:#eef7ff;
    classDef result fill:#163b38,stroke:#56dcb2,color:#eefbf6;
    class A,B,C,D,F step;
    class E,G result;
```

An invalid client address raises a parsing error rather than silently producing an access decision. Rule order matters; the engine does not automatically select the longest matching prefix.

## Tech Stack

| Technology | Purpose |
| :--- | :--- |
| Python 3.10+ | Core implementation; union type annotations require Python 3.10 or later. |
| `ipaddress` | IP parsing, canonical network representation and membership checks. |
| `dataclasses`, `enum` | Typed policy and decision objects. |
| `urllib`, `json`, `re` | ASN requests, response parsing and identifier validation. |
| [RIPEstat](https://stat.ripe.net/) | Publicly observed announced-prefix data. |
| [NGINX](https://nginx.org/en/docs/http/ngx_http_access_module.html) | Target HTTP access-control configuration; optional for syntax testing. |
| `unittest`, `unittest.mock` | Regression tests and simulated ASN responses. |
| Jupyter Notebook | Additional repository notebook for experimentation. |

No third-party Python packages are required by the four core modules or their unit tests.

## Project Structure

```text
Network-firewalls-nginx-/
├── network.py                # Network parsing and address membership
├── rule.py                   # Action, Rule, Decision and evaluation
├── asn.py                    # ASN normalization and prefix lookup
├── generator.py              # Ordered NGINX ACL generation
├── acl.conf                  # Example NGINX access rules
├── test_rule.py              # Rule and evaluation tests
├── test_asn.py               # ASN parsing and lookup tests
├── test_generator.py         # ACL output and optional NGINX syntax test
├── test_environment.ipynb    # Existing notebook
└── README.md
```

### Core modules at a glance

| Module | Public interface | Responsibility |
| :--- | :--- | :--- |
| [`network.py`](network.py) | `parse_network`, `matches_network` | Validate and compare IP networks. |
| [`rule.py`](rule.py) | `Action`, `Rule`, `Decision`, `evaluate` | Define and evaluate ordered access policies. |
| [`asn.py`](asn.py) | `normalize_asn`, `parse_prefixes`, `fetch_prefixes`, `rules_from_asn` | Convert routing observations into validated candidate rules. |
| [`generator.py`](generator.py) | `generate_acl` | Serialize rules as NGINX HTTP ACL text. |

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/gothicdream/Network-firewalls-nginx-.git
cd Network-firewalls-nginx-
```

### 2. Check Python and run the tests

```bash
python --version
python -m unittest discover -v
```

Use Python 3.10 or later. If your system uses `python3` instead of `python`, substitute that command. NGINX is optional and is only required for the NGINX syntax test.

### 3. Try the policy engine

Create a local `demo.py` file in the repository directory with the following example. The addresses use reserved documentation ranges rather than real public hosts.

```python
from rule import Action, Rule, evaluate
from generator import generate_acl

rules = [
    Rule("192.0.2.25/32", Action.ALLOW),
    Rule("192.0.2.0/24", Action.DENY),
    Rule("2001:db8::/32", Action.ALLOW),
]

for ip in ["192.0.2.25", "192.0.2.50", "2001:db8::10", "198.51.100.10"]:
    print(ip, evaluate(ip, rules).action.value)

print(generate_acl(rules), end="")
```

```bash
python demo.py
```

<details>
<summary><b>Expected output</b></summary>

```text
192.0.2.25 allow
192.0.2.50 deny
2001:db8::10 allow
198.51.100.10 deny
allow 192.0.2.25/32;
deny 192.0.2.0/24;
allow 2001:db8::/32;
deny all;
```

</details>

The Python evaluator does not intercept network connections. The generated text is an ACL fragment, not a complete NGINX configuration.

## ASN-Based Policy Design

An Autonomous System Number (ASN) identifies a network participating in Internet routing. The ASN module looks up announced network prefixes using the RIPEstat API. It checks the response status and requested resource, validates network entries, removes duplicates and rejects default routes. Network failures and malformed responses are surfaced as `ASNLookupError`.

```mermaid
flowchart LR
    A[ASN] --> B[Normalize]
    B --> C[RIPEstat]
    C --> D[Validate prefixes]
    D --> E[Deduplicate]
    E --> F[Candidate rules]
    F -.-> G[Manual review]
    classDef core fill:#163b38,stroke:#56dcb2,color:#eefbf6;
    class A,B,C,D,E,F core;
```

The lookup is an optional outbound HTTPS request. Its output is a routing observation, not proof of ownership, trustworthiness or malicious activity. Review ASN-derived rules before applying them: broad prefixes can affect unrelated services or legitimate users.

## Testing

Run all tests from the repository root:

```bash
python -m unittest discover -v
```

To run individual modules:

```bash
python -m unittest test_rule -v
python -m unittest test_asn -v
python -m unittest test_generator -v
```

| Test suite | Coverage focus |
| :--- | :--- |
| `test_rule.py` | Rule validation, immutability, first-match behavior and fallback decisions. |
| `test_asn.py` | ASN normalization, response validation, prefix handling and mocked requests. |
| `test_generator.py` | Output ordering, canonical formatting, invalid input and deterministic rendering. |
| Optional NGINX syntax test | Validates a temporary NGINX configuration if `nginx` is on the system PATH; otherwise the test is skipped. |

No CI pass status or coverage percentage is claimed here. Run the tests in your environment to verify the current checkout.

## Security & Limitations

- Validate and review policy ordering before changing any server configuration.
- Test generated fragments in an isolated environment and keep a rollback copy of the previous configuration.
- When deployed behind a proxy, configure trusted client-address handling correctly; never trust arbitrary forwarded address headers.
- ASN data can change and may include shared infrastructure. A lookup failure is not a reason to silently replace an existing policy.
- The library is not a replacement for operating-system firewalls, authentication, WAFs or DDoS protection.

## Roadmap

| Phase | Scope | Status |
| :--- | :--- | :--- |
| 01 | IPv4/IPv6 parsing and CIDR matching | ✅ Implemented |
| 02 | Policy objects and first-match evaluation | ✅ Implemented |
| 03 | NGINX ACL generation and optional syntax test | ✅ Implemented |
| 04 | ASN-to-prefix lookup and rule creation | ✅ Implemented |
| 05 | Policy configuration files and CLI | ⏳ Proposed |
| 06 | Staged deployment, approval and rollback | ⏳ Proposed |
| 07 | Cached ASN refresh and policy change tracking | ⏳ Proposed |
| 08 | Access-log analytics, metrics and dashboard | ⏳ Proposed |

## References

- [Python `ipaddress` documentation](https://docs.python.org/3/library/ipaddress.html)
- [NGINX HTTP access module](https://nginx.org/en/docs/http/ngx_http_access_module.html)
- [RIPEstat announced-prefixes API](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes/)

## Author

Developed by [gothicdream](https://github.com/gothicdream).

Feedback and suggestions are welcome through [GitHub Issues](https://github.com/gothicdream/Network-firewalls-nginx-/issues).

---

<div align="center">

**Validate first. Evaluate consistently. Deploy deliberately.**

</div>
