<div align="center">
  <img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:0D1117,50:064E3B,100:0891B2&height=230&section=header&text=NETWORK%20FIREWALL&fontSize=48&fontColor=FFFFFF&animation=fadeIn&fontAlignY=36&desc=Python%20%2F%20Network%20Security%20%2F%20NGINX&descAlignY=58" alt="Network Firewall banner" />
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=19&pause=1200&color=22D3EE&center=true&vCenter=true&width=650&lines=Validate.+Evaluate.+Protect.;IPv4+%2F+IPv6+%2F+CIDR+%2F+ASN;From+network+policy+to+NGINX+configuration" alt="Network security project" />

  <h3>Network access control, engineered from scratch.</h3>
  <p>A modular Python toolkit for IP-based policy evaluation, ASN-derived rules and NGINX access-control configuration.</p>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/NGINX-ACL-009639?style=for-the-badge&logo=nginx&logoColor=white" alt="NGINX" />
  <img src="https://img.shields.io/badge/Network-IPv4%20%2F%20IPv6-0891B2?style=for-the-badge" alt="IP support" />
  <img src="https://img.shields.io/badge/Status-Development-F59E0B?style=for-the-badge" alt="Development" />
  <br />
  <img src="https://img.shields.io/github/stars/gothicdream/Network-firewalls-nginx-?style=flat-square&color=22D3EE" alt="Stars" />
  <img src="https://img.shields.io/github/forks/gothicdream/Network-firewalls-nginx-?style=flat-square&color=22D3EE" alt="Forks" />
  <img src="https://img.shields.io/github/last-commit/gothicdream/Network-firewalls-nginx-?style=flat-square&color=10B981" alt="Last commit" />
  <img src="https://img.shields.io/github/repo-size/gothicdream/Network-firewalls-nginx-?style=flat-square&color=10B981" alt="Repository size" />
  <p><a href="#-overview">Overview</a> • <a href="#-architecture">Architecture</a> • <a href="#-quick-start">Quick Start</a> • <a href="#-roadmap">Roadmap</a></p>
</div>

---

## 🛡️ Overview

This project explores how network access decisions can be expressed as deterministic, testable Python policies and translated into NGINX HTTP access rules. It separates network parsing, policy decisions, routing-data retrieval and configuration generation into independent modules.

> **Project scope:** A policy engine and configuration generator, not a standalone packet-filtering firewall. Live enforcement requires a separately configured NGINX deployment.

## ⚡ Core capabilities

<table>
<tr><td width="50%" valign="top"><h3>🌐 Dual-stack networking</h3><p>Validate IPv4 and IPv6 networks and determine whether an address belongs to a CIDR range.</p></td><td width="50%" valign="top"><h3>🛡️ Policy engine</h3><p>Ordered allow/deny rules, first-match evaluation and a deny-by-default policy.</p></td></tr>
<tr><td valign="top"><h3>🔎 ASN intelligence</h3><p>Retrieve announced prefixes from RIPEstat and convert validated routing observations into reviewable rules.</p></td><td valign="top"><h3>⚙️ NGINX generation</h3><p>Render ordered policies into HTTP ACL configuration fragments with an explicit fallback directive.</p></td></tr>
<tr><td valign="top"><h3>🔐 Defensive validation</h3><p>Strict CIDR parsing, immutable rules, bounded API responses and rejection of default routes in ASN results.</p></td><td valign="top"><h3>🧪 Test-oriented design</h3><p>Dedicated test modules for rule evaluation, ASN handling and configuration generation.</p></td></tr>
</table>

## 🧬 Architecture

```mermaid
flowchart TD
    A[Manual CIDR policy] --> B[Network validation]
    C[ASN input] --> D[RIPEstat prefix retrieval]
    D --> B
    B --> E[Ordered rules]
    E --> F[Python policy evaluator]
    G[Client IP] --> F
    F --> H[Allow or deny decision]
    E --> I[NGINX ACL generator]
    I --> J[Reviewable ACL fragment]
    J -. Manual review and deployment .-> K[NGINX HTTP access control]
    classDef core fill:#064e3b,stroke:#34d399,color:#fff
    classDef edge fill:#164e63,stroke:#22d3ee,color:#fff
    class B,E,F,I core
    class A,C,D,G,H,J,K edge
```

The Python evaluator and NGINX generator consume the same ordered policy. Generation does not automatically deploy or reload NGINX.

## 📂 Project structure

```text
Network-firewalls-nginx-/
├── network.py                 # IP and CIDR validation
├── rule.py                    # Rules and policy evaluation
├── asn.py                     # ASN prefix retrieval and validation
├── generator.py               # NGINX ACL rendering
├── acl.conf                   # ACL configuration file
├── test_rule.py               # Policy tests
├── test_asn.py                # ASN tests
├── test_generator.py          # Generator tests
├── test_environment.ipynb     # Experimentation notebook
└── README.md                  # Documentation
```

## 🛠️ Technology stack

<div align="center">
<img src="https://skillicons.dev/icons?i=python,nginx,git,github&theme=dark" alt="Python, NGINX, Git and GitHub" />
</div>

| Component | Technology |
|---|---|
| Core runtime | Python 3.10+ |
| Network parsing | `ipaddress` |
| Policy representation | `dataclasses`, `enum` |
| Routing data | RIPEstat announced-prefixes API |
| HTTP and JSON | `urllib`, `json` |
| Configuration target | NGINX HTTP access module |

## 🚀 Quick Start

```bash
git clone https://github.com/gothicdream/Network-firewalls-nginx-.git
cd Network-firewalls-nginx-
python -m venv .venv
```

Activate the environment on Linux/macOS with `source .venv/bin/activate`, or on Windows PowerShell with `.\.venv\Scripts\Activate.ps1`.

The four core modules use Python's standard library.

### 01 / Evaluate a policy

```python
from rule import Action, Rule, evaluate

rules = [Rule("192.0.2.0/24", Action.ALLOW)]
decision = evaluate("192.0.2.10", rules)
print(decision.action.value)
```

Expected output: `allow`. The example uses a documentation-only IP range.

### 02 / Generate an NGINX ACL

```python
from generator import generate_acl

print(generate_acl(rules))
```

```nginx
allow 192.0.2.0/24;
deny all;
```

Review generated rules before applying them to an appropriate NGINX HTTP context. Verify proxy/client-IP handling, preserve administrative access and test configuration with `nginx -t` before deployment.

### 03 / Run tests

```bash
python -m pip install pytest
python -m pytest -v
```

## 🔒 Security design

| Principle | Implementation |
|---|---|
| Default deny | Unmatched requests receive the default deny decision unless explicitly configured otherwise. |
| Deterministic ordering | The first matching rule wins. |
| Strict input validation | Invalid or noncanonical network ranges are rejected. |
| Bounded retrieval | ASN lookups use a fixed endpoint, timeout and response-size limit. |
| Human review | ASN-derived policies and generated configuration are not deployed automatically. |

ASN routing observations can change and do not establish identity or trust. This development project should be tested and reviewed before production use.

## 🗺️ Roadmap

| Milestone | Status |
|---|---|
| IPv4 / IPv6 and CIDR validation | 🟢 Implemented |
| Ordered allow/deny policy engine | 🟢 Implemented |
| ASN prefix lookup and rule generation | 🟢 Implemented |
| NGINX ACL fragment generation | 🟢 Implemented |
| End-to-end NGINX deployment validation | 🟡 Proposed |
| Automated policy refresh and rollback | ⚪ Proposed |
| Real-time traffic monitoring | ⚪ Proposed |
| Security analytics dashboard | ⚪ Proposed |

## 🤝 Contributing

Ideas, bug reports and improvements are welcome. Open an [issue](https://github.com/gothicdream/Network-firewalls-nginx-/issues) or submit a pull request with a clear description and relevant tests.

## 👨‍💻 Developer

<div align="center">
  <a href="https://github.com/gothicdream"><img src="https://github.com/gothicdream.png?size=120" width="90" alt="Developer avatar" /></a>
  <h3>gothicdream</h3>
  <p>Exploring network security, infrastructure and Python engineering.</p>
  <a href="https://github.com/gothicdream"><img src="https://img.shields.io/badge/GitHub-Developer%20Profile-181717?style=for-the-badge&logo=github" alt="GitHub profile" /></a>
  <p>⭐ If you find this project useful, consider starring the repository.</p>
  <img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:0891B2,50:064E3B,100:0D1117&height=120&section=footer" alt="Footer" />
</div>
