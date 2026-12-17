# NetShield

NetShield is a Python policy engine, CLI, and deployment toolkit for generating and validating NGINX HTTP access control lists (ACLs) from static CIDRs and RIPEstat ASN routing data.

## Project Structure

```text
netshield/
  __init__.py      # Public API exports
  __main__.py      # `python -m netshield` entry point
  network.py       # Strict CIDR parsing & IP membership
  rule.py          # Rule, Action, Decision, evaluate(), find_shadowed_rules()
  generator.py     # NGINX HTTP ACL renderer
  asn.py           # RIPEstat ASN prefix lookup & validation
  policy.py        # JSON policy file loader
  cli.py           # `netshield` CLI (generate, eval, asn)
scripts/
  deploy_acl.sh    # Bash deployment script (generate, diff, nginx -t, rollback, reload)
  deploy_acl.ps1   # PowerShell deployment script (generate, diff, nginx -t, rollback, reload)
tests/             # Unified unittest suite
policy.example.json
pyproject.toml
```

## Quick Start

### Python CLI

```bash
# Generate an NGINX ACL from a policy file
python -m netshield generate --policy policy.example.json --check-shadows

# Generate an ACL combining a policy file and an ASN
python -m netshield generate --policy policy.example.json --asn AS64496 --asn-action allow -o acl.conf

# Simulate / evaluate an IP against a policy
python -m netshield eval 192.0.2.25 --policy policy.example.json

# Fetch announced prefixes for an ASN
python -m netshield asn AS64496 --json
```

### Shell Scripts (NGINX Deploy + Validation + Rollback)

**Linux / macOS (Bash):**
```bash
./scripts/deploy_acl.sh --policy policy.example.json --output /etc/nginx/conf.d/netshield_acl.conf --check-shadows
```

**Windows (PowerShell):**
```powershell
.\scripts\deploy_acl.ps1 -Policy policy.example.json -Output .\acl.conf -CheckShadows
```

Both scripts skip unchanged files, back up existing configs, run `nginx -t` (rolling back on failure), and reload NGINX unless `--no-reload` / `-NoReload` is passed.

## Running Tests

```bash
python -m unittest discover -s tests -v
```
