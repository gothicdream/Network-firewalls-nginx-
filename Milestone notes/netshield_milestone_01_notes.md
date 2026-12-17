# NetShield — Milestone 1: Networking & IP Matching

> Objective: Build and understand a reusable function that determines whether an IP address belongs to a network. This is a foundation for a firewall, not a firewall by itself.

## 1. Networking fundamentals

| Concept | Meaning | Example |
| --- | --- | --- |
| IP address | Identifies a network interface for communication | `192.168.1.25` |
| IPv4 | 32-bit address, split into four 8-bit octets | `192.168.1.25` |
| IPv6 | 128-bit address, written in hexadecimal | `2001:db8::25` |
| CIDR | Represents a network using an address and prefix length | `192.168.1.0/24` |
| Subnet mask | Identifies which bits belong to the network prefix | `255.255.255.0` |
| Host bits | Remaining bits that can vary within the network | Last 8 bits in a `/24` |

- An octet ranges from 0 to 255 because `2^8 - 1 = 255`.
- IPv4 has `2^32` possible addresses; IPv6 has `2^128`.
- Not all addresses are usable as public or ordinary host addresses.

### Binary representation

```text
Decimal: 192      .168      .1        .25
Binary:  11000000 .10101000 .00000001 .00011001
```

Each octet uses the weights `128, 64, 32, 16, 8, 4, 2, 1`.

`192 = 128 + 64 = 11000000` in binary.

An IPv4 address can also be represented as a single integer:

```text
(a × 256³) + (b × 256²) + (c × 256) + d
192.168.1.25 = 3232235801
```

## 2. CIDR and subnet calculations

In `192.168.1.0/24`, the first 24 bits identify the network and the last 8 bits can vary.

```text
Host bits = address width - prefix length
Total addresses = 2^(host bits)
IPv4 /24: 2^(32 - 24) = 256 addresses
IPv6 /64: 2^(128 - 64) = 2^64 addresses
```

| IPv4 prefix | Total addresses | Subnet mask |
| --- | ---: | --- |
| `/0` | 4,294,967,296 | `0.0.0.0` |
| `/8` | 16,777,216 | `255.0.0.0` |
| `/16` | 65,536 | `255.255.0.0` |
| `/24` | 256 | `255.255.255.0` |
| `/25` | 128 | `255.255.255.128` |
| `/26` | 64 | `255.255.255.192` |
| `/30` | 4 | `255.255.255.252` |
| `/31` | 2 | `255.255.255.254` |
| `/32` | 1 | `255.255.255.255` |

These counts represent network membership, not necessarily usable host addresses. A `/0` matches every address of its own IP version. An IPv6 `/128` matches exactly one IPv6 address.

### Boundary example

- `192.168.1.0/25` covers `192.168.1.0` through `192.168.1.127`.
- `192.168.1.128/25` covers `192.168.1.128` through `192.168.1.255`.
- `.127` matches the first network; `.128` does not.

## 3. How network matching works mathematically

A bitwise AND operation produces `1` only when both input bits are `1`.

| A | B | A AND B |
| --- | --- | --- |
| 0 | 0 | 0 |
| 0 | 1 | 0 |
| 1 | 0 | 0 |
| 1 | 1 | 1 |

```text
Client IP:    11000000.10101000.00000001.00011001
Subnet mask:  11111111.11111111.11111111.00000000
              ----------------------------------- AND
Result:       11000000.10101000.00000001.00000000
              192.168.1.0
```

**Membership condition:** `(client_ip & netmask) == network_address`, after checking that both addresses use the same IP version.

No need to enumerate every address in a network. For fixed-width IPv4/IPv6 addresses, a single membership check is O(1) time and O(1) extra space; scanning N separate rules is a different problem and can take O(N) time.

## 4. Our implementation — `network.py`

```python
from ipaddress import ip_address, ip_network


def matches_network(client_ip: str, cidr: str) -> bool:
    """Return whether a valid client IP belongs to a valid CIDR network."""
    address = ip_address(client_ip)

    if "/" not in cidr:
        raise ValueError("CIDR must include a prefix length")

    network = ip_network(cidr, strict=True)

    if address.version != network.version:
        return False

    return address in network
```

| Code | Why it works / engineering decision |
| --- | --- |
| `ip_address(client_ip)` | Parses and validates the address; creates an IPv4Address or IPv6Address object. |
| `if "/" not in cidr` | Requires an explicit network suffix rather than silently assuming a single-address network. |
| `ip_network(cidr, strict=True)` | Parses the network and rejects host bits set in the supplied network address. |
| `address.version != network.version` | Explicitly documents that different IP versions never match. The library already handles this. |
| `address in network` | Uses efficient network membership calculations without listing addresses. |
| `str` and `bool` annotations | Document the function contract; Python does not enforce them automatically at runtime. |

### Why strict validation matters

```python
ip_network("192.168.1.25/24", strict=False)
# IPv4Network('192.168.1.0/24') — silently normalized

ip_network("192.168.1.25/24", strict=True)
# ValueError — host bits set
```

Silently changing a security policy can expand its scope unexpectedly. We prefer rejecting ambiguous input and asking the administrator to correct it.

The current slash check requires an explicit suffix but does not enforce numeric-only CIDR notation: Python also accepts some dotted IPv4 masks. This is a known limitation we can tighten if needed. The function expects string inputs; it does not independently enforce their types.

### Function contract

| Input | Result |
| --- | --- |
| Valid IP inside valid network | `True` |
| Valid IP outside valid network | `False` |
| Valid IP and network of different versions | `False` |
| Malformed IP or network string | `ValueError` |

**Important:** `True` means the IP matches a network, not that access is allowed. `False` means no match, not necessarily that access is denied. Invalid configuration must not be silently treated as a non-match.

## 5. Engineering principles to remember

- **Single responsibility:** the function only checks network membership.
- **Separation of concerns:** network matching, policy decisions and NGINX enforcement are independent components.
- **Reuse proven libraries:** Python's standard `ipaddress` avoids reinventing networking logic and needs no external dependencies.
- **Explicit over implicit:** require an explicit suffix and reject host bits in policy input.
- **Pure, deterministic logic:** identical valid inputs produce identical results, with no network calls, file changes or database access.
- **Correctness before optimization:** test a simple implementation first. Later, parse networks once and consider better lookup structures if profiling justifies them.

## 6. Automated testing — `test_network.py`

Use Python's built-in `unittest` framework. Keep tests separate from implementation.

```python
import unittest
from network import matches_network


class TestMatchesNetwork(unittest.TestCase):
    def test_ipv4_inside(self):
        # Arrange
        client_ip = "192.168.1.25"
        cidr = "192.168.1.0/24"

        # Act
        result = matches_network(client_ip, cidr)

        # Assert
        self.assertTrue(result)

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            matches_network("999.168.1.25", "192.168.1.0/24")


if __name__ == "__main__":
    unittest.main()
```

This is a short example; retain the full 12-test suite from the lesson.

### Test patterns

| Method | Purpose |
| --- | --- |
| `assertTrue()` | Verify a truthy result |
| `assertFalse()` | Verify a falsy result |
| `assertEqual()` | Compare actual and expected values |
| `assertRaises(ValueError)` | Verify invalid input is rejected |
| `subTest()` | Test multiple related cases and identify failures individually |

**AAA pattern:** Arrange inputs → Act by calling the function → Assert the expected result.

### Important test cases

| Client IP | Network | Expected |
| --- | --- | --- |
| `192.168.1.25` | `192.168.1.0/24` | True |
| `192.168.2.25` | `192.168.1.0/24` | False |
| `192.168.1.0` | `192.168.1.0/24` | True |
| `192.168.1.255` | `192.168.1.0/24` | True |
| `192.168.1.127` | `192.168.1.0/25` | True |
| `192.168.1.128` | `192.168.1.0/25` | False |
| `192.168.1.25` | `192.168.1.25/32` | True |
| `203.0.113.8` | `0.0.0.0/0` | True |
| `2001:db8::25` | `2001:db8::/32` | True |
| `192.0.2.1` | `2001:db8::/32` | False |
| `999.168.1.25` | `192.168.1.0/24` | ValueError |
| `192.168.1.25` | `192.168.1.0/33` | ValueError |
| `192.168.1.25` | `192.168.1.25/24` | ValueError |
| `192.168.1.25` | `192.168.1.25` | ValueError |

### Run tests

```bash
python -m unittest -v test_network
```

On Windows, `py -m unittest -v test_network` also works if the Python launcher is installed.

## 7. Where this fits in the firewall

```mermaid
flowchart TD
    A[Incoming client IP] --> B[IP validation]
    B --> C[CIDR matching]
    C --> D[Policy evaluation]
    D --> E[Allow or deny decision]
    E --> F[NGINX enforcement]
    F --> G[Logs and monitoring]
```

We have implemented only validation and matching. A real firewall enforces traffic policies. NGINX ACLs restrict HTTP access based on the client address; a network firewall such as nftables filters network traffic and can protect non-HTTP services as well.

NGINX ACLs are not a replacement for a network firewall or a full web application firewall (WAF).

## 8. Quick revision questions

1. Why is an IPv4 address 32 bits? — Four octets of eight bits each.
2. How many addresses are in a `/26`? — 64.
3. Why use bitwise AND? — To isolate the network prefix.
4. Why use `strict=True`? — To reject networks with host bits set.
5. Why does an invalid IP raise an exception? — Invalid input is different from a legitimate non-match.
6. Why separate matching and policy evaluation? — The same match can support either an allow or deny rule.
7. Why test boundary values? — To catch off-by-one and subnet calculation errors.
8. Does passing unit tests prove our firewall is secure? — No. It only verifies the behavior covered by those tests.

## 9. Practice before the next milestone

- [ ] Run the existing 12 unit tests locally.
- [ ] Add a test: `10.10.10.10` in `10.0.0.0/8` → True.
- [ ] Add a test: `172.32.0.1` in `172.16.0.0/12` → False.
- [ ] Add a test: `2001:db8::1` in `2001:db8::1/128` → True.
- [ ] Verify all 15 test methods pass and explain each line of `network.py` without looking at these notes.

**Next milestone:** Firewall rule engine — allow/deny actions, rule ordering, default policy, conflict resolution and policy tests. Do not implement it until the network matching component is understood.
