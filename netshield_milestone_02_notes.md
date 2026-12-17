# NetShield — Milestone 2: Firewall Rule Engine

## 1. Objective

Build a rule engine that decides whether a client IP should be allowed or denied.

- `network.py` checks whether an IP belongs to a network.
- `rule.py` decides what action to take.
- `test_rule.py` checks whether the decisions are correct.

This is a policy simulator, not a live firewall yet.

## 2. Firewall fundamentals

An ACL (Access Control List) is an ordered collection of access rules.

| Rule | Network | Action |
|---|---|---|
| 1 | `192.168.1.25/32` | ALLOW |
| 2 | `192.168.1.0/24` | DENY |
| 3 | `10.0.0.0/8` | ALLOW |
| Default | No matching rule | DENY |

**First match wins:** Check rules from top to bottom. Stop at the first match. This matches the ordering of NGINX's HTTP access module.

**Default deny:** If no rule matches, deny access unless a different default is explicitly configured.

**Rule shadowing:** An earlier broad rule can prevent a later specific rule from being reached.

## 3. Main components of `rule.py`

### Action — Enum

```python
class Action(Enum):
    ALLOW = "allow"
    DENY = "deny"
```

- An enum defines a fixed set of named values.
- `.name` returns `ALLOW`; `.value` returns `allow`.
- We use runtime validation to reject invalid actions such as `"alow"`.

**Why:** Reduces ambiguity and spelling mistakes in security policies.

### Rule — Dataclass

```python
@dataclass(frozen=True)
class Rule:
    cidr: str
    action: Action
    network: IPv4Network | IPv6Network = field(
        init=False, repr=False
    )
```

- A class is a blueprint; an object is one instance of that blueprint.
- `@dataclass` generates methods such as `__init__`, `__repr__` and `__eq__`.
- `frozen=True` prevents ordinary attribute reassignment.
- `cidr` stores the original network string.
- `action` stores the rule's instruction.
- `network` stores the parsed network object.
- `init=False` means callers cannot supply `network` separately.
- `repr=False` hides `network` from the generated object representation.

**Why:** Less boilerplate, fewer inconsistent fields, and protection against accidental rule changes. A frozen dataclass is not a security boundary.

### Rule validation — `__post_init__()`

```python
def __post_init__(self) -> None:
    if not isinstance(self.action, Action):
        raise ValueError("Rule action must be an Action")

    object.__setattr__(
        self, "network", parse_network(self.cidr)
    )
```

- `__post_init__()` runs after the generated constructor.
- `isinstance()` verifies that the action is an `Action` enum member.
- `parse_network()` validates the CIDR and creates a network object.
- `object.__setattr__()` initializes the derived field in the frozen dataclass.

**Why:** Validate rules at creation time and parse each network only once. Do not use `object.__setattr__()` to change rules later.

### Decision — Dataclass

```python
@dataclass(frozen=True)
class Decision:
    action: Action
    matched_rule: Rule | None
```

- `action` tells us whether to allow or deny access.
- `matched_rule` tells us which rule caused the decision.
- `None` means the default policy was used.

**Why:** Returning the reason as well as the action makes debugging and future audit logging easier.

### Evaluate — Main algorithm

```python
def evaluate(
    client_ip: str,
    rules: Sequence[Rule],
    *,
    default: Action = Action.DENY,
) -> Decision:
    if not isinstance(default, Action):
        raise ValueError("Default policy must be an Action")

    address = ip_address(client_ip)

    for rule in rules:
        if address in rule.network:
            return Decision(rule.action, rule)

    return Decision(default, None)
```

1. Validate the default action.
2. Parse and validate the client IP once.
3. Loop through the rules in their configured order.
4. Check whether the IP belongs to each rule's network.
5. Return immediately when a rule matches.
6. Return the default action if nothing matches.

`Sequence[Rule]` describes an ordered collection, such as a list or tuple. `*` makes `default` a keyword-only argument. Type hints describe expected types but do not enforce them automatically.

**Why:** An ordered linear search is simple to understand, test and debug. Early return avoids unnecessary comparisons.

## 4. Dry run

Using the rules from section 2:

| Client IP | Decision | Reason |
|---|---|---|
| `192.168.1.25` | ALLOW | Rule 1 matches first |
| `192.168.1.50` | DENY | Rule 2 matches |
| `10.20.30.40` | ALLOW | Rule 3 matches |
| `203.0.113.5` | DENY | Default policy |

If we swap rules 1 and 2, `192.168.1.25` is denied. Order matters more than specificity in this engine.

## 5. Performance

For `N` rules:

| Case | Comparisons | Time complexity |
|---|---:|---|
| First rule matches | 1 | O(1) |
| Last rule matches | N | O(N) |
| No rule matches | N | O(N) |

Extra working space per evaluation is O(1); storing N rules requires O(N) space.

**Precomputation:** Parse networks when creating rules instead of parsing them for every request.

Example: With 1,000 fixed rules and 10,000 requests, repeated parsing could require 10 million network parses in the worst case. Precomputation requires only 1,000 network parses at setup, although the number of membership comparisons can still reach 10 million.

## 6. Testing

Run the rule tests:

```bash
python -m unittest -v test_rule
```

Run all regression tests:

```bash
python -m unittest discover -v
```

The milestone's original suite contains 12 network tests and 16 rule tests (28 total).

Important cases:

- Correct allow and deny decisions.
- Overlapping rules and reversed ordering.
- Default allow, default deny and empty rules.
- Invalid IP, CIDR, action and default policy.
- IPv4, IPv6 and mixed address families.
- Rule immutability and catch-all rule shadowing.

`setUp()` creates fresh test objects before each test. `assertEqual()` compares expected and actual decisions. `assertRaises()` checks that invalid inputs are rejected. Regression testing verifies that older functionality still works after changes.

## 7. Engineering principles to remember

| Principle | How we used it |
|---|---|
| Separation of concerns | Network validation and policy decisions are separate. |
| DRY | Reuse `parse_network()` rather than duplicate validation. |
| Validate early | Reject invalid rules during construction. |
| Immutability | Prevent accidental rule attribute reassignment. |
| Precomputation | Parse each configured network once. |
| Secure defaults | Deny unmatched requests by default. |
| Observability | Return the matched rule with the action. |
| Simplicity | Start with linear search before optimizing. |

## 8. Current limitations and next milestone

- The engine assumes an ordered sequence of validated `Rule` objects.
- It does not normalize IPv4-mapped IPv6 addresses or automatically detect shadowed rules.
- It does not intercept traffic or modify NGINX or the operating system firewall.

Next: Milestone 3 — generate NGINX configuration from the validated rules.

**Key takeaway:** `network.py` answers **Does this IP match?** `rule.py` answers **What should we do, and why?**
