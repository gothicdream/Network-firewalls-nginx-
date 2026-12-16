# from ipaddress import ip_address, ip_network


# def matches_network(client_ip: str, cidr: str) -> bool:
#     """Return whether a valid client IP belongs to a valid CIDR network."""
#     address = ip_address(client_ip)

#     if "/" not in cidr:
#         raise ValueError("CIDR must include a prefix length")

#     network = ip_network(cidr, strict=True)

#     if address.version != network.version:
#         return False

#     return address in network


# from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network


# def parse_network(cidr: str) -> IPv4Network | IPv6Network:
#     """Validate and parse a network with an explicit prefix."""

#     if "/" not in cidr:
#         raise ValueError("CIDR must include a prefix length")

#     return ip_network(cidr, strict=True)


# def matches_network(client_ip: str, cidr: str) -> bool:
#     """Return whether a valid client IP belongs to a valid CIDR network."""

#     address = ip_address(client_ip)

#     network = parse_network(cidr)

#     if address.version != network.version:
#         return False

#     return address in network


from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network


def parse_network(cidr: str) -> IPv4Network | IPv6Network:
    """Validate and parse a network with an explicit prefix."""

    if "/" not in cidr:
        raise ValueError("CIDR must include a prefix length")

    if "%" in cidr:
        raise ValueError("Scoped IPv6 networks are not supported")

    return ip_network(cidr, strict=True)


def matches_network(client_ip: str, cidr: str) -> bool:
    """Return whether a valid client IP belongs to a valid CIDR network."""

    address = ip_address(client_ip)

    network = parse_network(cidr)

    if address.version != network.version:
        return False

    return address in network