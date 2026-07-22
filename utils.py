import ipaddress
import socket


def _resolve_ip_entry(target: str) -> list:
    """ Resolve and return a single IP entry. Raises socket.gaierror on a bad hostname. """
    target = target.strip()
    if "/" in target:
        return list(ipaddress.ip_network(target, strict=False))
    return [socket.gethostbyname(target)]


def ip_to_range(target_str: str) -> list:
    """
    Converts variable target_str into a list of target strings.
    Examples:   192.168.2.81                -> ["192.168.2.81"]
                10.12.20.2,10.12.20.24      -> ["10.12.20.2", "10.12.20.24"]
                10.12.0.0/31                -> ["10.12.0.0", "10.12.0.1"]
    """
    all_targets, failures = [], []
    for i, target in enumerate(target_str.split(",")):
            try:
                all_targets.extend(_resolve_ip_entry(target))
            except OSError:
                failures.append((i, target.strip()))
    return all_targets, failures


def _parse_port_entry(port: str) -> list:
    """ Parse and return a single port entry. Raises ValueError on bad port ranges. """
    port = port.strip()
    if "-" in port:
        start, end = port.split("-")
        return list(range(int(start), int(end)+1))
    return [int(port)]

def port_to_range(port_str: str) -> list:
    """
    Converts variable 'port_str' into a list of port integers .
    Examples:   123             -> [123]
                22,80,443       -> [22, 80, 443]
                1-1024          -> [1, 2, 3, ..., 1024]
                22,80,443-1024  -> [22, 80, 443, 444, 445, ..., 1024]
    """
    all_ports, failures = [], []
    for i, port in enumerate(port_str.split(",")):
        try:
            all_ports.extend(_parse_port_entry(port))
        except ValueError:
            failures.append((i, port.strip()))
    return all_ports, failures

