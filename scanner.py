import os
import sys
import time
from engines import _raw_scan_engine, _tcp_scan_engine, _icmp_check_host
from models import Finding
from constants import (
    SCAN_MODE_SYN,
    SCAN_MODE_UDP,
    SCAN_MODE_TCP,
    SCAN_MODE_NULL,
    SCAN_MODE_FIN,
    SCAN_MODE_XMAS,
    COLOR_RED,
    COLOR_ORANGE,
    COLOR_RESET,
    ERROR_PROBE_FAIL,
)


def scan_port(hosts: list, ports: list, workers: int, 
              mode: str | None, check_up: bool, out) -> list:
    """
    Sends arguments to corresponding scan engines, returns an open_ports list. 
    Example:    scan_port("192.168.1.1", [22,80,443], 50, SCAN_MODE_SYN, True, out) -> [22,80]
                scan_port("10.12.10.2", [1,2,3,...,100], 80, SCAN_MODE_TCP), False, out) -> [21,22,23,80]
    """
    if mode is None:
        if os.geteuid() == 0:
            mode = SCAN_MODE_SYN
            out.v(1, f"{COLOR_ORANGE}[!] No mode specified. Defaulting to SYN scan (due to root privileges).{COLOR_RESET}")
        else:
            mode = SCAN_MODE_TCP
            out.v(1, f"{COLOR_ORANGE}[!] No mode specified. Defaulting to TCP scan (no root privileges).{COLOR_RESET}")

    findings = []
    for host in hosts:
        host_str = str(host)
        port_states = []
        failures = []
        start_time = time.time()

        if mode in (SCAN_MODE_SYN, SCAN_MODE_XMAS, SCAN_MODE_NULL, SCAN_MODE_FIN, SCAN_MODE_UDP):
            try:
                out.v(1, f"[*] Starting {mode.upper()} scan on {host_str}...")
                if check_up and not _icmp_check_host(host, mode, out):
                    out.v(1, f"[!] ICMP host discovery failed on {host_str}")
                    failures.append(ERROR_PROBE_FAIL)
                else:
                    port_states = _raw_scan_engine(host, ports, mode, workers, out)
            except ImportError:
                out.always(f"{COLOR_RED}[X] scapy is not installed. Install it with: pip install scapy{COLOR_RESET}")
                sys.exit(1)
            except PermissionError:
                out.always(f"{COLOR_RED}[X] Operation not permitted. {mode.upper()} requires root privileges.{COLOR_RESET}")
                sys.exit(1)
        else:
            try:
                out.v(1, f"[*] Starting {mode.upper()} scan on {host}...")
                if check_up and not _icmp_check_host(host, mode, out):
                    failures.append(ERROR_PROBE_FAIL)
                else:
                    port_states = _tcp_scan_engine(host, ports, workers, out)
            except ImportError:
                out.always(f"{COLOR_RED}[X] socket is not installed. Install it with: pip install socket{COLOR_RESET}")
                sys.exit(1)
            except PermissionError:
                out.always(f"{COLOR_RED}[X] Operation not permitted. {mode.upper()} requires root privileges.{COLOR_RESET}")
                sys.exit(1)
        
        end_time = time.time()
        findings.append(
            Finding(
                task="port scan",
                data={
                    "host": host_str,
                    "port_states": port_states,
                    "scan_mode": mode,
                    "port_range": ports,
                    "total_ports": len(ports),
                    "time_elapsed": end_time - start_time,
                    "failures": failures,
                },
            )
        )

    return findings
