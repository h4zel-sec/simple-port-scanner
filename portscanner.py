""" Yours truly, h4zel-sec. """

import time
import datetime
from cli import parse_args
from scanner import scan_port
from models import Finding
from utils import port_to_range, ip_to_range
from output import Output, make_table, interpret_findings
from constants import TOP_1000_PORTS

def main():
    args = parse_args()
    start_time = time.time()
    targets = args.target
    ports = args.ports
    max_workers = args.threads
    scan_mode = args.mode
    check_up = args.no_ping
    verbosity = args.verbose

    all_targets, target_failures = ip_to_range(targets)

    if ports == None:
        all_ports = TOP_1000_PORTS
    else:
        all_ports, port_failures = port_to_range(ports)

    CORRECT_SCAN_MODE = False
    while scan_mode is not None and len(scan_mode) == 1 and not CORRECT_SCAN_MODE:
        if scan_mode == "s":
            scan_mode = "syn"
        elif scan_mode == "t":
            scan_mode = "tcp"
        elif scan_mode == "x":
            scan_mode = "xmas"
        elif scan_mode == "u":
            scan_mode = "udp"
        elif scan_mode == "f":
            scan_mode = "fin"
        elif scan_mode == "n":
            scan_mode = "null"
        else:
            scan_mode = input(f"[!] Invalid scan mode: \"{scan_mode}\". Retry with correct mode >> ")
            CORRECT_SCAN_MODE = True
        

    out = Output(verbose=verbosity)
    out.always(f"Starting portscanner.py... ({datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")})") 
    
    findings = scan_port(all_targets, all_ports, max_workers, scan_mode, check_up, out)
    results = interpret_findings(verbosity, findings)
    out.always(results)
    
    end_time = time.time()
    out.always(f"[#] portscanner.py finished. ({datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")})")
    out.always(f"[#] Total time spent: {(end_time - start_time):.4f} seconds")
    

if __name__ == "__main__":
    main()
