# concurrent threads
# raw packets is for v3

import threading
import ipaddress
import socket
import argparse
import time

parser = argparse.ArgumentParser()
parser.add_argument("target", help="target to scan")
parser.add_argument("-p", "--port", default="1-1024", help="ports to scan (default: 1-1024)")
parser.add_argument("-t", "--thread", default="50", help="concurrent threads")
args = parser.parse_args()
sem = threading.Semaphore(int(args.thread))

def main():
    target = args.target
    ports = args.port
    all_targets = []
    completed_target = 0

    if "/" in target:
        for ip in ipaddress.ip_network (target, strict=False):
            all_targets.append(ip)
    else:
        all_targets.append(target)

    if "-" in ports:
        first_port, last_port = ports.split("-")
        port_range = range(int(first_port), int(last_port)+1)
    else:
        port_range = range(int(ports), int(ports)+1)
    start_time = time.time()    
    for target in all_targets:
        threads = []
        for port in port_range:
            while threading.active_count() > int(args.thread):
                pass
            t = threading.Thread(target=scan, args=(target, port)) 
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
    end_time = time.time()
    elapsed = end_time - start_time
    print(f"time spent: {elapsed:.4f} seconds")

def scan(target, port):
    with sem:
        s = socket.socket()
        s.settimeout(1.0)
        if s.connect_ex((str(target), port)) == 0:
            print(f"[+] {target}:{port} is open!")
        s.close()

main()
