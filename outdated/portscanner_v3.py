import argparse
from scapy.all import IP, TCP, sr1
import ipaddress
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("target", help="")
parser.add_argument("-p", "--port", default="1-1024", help="ports to scan (default: 1-1024)")
parser.add_argument("-t", "--thread", default="50", help="total concurrent threads (default: 50)")
args = parser.parse_args()
sem = threading.Semaphore(int(args.thread))

def ip_to_range(target):
    all_targets = []
    if "/" in target:
        for ip in ipaddress.ip_network(target, strict=False):
            all_targets.append(ip)
    else:
        all_targets.append(target)
    return all_targets

def port_to_range(ports):
    if "-" in ports:
        first_port, last_port = ports.split("-")
        port_range = range(int(first_port), int(last_port)+1)
        return port_range
    elif "," in ports:
        ports_range = ports.split(",")
        return ports_range
    else:
        port_range = range(int(ports), int(ports)+1)
        return port_range

def scan(target, port):
    packet = IP(dst=target) / TCP(dport=port, flags="S")
    response = sr1(packet, timeout=0.5, verbose=0)
    if response and response.haslayer(TCP):
        if response[TCP].flags == "SA":
            rst = IP(dst=target) / TCP(dport=port, flags="R")
            sr1(packet, timeout=0.5, verbose=0)
            print(f"[+] {target}:{port} is open!")
        elif response[TCP].flags == "R":
            pass
        else:
            pass

def main():
    targets = ip_to_range(args.target)
    port_range = port_to_range(args.port)
    completed_target = 0
    start_time = time.time()

    for target in targets:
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
            
main()
