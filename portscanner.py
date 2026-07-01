import argparse
from scapy.all import conf, ICMP, send, UDP, sniff, IP, TCP
import ipaddress
import threading
import time
import datetime
import socket
import os


parser = argparse.ArgumentParser()
parser.add_argument("target", help="")
parser.add_argument("-p", "--port", default="1-1024", help="ports to scan (default: 1-1024)")
parser.add_argument("-t", "--thread", default="50", help="total concurrent threads (default: 50)")
parser.add_argument("-m", "--mode", default=None, help="mode to use: s(yn), u(dp), t(cp) (default: tcp (requires sudo))")
parser.add_argument("-d", "--debug", default="0", help="debug mode")
parser.add_argument("-v", "--verbose", default="0", help="level of verbosity (0-3)")
args = parser.parse_args()

conf.L3socket

class Output:
    def __init__(self, verbose=0, debug=0):
        self.verbose = verbose
        self.debug = debug

    def always(self, *args, **kwargs):
        print(*args, **kwargs)

    def v(self, level, *args, **kwargs):
        if self.verbose >= level:
            print(*args, **kwargs)

    def d(self, level, *args, **kwargs):
        if self.debug >= level:
            print(*args, **kwargs)

out = Output(verbose=int(args.verbose), debug=int(args.debug))

def ip_to_range(target):
    all_targets = []
    if "/" in target:
        for ip in ipaddress.ip_network(target, strict=False):
            all_targets.append(ip)
    else:
        all_targets.append(socket.gethostbyname(target))
    return all_targets

def port_to_range(port_str):
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part.strip():
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports



def _raw_scan_engine(host, ports, scan_mode, max_workers, out):
    open_ports = []
    seen = set()
    done = threading.Event()
    sem = threading.Semaphore(max_workers)

    def _process_packet(pkt):
        if scan_mode == "syn":
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                if pkt[TCP].flags == 0x12:
                    src_ip = pkt[IP].src
                    src_port = pkt[TCP].sport
                    key = (src_ip, src_port)
                    if key in seen:
                        return
                    seen.add(key)
                    rst = IP(dst=src_ip) / TCP(dport=src_port, flags="R")
                    send(rst, verbose=0)
                    out.v(1, f"[+] {src_ip}:{src_port}/tcp is open!")
                    open_ports.append(src_port)

        elif scan_mode == "udp":
            if pkt.haslayer(ICMP) and pkt.haslayer(IP):
                if pkt[ICMP].type == 3 and pkt[ICMP].code == 3:
                    inner = pkt[ICMP].payload
                    if inner.haslayer(UDP):
                        closed_port = inner[UDP].dport
                        seen.add((pkt[IP].src, closed_port))
                elif pkt.haslayer(UDP) and pkt.haslayer(IP):
                    src_ip = pkt[IP].src
                    src_port = pkt[UDP].sport
                    key = (src_ip, src_port)
                    if key in seen:
                        return
                    seen.add(key)
                    out.v(1, f"[+] {src_ip}:{src_port}/udp is open!")

    if scan_mode == "syn":
        bpf = "tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)"
    else:
        bpf = "icmp or udp"

    listener = threading.Thread(
            target=lambda: sniff(
                filter=bpf,
                prn=_process_packet,
                store=0,
                stop_filter=lambda _p: done.is_set(),
            ),
            daemon=True,
    )
    listener.start()
    
    def _send(port: int):
        with sem:
            if scan_mode == "syn":
                pkt = IP(dst=host) / TCP(dport=port, flags="S")
            else:
                pkt = IP(dst=host) / UDP(dport=port)
            send(pkt, verbose=0)
    
    threads = [threading.Thread(target=_send, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    time.sleep(1.5)
    done.set()
    listener.join(timeout=3)

    return open_ports

def _tcp_scan_engine(host, ports, max_workers, out):
    open_ports = []
    sem = threading.Semaphore(max_workers)
    
    def _check(port):
        with sem:
            s = socket.socket()
            s.settimeout(1.0)
            if s.connect_ex((host, port)) == 0:
                out.v(1, f"[+] {host}:{port}/tcp is open!")
                open_ports.append(port)
            s.close()

    threads = [threading.Thread(target=_check, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return open_ports

def scan_port(target):
    hosts = ip_to_range(target)
    port_str = args.port
    scan_mode = args.mode
    max_workers = int(args.thread)
    verbosity = args.verbose

    ports = port_to_range(port_str)
    for host in hosts:
        host_str = str(host)
        if scan_mode == None:
            if os.getuid() != 0:
                out.d(1, "defaulting to tcp scan (no root privileges)")
                open_ports = _tcp_scan_engine(host_str, ports, max_workers, out)
            try: 
                out.d(1, "defaulting to syn scan (via root privileges)")
                open_ports = _raw_scan_engine(host_str, ports, "syn", max_workers, out)
            except ImportError:
                out.always("scapy is not installed. install it with: pip install scapy")
        else:
            if scan_mode in ("syn", "udp"):
                if os.getuid() != 0:
                    out.always(f"'{scan_mode}' scan requires root privileges. re-run with sudo or use -m tcp.")
                try:
                    out.d(1, f"starting {scan_mode} scan")
                    open_ports = _raw_scan_engine(host_str, ports, scan_mode, max_workers, out)
                except ImportError:
                    out.always("scapy is not installed. install it with: pip install scapy")
            else:
                open_ports = _tcp_scan_engine(host_str, ports, max_workers, out)
   
    return open_ports
    
def main(out):
    target = args.target
    total_ports = port_to_range(args.port)
    start_time = time.time()
    out.always(f"starting portscanner.py... ({datetime.datetime.now()})")
    open_ports = scan_port(target)
    end_time = time.time()
    time_elapsed = end_time - start_time
    
    out.always(f"open ports: {" ".join(str(p) for p in open_ports)} ({len(open_ports)} out of {len(total_ports)} ports)")
    out.always(f"time spent: {time_elapsed:.4f} seconds")



main(out)
