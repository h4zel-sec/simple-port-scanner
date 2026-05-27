import argparse
from scapy.all import conf, send, sniff, IP, TCP, sr1
import ipaddress
import threading
import time
import socket as sock

parser = argparse.ArgumentParser()
parser.add_argument("target", help="")
parser.add_argument("-p", "--port", default="1-1024", help="ports to scan (default: 1-1024)")
parser.add_argument("-t", "--thread", default="50", help="total concurrent threads (default: 50)")
args = parser.parse_args()

sem = threading.Semaphore(int(args.thread))
done = threading.Event()
seen = set()
conf.L3socket

open_ports = 0

def ip_to_range(target):
    all_targets = []
    if "/" in target:
        for ip in ipaddress.ip_network(target, strict=False):
            all_targets.append(ip)
    else:
        all_targets.append(sock.gethostbyname(target))
    return all_targets

def port_to_range(ports):
    if "-" in ports:
        global last_port
        first_port, last_port = ports.split("-")
        port_range = range(int(first_port), int(last_port)+1)
        return port_range
    elif "," in ports:
        port_range = [int(port) for port in ports.split(",")]
        return port_range
    else:
        port_range = range(int(ports), int(ports)+1)
        return port_range

def listen():
    sniff(filter="tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)", prn=process_packet, store=0, stop_filter=lambda p: done.is_set())

def process_packet(packet):
    global open_ports
    src_ip = packet[IP].src
    src_port = packet[TCP].sport
    key = (src_ip, src_port)
    if key in seen:
        return
    seen.add(key)
    rst = IP(dst=src_ip) / TCP(dport=src_port, flags="R")
    send(rst, verbose=0)
    print(f"[+] {src_ip}:{src_port} is open!")
    open_ports += 1

def scan(target, port):
    packet = IP(dst=target) / TCP(dport=port, flags="S")
    send(packet, verbose=0)

def main():
    targets = ip_to_range(args.target)
    port_range = port_to_range(args.port)
    total_port = (len(list(port_range))) * len(targets)
    completed_target = 0
    start_time = time.time()

    listener_thread = threading.Thread(target=listen)
    listener_thread.daemon = True
    listener_thread.start()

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
    time.sleep(1)
    done.set()
    end_time = time.time()
    elapsed = end_time - start_time
    print(f"[#] open ports: {open_ports} out of {total_port} scanned")
    print(f"[#] time spent: {elapsed:.4f} seconds")
    
            
main()
