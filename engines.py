import time
import socket
import threading
from scapy.all import ICMP, UDP, send, sniff, IP, TCP
from constants import (
    SCAN_MODE_SYN, 
    SCAN_MODE_UDP, 
    SCAN_MODE_XMAS, 
    SCAN_MODE_FIN,
    SCAN_MODE_TCP,
    SCAN_MODE_NULL,
    TCP_FLAG_RST,
    TCP_FLAG_ACK,
    TCP_FLAG_SYN,
    TCP_FLAG_FIN,
    TCP_FLAG_PSH,
    TCP_FLAG_URG,
    ICMP_TYPE_DEST_UNREACHABLE,
    ICMP_CODE_PORT_UNREACHABLE,
    BPF_FILTER_SYN,
    BPF_FILTER_UDP,
    BPF_FILTER_RST,
    BPF_FILTER_ICMP,
)

def _syn_probe(host: str, port: int): 
    return IP(dst=host) / TCP(dport=port, flags=TCP_FLAG_SYN)


def _udp_probe(host: str, port: int): 
    return IP(dst=host) / UDP(dport=port)


def _fin_probe(host: str, port: int): 
    return IP(dst=host) / TCP(dport=port, flags=TCP_FLAG_FIN)


def _xmas_probe(host: str, port: int): 
    return IP(dst=host) / TCP(dport=port, flags=TCP_FLAG_FIN + TCP_FLAG_PSH + TCP_FLAG_URG)


def _null_probe(host: str, port: int):
    return IP(dst=host) / TCP(dport=port, flags="")


SCAN_TECHNIQUES = {
    SCAN_MODE_SYN:  (_syn_probe, BPF_FILTER_SYN),
    SCAN_MODE_UDP:  (_udp_probe, BPF_FILTER_UDP),
    SCAN_MODE_XMAS: (_xmas_probe, BPF_FILTER_RST),
    SCAN_MODE_FIN:  (_fin_probe, BPF_FILTER_RST),
    SCAN_MODE_NULL: (_null_probe, BPF_FILTER_RST),
}


def _run_listener(bpf_filter, handler, stop_event):
    listener = threading.Thread(
        target=lambda: sniff(
            filter=bpf_filter,
            prn=handler,
            store=0,
            stop_filter=lambda _p: stop_event.is_set(),
        ),
        daemon=True
    )
    listener.start()
    return listener


def _icmp_check_host(host: str, out) -> bool:
    done = threading.Event()
    replied = {"up": False}
    def _handler(pkt):
        replied["up"] = True
        done.set()
    listener = _run_listener(BPF_FILTER_ICMP, _handler, done)
    return replied["up"]


def _raw_scan_engine(host: str, ports: list, mode: str, workers: int, out) -> list:
    open_ports = []
    closed_ports = set()
    seen = set()
    done = threading.Event()
    sem = threading.Semaphore(workers)
    build_probe, bpf_template = SCAN_TECHNIQUES[mode]
    bpf_filter = bpf_template.format(host=host)

    def _handler(pkt):
        if mode == SCAN_MODE_SYN:
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                if pkt[TCP].flags == TCP_FLAG_SYN + TCP_FLAG_ACK:
                    src_ip = pkt[IP].src
                    src_port = pkt[TCP].sport
                    key = (src_ip, src_port)
                    if key in seen:
                        return
                    seen.add(key)
                    rst = IP(dst=src_ip) / TCP(dport=src_port, flags=TCP_FLAG_RST)
                    send(rst, verbose=0)
                    out.v(1, f"[+] {src_ip}:{src_port}/tcp is open!")
                    open_ports.append("{}/tcp".format(src_port))

        elif mode == SCAN_MODE_UDP:
            if pkt.haslayer(ICMP) and pkt.haslayer(IP):
                if pkt[ICMP].type == ICMP_TYPE_DEST_UNREACHABLE and pkt[ICMP].code == ICMP_CODE_PORT_UNREACHABLE:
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
                    open_ports.append("{}/tcp".format(src_port))

        elif mode in (SCAN_MODE_FIN, SCAN_MODE_NULL, SCAN_MODE_XMAS):
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                if pkt[TCP].flags == TCP_FLAG_RST:
                    src_port = pkt[TCP].sport
                    closed_ports.add("{}/tcp".format(src_port))
    
    listener = _run_listener(bpf_filter, _handler, done)

    def _send(port: int):
        with sem:
            pkt = build_probe(host, port)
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


def _tcp_scan_engine(host: str, ports: list, workers: int, out) -> list:
    open_ports = []
    sem = threading.Semaphore(workers)
    host_str = str(host)

    def _check(port):
        s = socket.socket()
        s.settimeout(1.0)
        if s.connect_ex((str(host), port)) == 0:
            out.v(1, f"[+] {host}:{port} is open!")
            open_ports.append(port)
        s.close()
    
    threads = [threading.Thread(target=_check, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return open_ports

