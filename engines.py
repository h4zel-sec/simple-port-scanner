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
    ICMP_CODE_HOST_UNREACHABLE,
    ICMP_CODE_PORT_UNREACHABLE,
    ICMP_CODE_PROTO_UNREACHABLE,
    ICMP_CODE_HOST_ADMIN_PROHIB,
    ICMP_CODE_NET_ADMIN_PROHIB,
    ICMP_CODE_COMM_ADMIN_PROHIB,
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


def _icmp_check_host(host: str, mode, out) -> bool:
    done = threading.Event()
    bpf_filter = BPF_FILTER_ICMP.format(host=host)
    replied = {"up": False}
    
    def _handler(pkt):
        replied["up"] = True
        done.set()

    if mode == SCAN_MODE_TCP:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.settimeout(1.0)
        if s.connect_ex((host, 80)) == 0:
            out.v(1, f"[+] Host is up. ({host})")
            replied["up"] = True
        s.close()
    
    else:
        listener = _run_listener(bpf_filter, _handler, done)
        send(IP(dst=host) / ICMP(), verbose=0)
        listener.join(timeout=2)  
        done.set()

    return replied["up"]


def _raw_scan_engine(host: str, ports: list, mode: str, workers: int, out) -> list:
    open_ports = []
    port_states = []
    filtered_ports = []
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
                    open_ports.append(src_port)
                    port_states.append((src_port, "open"))

                elif pkt[TCP].flags == TCP_FLAG_RST:
                    src_ip = pkt[IP].src
                    src_port = pkt[TCP].sport
                    key = (src_ip, src_port)
                    if key in seen:
                        return
                    seen.add(key)
                    closed_ports.add(src_port)

            elif pkt.haslayer(ICMP) and pkt.haslayer(IP):
                icmp_type = pkt[ICMP].type
                icmp_code = pkt[ICMP].code
                inner = pkt[ICMP].payload
                if icmp_type == ICMP_TYPE_DEST_UNREACHABLE: 
                    if inner.haslayer(TCP):
                        probed_port = inner[TCP].dport
                        if icmp_code in (ICMP_CODE_HOST_UNREACHABLE, 
                                         ICMP_CODE_PROTO_UNREACHABLE, 
                                         ICMP_CODE_NET_ADMIN_PROHIB, 
                                         ICMP_CODE_HOST_ADMIN_PROHIB,
                                         ICMP_CODE_COMM_ADMIN_PROHIB,):
                                        filtered_ports.add(probed_port)
                                        port_states.append((src_port, "filtered"))

        elif mode == SCAN_MODE_UDP:
            if pkt.haslayer(ICMP) and pkt.haslayer(IP):
                icmp_type = pkt[ICMP].type
                icmp_code = pkt[ICMP].code
                inner = pkt[ICMP].payload
                if icmp_type == ICMP_TYPE_DEST_UNREACHABLE:
                    probed_port = inner[UDP].dport
                    if icmp_code == ICMP_CODE_PORT_UNREACHABLE:
                        closed_ports.add(probed_port)
                        seen.add((pkt[IP].src, probed_port))
                    elif icmp_code in (ICMP_CODE_HOST_UNREACHABLE, 
                                       ICMP_CODE_PROTO_UNREACHABLE, 
                                       ICMP_CODE_NET_ADMIN_PROHIB, 
                                       ICMP_CODE_HOST_ADMIN_PROHIB,
                                       ICMP_CODE_COMM_ADMIN_PROHIB,):
                                        filtered_ports.add(probed_port)
                                        port_states.append((probed_port, "filtered"))

            elif pkt.haslayer(UDP) and pkt.haslayer(IP):
                src_ip = pkt[IP].src
                src_port = pkt[UDP].sport
                key = (src_ip, src_port)
                if key in seen:
                    return
                seen.add(key)
                out.v(1, f"[+] {src_ip}:{src_port}/udp is open!")
                open_ports.append(src_port)
                port_states.append((src_port, "open"))

        elif mode in (SCAN_MODE_FIN, SCAN_MODE_NULL, SCAN_MODE_XMAS):
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                if pkt[TCP].flags == TCP_FLAG_RST:
                    src_port = pkt[TCP].sport
                    closed_ports.add(src_port)
    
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
    scanned = set(ports)
    
    if mode in (SCAN_MODE_XMAS, SCAN_MODE_NULL, SCAN_MODE_FIN): 
        open_filtered = scanned - closed_ports
        for i in open_filtered:
            port_states.append((i, "open|filtered"))

    elif mode == SCAN_MODE_UDP:
        open_filtered = scanned - closed_ports - set(open_ports) - set(filtered_ports)
        for i in open_filtered:
            port_states.append((i, "open|filtered"))
        for i in filtered_ports:
            port_states.append((i, "filtered"))

    elif mode == SCAN_MODE_SYN:
        for i in filtered_ports:
            port_states.append((i, "filtered"))

    listener.join(timeout=3)

    return port_states


def _tcp_scan_engine(host: str, ports: list, workers: int, out) -> list:
    open_ports = []
    port_states = []
    sem = threading.Semaphore(workers)
    host_str = str(host)

    def _check(port):
        s = socket.socket()
        s.settimeout(1.0)
        if s.connect_ex((host_str, port)) == 0:
            out.v(1, f"[+] {host}:{port} is open!")
            open_ports.append(port)
            port_states.append((port, "open"))
        s.close()
     
    threads = [threading.Thread(target=_check, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return port_states


