import socket
import argparse
import ipaddress


parser = argparse.ArgumentParser()
parser.add_argument("target", help="the target in which to scan")
parser.add_argument("-p", "--ports", default="1-1024", help="port range (default: 1-1024)")
args = parser.parse_args()


def main():
    target = args.target
    ports = args.ports
    all_targets = []

    if "/" in target:
        for ip in ipaddress.ip_network(target, strict=False):
            all_targets.append(ip)
    else:
        all_targets.append(target)

    if "-" in ports:
        first_port, last_port = ports.split("-")    
        port_range = range(int(first_port), int(last_port)+1)
    else:
        port_range = range(int(ports), int(ports)+1)
    scan(all_targets, port_range)

def scan(targets, port_range):
    for target in targets:
        for port in port_range:
            s = socket.socket()
            s.settimeout(0.5)
            if s.connect_ex((str(target), port)) == 0:
                print(f"[+] {target}:{port} is open!") 
            s.close()

main()
