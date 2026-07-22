# simple-port-scanner

<<<<<<< HEAD
A multi-technique port scanner written in Python by h4zel.

Version 2.0 is a full rewrite of the original single-script tool into a modular
package, with several raw-packet scan techniques, concurrent scanning, optional
host discovery, and formatted table output.

## Features

- **Multiple scan techniques**
  - SYN (half-open) scan
  - TCP connect scan (no root required)
  - UDP scan
  - XMAS, FIN, and NULL scans
- **Raw packet crafting** via [scapy](https://scapy.net/) with a shared listener
  that catches all responses instead of waiting on each probe individually
- **Concurrent scanning** with a configurable thread count
- **Host discovery** — optional ICMP echo check to skip hosts that are down
  (can be disabled)
- **Flexible targets** — single host, hostname, comma-separated list, or CIDR range
- **Flexible ports** — single ports, comma-separated lists, ranges, or a built-in
  top-1000 default
- **Formatted output** — results rendered in an aligned table, one open port per line

## Requirements

- Python 3.10+ (uses `X | Y` type-union syntax)
- [scapy](https://scapy.net/) — `pip install scapy`
- Root / administrator privileges for raw-packet scans (SYN, UDP, XMAS, FIN, NULL).
  The TCP connect scan runs without elevated privileges.

## Installation

```bash
git clone https://github.com/h4zel-sec/simple-port-scanner.git
cd simple-port-scanner
pip install scapy
```

## Usage

```bash
sudo python portscanner.py <target> [options]
```

### Options

| Flag | Long form | Description | Default |
|------|-----------|-------------|---------|
| `-p` | `--ports` | Ports to scan: `80`, `22,80,443`, `1-1024`, or a mix | top 1000 ports |
| `-t` | `--threads` | Number of concurrent threads | `50` |
| `-m` | `--mode` | Scan technique (see below) | SYN if root, else TCP |
| `-v` | `--verbose` | Increase verbosity (repeatable: `-v`, `-vv`) | off |
| `-Np` | `--no-ping` | Skip ICMP host discovery, scan even if host seems down | discovery on |

### Scan modes

Pass either the full name or its single-letter shorthand to `-m`:

| Mode | Shorthand | Root required |
|------|-----------|---------------|
| `syn`  | `s` | yes |
| `tcp`  | `t` | no  |
| `udp`  | `u` | yes |
| `xmas` | `x` | yes |
| `fin`  | `f` | yes |
| `null` | `n` | yes |

If no mode is given, the scanner defaults to SYN when run as root and TCP otherwise.

### Examples

Scan a single host on ports 22 and 80 with a SYN scan, verbose, no host discovery:

```bash
sudo python portscanner.py scanme.nmap.org -p 22,80 -m syn -v -Np
```

Scan a CIDR range on the top 1000 ports:

```bash
sudo python portscanner.py 192.168.0.0/30
```

TCP connect scan (no root) on a port range:

```bash
python portscanner.py 192.168.1.10 -p 1-1024 -m tcp
```
## Project structure

| File | Responsibility |
|------|----------------|
| `portscanner.py` | Entry point; argument handling and top-level flow |
| `cli.py` | Argument parser definition |
| `scanner.py` | Per-host orchestration, builds results |
| `engines.py` | Scan engines (raw-packet and TCP connect) and probe builders |
| `models.py` | Data structures (e.g. `Finding`) and the output helper |
| `output.py` | Table formatting and results interpretation |
| `utils.py` | Target and port parsing helpers |
| `constants.py` | Scan modes, BPF filter templates, colors, port data |

## Disclaimer

This tool is intended for educational use and for scanning systems you own or have
explicit permission to test. Unauthorized scanning of networks or hosts you do not
control may be illegal in your jurisdiction. You are responsible for how you use it.

## License

MIT — see [LICENSE](LICENSE).
=======
##### How it works
This tool scans port by sending raw packets with SYN flag in a technique known as SYN scan or half-open scan to all ports simutaeneously to the target and have a universal listener waiting to catch all the responses. This approach significantly reduces time by not waiting for individual response. It also has threading capabilities, which also speeds up the process.
>>>>>>> d91fe95932c7e0005e3f69f64b3e9ea84d77e55b
