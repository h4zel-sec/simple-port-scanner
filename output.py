import socket
from models import Finding
from constants import (
    SCAN_MODE_UDP
)

class Output:
    def __init__(self, verbose=0, debug=0):
        self.verbose = verbose
        self.debug = debug


    def always(self, *args, **kwargs):
        print(*args, **kwargs)


    def v(self, level, *args, **kwargs):
        if self.verbose >= level:
            print(*args, **kwargs)


def make_table(headers, rows, title=None):
    str_rows = [[str(c) for c in row] for row in rows]
    line_rows = [[cell.split("\n") for cell in row] for row in str_rows]

    col_widths = [len(h) for h in headers]
    for row in line_rows:
        for i, cell_lines in enumerate(row):
            col_widths[i] = max(col_widths[i], max(len(line) for line in cell_lines))

    def sep(corner="+", fill="-"):
        return corner + corner.join(fill * (w + 2) for w in col_widths) + corner

    def fmt_line(cells):
        return "| " + " | ".join(f"{c:<{w}}" for c, w in zip(cells, col_widths)) + " |"

    def fmt_row(cell_lines):
        height = max(len(lines) for lines in cell_lines)
        out_lines = []
        for line_idx in range(height):
            cells = [lines[line_idx] if line_idx < len(lines) else ""
                     for lines in cell_lines]
            out_lines.append(fmt_line(cells))
        return out_lines

    lines = []
    total_width = sum(col_widths) + 3 * len(col_widths) + 1

    if title:
        lines.append("+" + "-" * (total_width - 2) + "+")
        lines.append(f"| {title:^{total_width - 4}} |")

    lines.append(sep())
    lines.append(fmt_line(headers))
    lines.append(sep())
    for cell_lines in line_rows:
        lines.extend(fmt_row(cell_lines))
        lines.append(sep())

    return "\n".join(lines)

def interpret_findings(verbosity, findings):
    rows = []
    headers = ["Host", "Mode", "Open Ports", "State", "Scanned"]
    if verbosity >= 1:
        headers.append("Time (s)")

    for f in findings:
        if f.error:
            print(f"[!] Error in {f.task} for {f.data.get('host', '?')}: {f.error}")
            continue

        data = f.data
        port_states = sorted(data.get("port_states", []), key=lambda x: x[0])
        proto = "udp" if data.get("scan_mode") == SCAN_MODE_UDP else "tcp"
        
        if port_states:
            ports_cell = "\n".join(f"{p}/{proto}" for p, _ in port_states) 
            state_cell = "\n".join(f"{state}" for _, state in port_states)
        else:
            ports_cell = "-"
            state_cell = "-"
        
        host = data.get("host", "unknown")
        
        try:
            hostname = socket.gethostbyaddr(host)
            host_and_name = f"{host}\n({hostname[0]})"
        except socket.herror:
            continue

        results = [ 
            host_and_name,
            data.get("scan_mode", "tcp").upper(),
            ports_cell,
            state_cell,
            data.get("total_ports", 0)
        ]

        if verbosity >= 1:
            results.append(f"{data.get("time_elapsed", 0.0):.4f}")
        
        rows.append(results)

    if rows:
        return make_table(headers, rows, title="Scan Results")


