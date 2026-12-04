"""Summarises bench.yml's rounds as a Markdown table: each row's median over
the rounds, and its spread (min to max), for the baseline and the head.

    python3 bench_summary.py paired|end-to-end <dir> <base-label>

paired: each line of benches/paired.rs is "<label> tls-net <t> rustls <t>
ratio <r>"; the table compares the ratio to rustls.

end-to-end: each line of perf/ab.sh is "<stack> handshakes/s median <rate>
... server cpu (µs per handshake) median <cpu>"; the table gives tls-net's
rate over tokio-rustls's, and tokio-rustls's CPU per handshake over
tls-net's (above 1 means tls-net spends less).
"""

import glob
import os
import re
import statistics
import sys


def rounds(directory, side):
    return sorted(glob.glob(os.path.join(directory, f"{side}-*.txt")))


def paired(directory):
    rows = {}
    for side in ("base", "head"):
        for path in rounds(directory, side):
            for line in open(path, encoding="utf-8", errors="replace"):
                m = re.match(r"^(\S.*?)\s+tls-net\s.*ratio\s+([0-9.]+)\s*$", line)
                if m:
                    rows.setdefault(m.group(1).strip(), {}).setdefault(side, []).append(float(m.group(2)))
    return rows, "ratio to rustls (lower is better)"


def end_to_end(directory):
    rows = {}
    for side in ("base", "head"):
        for path in rounds(directory, side):
            rate, cpu = {}, {}
            for line in open(path, encoding="utf-8", errors="replace"):
                m = re.match(r"^(\S+)\s+handshakes/s median ([0-9.]+).*median ([0-9.]+)\s*$", line)
                if m:
                    rate[m.group(1)] = float(m.group(2))
                    cpu[m.group(1)] = float(m.group(3))
            if "tls-net" in rate and "tokio-rustls" in rate:
                rows.setdefault("handshake rate, tls-net / tokio-rustls", {}).setdefault(side, []).append(
                    rate["tls-net"] / rate["tokio-rustls"])
                rows.setdefault("CPU per handshake, tokio-rustls / tls-net", {}).setdefault(side, []).append(
                    cpu["tokio-rustls"] / cpu["tls-net"])
    return rows, "higher is better"


def cell(values):
    if not values:
        return "n/a"
    return f"{statistics.median(values):.3f} ({min(values):.3f} to {max(values):.3f}, n={len(values)})"


def main():
    kind, directory, base = sys.argv[1], sys.argv[2], sys.argv[3]
    rows, note = paired(directory) if kind == "paired" else end_to_end(directory)
    print(f"### {kind}: `{base}` against this commit, {note}\n")
    print(f"| Row | `{base}` median (spread) | head median (spread) | head / base |")
    print("|---|---|---|---|")
    for name, sides in rows.items():
        b, h = sides.get("base", []), sides.get("head", [])
        change = f"{statistics.median(h) / statistics.median(b):.3f}" if b and h else "n/a"
        print(f"| {name} | {cell(b)} | {cell(h)} | {change} |")
    if not rows:
        print("| no rows parsed | | | |")


if __name__ == "__main__":
    main()
