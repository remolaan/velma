#!/usr/bin/python3.12
"""Generate a synthetic PAN-OS TRAFFIC export for the public demo.

All addresses come from documentation ranges (RFC 5737) plus a private
10.0.0.10 "inside" host. No real honeypot or customer traffic is included.

Usage:
    python3.12 tools/make_demo_data.py --out demo/sample-pan.csv
"""
import argparse
import csv
import datetime as dt
import random

COLUMNS = [
    "Domain", "Receive Time", "Serial #", "Type", "Threat/Content Type",
    "Config Version", "Generate Time", "Source address", "Destination address",
    "NAT Source IP", "NAT Destination IP", "Rule", "Source User",
    "Destination User", "Application", "Virtual System", "Source Zone",
    "Destination Zone", "Inbound Interface", "Outbound Interface",
    "Log Action", "Time Logged", "Session ID", "Repeat Count", "Source Port",
    "Destination Port", "NAT Source Port", "NAT Destination Port", "Flags",
    "IP Protocol", "Action", "Bytes", "Bytes Sent", "Bytes Received",
    "Packets", "Elapsed Time (sec)", "Session End Reason", "Source Country",
]

HONEY = "198.51.100.10"  # documentation address standing in for the honeypot
BASE = dt.datetime(2026, 11, 13, 14, 0, 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="demo/sample-pan.csv")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    random.seed(args.seed)
    rows = []
    sid = 100000

    def add(src, dst, dport, app, when, nbytes=500, elapsed=5,
            end="tcp-rst-from-client", proto="tcp", rule="SERVER_WEB_IN",
            szone="INTERNET", dzone="SERVER_LAN", country="", sent=None,
            rcvd=None, pkts=None):
        nonlocal sid
        sid += 1
        sport = random.randint(20000, 65000)
        sent = nbytes if sent is None else sent
        rcvd = 0 if rcvd is None else rcvd
        pkts = max(1, nbytes // 300) if pkts is None else pkts
        stamp = when.strftime("%Y/%m/%d %H:%M:%S")
        rows.append({
            "Domain": "1", "Receive Time": stamp, "Serial #": "007801005198",
            "Type": "TRAFFIC", "Threat/Content Type": "end",
            "Config Version": "2049", "Generate Time": stamp,
            "Source address": src, "Destination address": dst,
            "NAT Source IP": src, "NAT Destination IP": dst, "Rule": rule,
            "Source User": "", "Destination User": "", "Application": app,
            "Virtual System": "vsys1", "Source Zone": szone,
            "Destination Zone": dzone, "Inbound Interface": "ethernet1/1",
            "Outbound Interface": "ethernet1/5", "Log Action": "",
            "Time Logged": stamp, "Session ID": str(sid), "Repeat Count": "1",
            "Source Port": str(sport), "Destination Port": str(dport),
            "NAT Source Port": str(sport), "NAT Destination Port": str(dport),
            "Flags": "0x400000", "IP Protocol": proto, "Action": "allow",
            "Bytes": str(nbytes), "Bytes Sent": str(sent),
            "Bytes Received": str(rcvd), "Packets": str(pkts),
            "Elapsed Time (sec)": str(elapsed), "Session End Reason": end,
            "Source Country": country,
        })

    # A wide port sweep: 400 distinct ports in 20 minutes.
    for i in range(400):
        add("203.0.113.45", HONEY, random.randint(1, 1024), "incomplete",
            BASE + dt.timedelta(seconds=i * 3), 180, 1, country="Bulgaria")

    # RDP credential bot.
    for i in range(300):
        add("198.51.100.23", HONEY, 3389, "ms-rdp",
            BASE + dt.timedelta(seconds=5 + i * 20), 415, 16,
            country="Netherlands")

    # SMB credential bot.
    for i in range(250):
        add("192.0.2.77", HONEY, 445, "ms-ds-smb-base",
            BASE + dt.timedelta(seconds=20 + i * 25), 600, 12,
            country="Russia")

    # SIP registration bot.
    for i in range(80):
        add("203.0.113.99", HONEY, 5060, "sip",
            BASE + dt.timedelta(seconds=10 + i * 30), 900, 2, proto="udp",
            end="aged-out", country="India")

    # VNC check-in bot, fixed 600 s cadence on one port.
    for i in range(12):
        add("198.51.100.88", HONEY, 5900, "vnc",
            BASE + dt.timedelta(seconds=30 + i * 600), 3200, 25,
            country="United States")

    # Interactive TLS console session.
    for i in range(18):
        add("203.0.113.10", HONEY, 64297, "ssl",
            BASE + dt.timedelta(minutes=2 + i * 6), 420000 + i * 2000, 60,
            end="aged-out", country="Sri Lanka")

    # Small web scan.
    for i in range(120):
        add("198.51.100.5", HONEY, (80, 443, 8080, 8443)[i % 4],
            "web-browsing", BASE + dt.timedelta(seconds=8 + i * 7), 1200, 1,
            country="Germany")

    # Heavy outbound flow from an inside host: 8 x 7.5 MB to one destination.
    for i in range(8):
        app = "dns" if i % 3 == 0 else "ssl"
        add("10.0.0.10", "203.0.113.200", 53 if app == "dns" else 443, app,
            BASE + dt.timedelta(minutes=1 + i * 4), 7_500_000 + i * 100_000,
            30, end="aged-out", proto="udp" if app == "dns" else "tcp",
            rule="TEST_SERVER_OUT", szone="SERVER_LAN", dzone="INTERNET",
            country="United States")

    # Mostly-benign background sources so the ML demo has two classes.
    countries = ["France", "Japan", "Brazil", "Canada", "Singapore",
                 "Australia", "South Africa", "Poland", "Turkey", "Mexico",
                 "Sweden", "Kenya", "Chile", "Spain", "Italy", "Egypt",
                 "Vietnam", "Indonesia", "Argentina", "Romania", "Portugal",
                 "Morocco"]
    for j, country in enumerate(countries):
        src = f"192.0.2.{20 + j}"
        for _ in range(3):
            when = BASE + dt.timedelta(minutes=random.randint(0, 130),
                                       seconds=random.randint(0, 59))
            add(src, HONEY, random.choice((80, 443)),
                random.choice(("ssl", "web-browsing")), when,
                random.randint(800, 25000), random.randint(1, 20),
                end="aged-out", country=country)

    rows.sort(key=lambda r: r["Receive Time"])
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows):,} synthetic sessions -> {args.out}")


if __name__ == "__main__":
    main()
