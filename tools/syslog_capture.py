#!/usr/bin/python3.12
"""Minimal syslog capture for connectivity testing.

Usage:
    syslog_capture.py --port 514 --proto udp --out /tmp/opencode/syslog-capture/udp514.log
    syslog_capture.py --port 1514 --proto udp --out ... --bind 0.0.0.0

Writes one line per datagram/message:
    <iso-ts> proto=udp peer=<ip:port> len=<n> raw=<escaped payload>
"""
import argparse
import datetime
import os
import signal
import socket
import sys


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def esc(data: bytes) -> str:
    try:
        return data.decode("utf-8", "replace").replace("\r", "\\r").replace("\n", "\\n")
    except Exception:
        return data.hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--proto", choices=["udp", "tcp"], default="udp")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max", type=int, default=0, help="exit after N messages (0 = forever)")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    fh = open(args.out, "a", buffering=1, encoding="utf-8", errors="replace")
    try:
        os.chmod(args.out, 0o644)
    except PermissionError:
        pass

    def emit(peer, data: bytes):
        line = f"{stamp()} proto={args.proto} peer={peer} len={len(data)} raw={esc(data)}"
        fh.write(line + "\n")
        fh.flush()
        print(line, flush=True)

    stop = {"flag": False}

    def handle(signum, frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)

    if args.proto == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((args.bind, args.port))
        s.settimeout(1.0)
        print(f"listening udp {args.bind}:{args.port} -> {args.out}", flush=True)
        n = 0
        while not stop["flag"]:
            try:
                data, peer = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            emit(f"{peer[0]}:{peer[1]}", data)
            n += 1
            if args.max and n >= args.max:
                break
        s.close()
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((args.bind, args.port))
        s.listen(16)
        s.settimeout(1.0)
        print(f"listening tcp {args.bind}:{args.port} -> {args.out}", flush=True)
        n = 0
        while not stop["flag"]:
            try:
                conn, peer = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(5.0)
            buf = b""
            try:
                while True:
                    chunk = conn.recv(65535)
                    if not chunk:
                        break
                    buf += chunk
            except socket.timeout:
                pass
            finally:
                conn.close()
            for line in buf.splitlines() or [buf]:
                if not line:
                    continue
                emit(f"{peer[0]}:{peer[1]}", line)
                n += 1
                if args.max and n >= args.max:
                    break
        s.close()

    fh.close()


if __name__ == "__main__":
    sys.exit(main())
