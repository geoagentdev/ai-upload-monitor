#!/usr/bin/env python3
# 受控 P1b 接收端。按场景键统计 TCP/UDP 字节，只持久化计数和时间。
# Ubuntu 部署时用 systemd-run --unit=p1b-recv --uid=<普通用户> 从普通用户可写目录启动。
# 远端验收配置见 docs/AI_SETUP.md 和 scripts/run-p1b.ps1。

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import selectors
import socket
from time import monotonic


MAX_HEADER = 512
PREFIX = b'P1B1 '
SEGMENT = rb'[!-\.0-~]+'
HEADER = re.compile(PREFIX + rb'(' + SEGMENT + rb'/' + SEGMENT + rb'/[1-9][0-9]*/'
                    + SEGMENT + rb'/' + SEGMENT + rb')\n')
INVALID = 'invalid'


def header_key(data):
    match = HEADER.fullmatch(data)
    return match[1].decode('ascii') if match else INVALID


def count(rows, key, proto, size, units, first, last):
    row = rows.setdefault(key, dict(proto=proto, bytes_received=0, tcp_connections=0,
                                   udp_packets=0, first_utc=first, last_utc=last))
    if row['proto'] != proto:
        row['proto'] = 'mixed'
    row['bytes_received'] += size
    row['tcp_connections' if proto == 'tcp' else 'udp_packets'] += units
    row['first_utc'] = min(row['first_utc'], first)
    row['last_utc'] = max(row['last_utc'], last)


class Connection:
    def __init__(self, sock):
        self.sock = sock
        self.header = bytearray()
        self.key = None
        self.size = 0
        self.first = self.last = None

    def read(self, totals, log):
        try:
            data = self.sock.recv(65536)
        except BlockingIOError:
            return True
        except ConnectionError:
            data = b''
        if not data:
            if self.key is None:
                now = datetime.now(timezone.utc).isoformat()
                self.first = self.first or now
                self.last = self.last or now
                self.key = INVALID
                count(totals, self.key, 'tcp', self.size, 1, self.first, self.last)
            row = {}
            count(row, self.key, 'tcp', self.size, 1, self.first, self.last)
            append(log, row)
            return False

        self.last = datetime.now(timezone.utc).isoformat()
        self.first = self.first or self.last
        self.size += len(data)
        if self.key is not None:
            count(totals, self.key, 'tcp', len(data), 0, self.first, self.last)
            return True

        self.header.extend(data[:MAX_HEADER - len(self.header)])
        end = self.header.find(b'\n')
        if end >= 0:
            self.key = header_key(self.header[:end + 1])
        elif len(self.header) == MAX_HEADER or not PREFIX.startswith(self.header[:len(PREFIX)]):
            self.key = INVALID
        if self.key is not None:
            self.header.clear()
            count(totals, self.key, 'tcp', self.size, 1, self.first, self.last)
        return True


def append(log, rows):
    for key, row in rows.items():
        log.write(json.dumps(dict(key=key, **row)) + '\n')


def serve(tcp, udp, output):
    tcp.listen()
    for sock in (tcp, udp):
        sock.setblocking(False)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
    port = tcp.getsockname()[1]
    summary = output / 'summary.json'
    temp = output / 'summary.json.tmp'
    reset = output / 'reset'
    totals = {}
    udp_interval = {}
    seq = 0

    def snapshot():
        nonlocal seq
        seq += 1
        generated_utc = datetime.now(timezone.utc).isoformat()
        temp.write_text(json.dumps(dict(port=port, generated_utc=generated_utc, seq=seq, counts=totals)) + '\n',
                        encoding='utf-8')
        temp.replace(summary)

    with selectors.DefaultSelector() as selector, (output / 'recv.jsonl').open('a+', encoding='utf-8') as log:
        selector.register(tcp, selectors.EVENT_READ)
        selector.register(udp, selectors.EVENT_READ)

        def close_connection(sock):
            selector.unregister(sock)
            sock.close()

        next_snapshot = monotonic()
        try:
            while True:
                if reset.exists():
                    for entry in list(selector.get_map().values()):
                        if entry.data is not None:
                            close_connection(entry.fileobj)
                    totals.clear()
                    udp_interval.clear()
                    log.seek(0)
                    log.truncate()
                    log.flush()
                    snapshot()
                    reset.unlink()
                    next_snapshot = monotonic() + 1

                now = monotonic()
                if now >= next_snapshot:
                    append(log, udp_interval)
                    udp_interval.clear()
                    log.flush()
                    snapshot()
                    next_snapshot = now + 1

                for entry, _ in selector.select(timeout=0.2):
                    if entry.fileobj is tcp:
                        try:
                            sock, _ = tcp.accept()
                        except (BlockingIOError, ConnectionAbortedError):
                            continue
                        sock.setblocking(False)
                        selector.register(sock, selectors.EVENT_READ, Connection(sock))
                    elif entry.fileobj is udp:
                        try:
                            data, _ = udp.recvfrom(65536)
                        except BlockingIOError:
                            continue
                        end = data.find(b'\n', 0, MAX_HEADER)
                        key = header_key(data[:end + 1]) if end >= 0 else INVALID
                        utc = datetime.now(timezone.utc).isoformat()
                        count(totals, key, 'udp', len(data), 1, utc, utc)
                        count(udp_interval, key, 'udp', len(data), 1, utc, utc)
                    elif not entry.data.read(totals, log):
                        close_connection(entry.fileobj)
        finally:
            for entry in list(selector.get_map().values()):
                if entry.data is not None:
                    close_connection(entry.fileobj)


def main():
    parser = argparse.ArgumentParser(description='P1b TCP/UDP byte receiver')
    parser.add_argument('--port', type=int, required=True, help='0 selects an available TCP/UDP port')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--bind', choices=('0.0.0.0', '127.0.0.1'), default='0.0.0.0')
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('--port must be between 0 and 65535')
    args.out.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((args.bind, args.port))
        udp.bind(tcp.getsockname())
        serve(tcp, udp, args.out)


if __name__ == '__main__':
    main()
