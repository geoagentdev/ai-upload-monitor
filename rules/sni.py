"""Extract cleartext TLS client names from a local pcapng capture."""

import argparse
import ipaddress
import json
import re
import struct
import subprocess
import sys
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


MAX_HELLO = 128 * 1024
MAX_BLOCK = 16 * 1024 * 1024
ECH_TYPES = {0xFE0D, 0xFFCE}  # ECH and legacy encrypted_server_name


def server_name(value):
    """Accept DNS host names, including IDNA A-labels, from untrusted inputs."""
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return None
    if all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
           for label in value.split(".")) and not value.replace(".", "").isdigit():
        return value.lower()
    return None


class Fields:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def __bool__(self):
        return self.pos < len(self.data)

    def take(self, length):
        end = self.pos + length
        if end > len(self.data):
            raise ValueError("字段被截断")
        value = self.data[self.pos:end]
        self.pos = end
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return self.take(self.number(width))


def hello_extensions(data):
    fields = Fields(data)
    version = fields.number(2)
    fields.take(32)
    session = fields.vector(1)
    ciphers = fields.vector(2)
    compression = fields.vector(1)
    if version not in (0x0301, 0x0302, 0x0303) or len(session) > 32 or not ciphers or len(ciphers) % 2 or not compression:
        raise ValueError("ClientHello 字段无效")
    extensions = {}
    if fields:
        block = Fields(fields.vector(2))
        if fields:
            raise ValueError("ClientHello 扩展长度无效")
        while block:
            kind = block.number(2)
            if kind in extensions:
                raise ValueError("ClientHello 重复扩展")
            extensions[kind] = block.vector(2)
    return extensions


def parse_client_hello(data):
    """Return (status, host). 'incomplete' requests more contiguous TCP bytes."""
    position = 0
    handshake = bytearray()
    while position < len(data):
        header = data[position:position + 5]
        if header[0] != 22 or len(header) >= 2 and header[1] != 3:
            return "non_tls", None
        if len(header) < 5:
            break
        length = int.from_bytes(header[3:], "big")
        if header[2] > 3 or not 1 <= length <= 16384:
            return "malformed_tls", None
        start = position + 5
        position = start + length
        handshake.extend(data[start:position])
        if handshake and handshake[0] != 1:
            return "not_client_hello", None
        if len(handshake) < 4:
            continue
        size = 4 + int.from_bytes(handshake[1:4], "big")
        if size > MAX_HELLO:
            return "oversize", None
        if len(handshake) < size or position > len(data):
            continue
        try:
            extensions = hello_extensions(handshake[4:size])
            if ECH_TYPES.intersection(extensions):
                return "ech", None
            if 0 not in extensions:
                return "no_sni", None
            extension = Fields(extensions[0])
            names = Fields(extension.vector(2))
            if extension or not names:
                raise ValueError("SNI 列表长度无效")
            host = None
            while names:
                kind = names.number(1)
                value = names.vector(2)
                if kind == 0:
                    if host is not None:
                        raise ValueError("重复 host_name")
                    host = server_name(bytes(value).decode("ascii"))
                    if host is None:
                        raise ValueError("SNI 主机名无效")
            return ("named", host) if host else ("no_sni", None)
        except ValueError:
            return "malformed_tls", None
    return "incomplete", None


@dataclass
class Handshake:
    sequence: int
    last_seen: datetime
    syn: bool
    first_payload: datetime | None = None
    segments: dict = field(default_factory=dict)
    complete: bool = False

    def feed(self, sequence, payload, when):
        # Convert the wire sequence to a signed offset, including wraparound.
        offset = (sequence - self.sequence + 2**31) % 2**32 - 2**31
        if offset < 0:
            return "incomplete", None
        if offset + len(payload) > MAX_HELLO or len(self.segments) >= 256 and offset not in self.segments:
            return "oversize", None
        old = self.segments.get(offset, b"")
        if not (old.startswith(payload) or payload.startswith(old)):
            return "conflicting_tcp", None
        if len(payload) <= len(old):
            return "incomplete", None
        if offset == 0 and self.first_payload is None:
            self.first_payload = when
        self.segments[offset] = payload
        if sum(map(len, self.segments.values())) > 2 * MAX_HELLO:
            return "oversize", None
        contiguous = bytearray()
        for start, segment in sorted(self.segments.items()):
            overlap = len(contiguous) - start
            if overlap < 0:
                break
            if contiguous[start:start + len(segment)] != segment[:overlap]:
                return "conflicting_tcp", None
            contiguous.extend(segment[overlap:])
        return parse_client_hello(contiguous)


class ClientHelloReassembler:
    def __init__(self, stats=None):
        self.stats = Counter() if stats is None else stats
        self.streams = OrderedDict()
        self.clock = datetime.min.replace(tzinfo=timezone.utc)

    def discard(self, key, reason):
        stream = self.streams.pop(key)
        if not stream.complete:
            self.stats[reason] += 1

    def finish(self):
        while self.streams:
            self.discard(next(iter(self.streams)), "incomplete")

    def feed(self, when, endpoints, sequence, payload, flags=0):
        self.clock = max(self.clock, when)
        while self.streams:
            key, oldest = next(iter(self.streams.items()))
            if self.clock - oldest.last_seen <= timedelta(seconds=60):
                break
            self.discard(key, "incomplete")
        syn = flags & 0x12 == 0x02
        stream = self.streams.get(endpoints)
        if syn:
            sequence = (sequence + 1) % 2**32
            if stream and (not stream.syn or stream.sequence != sequence):
                self.discard(endpoints, "incomplete")
                stream = None
        if stream is None and (payload or syn):
            if len(self.streams) == 1024:
                self.discard(next(iter(self.streams)), "evicted")
            stream = self.streams[endpoints] = Handshake(sequence, self.clock, syn)
        if stream is None:
            return None
        stream.last_seen = self.clock
        self.streams.move_to_end(endpoints)
        result = None
        if payload and not stream.complete:
            status, name = stream.feed(sequence, payload, when)
            if status != "incomplete":
                self.stats[status] += 1
                stream.complete = True
                stream.segments.clear()
            if name:
                local, local_port, remote, remote_port = endpoints
                result = dict(type="sni", utc=stream.first_payload.isoformat(), local_ip=str(local),
                              local_port=local_port, remote_ip=str(remote), remote_port=remote_port, sni_host=name)
        if flags & 0x05:
            self.discard(endpoints, "incomplete")
        return result


_NON_IP_ETHERTYPES = frozenset({0x0806, 0x8035, 0x8863, 0x8864, 0x888E, 0x88CC})


def _ipv4_checksum_ok(frame, ihl):
    if frame[10:12] == b"\x00\x00":
        return True
    total = sum(int.from_bytes(frame[i:i + 2], "big") for i in range(0, ihl, 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _raw_ip_version(frame):
    """Detect raw IPv4/IPv6 packets mixed into link=1 by pktmon etl2pcap."""
    if len(frame) >= 20 and (frame[0] >> 4) == 4:
        ihl = (frame[0] & 15) * 4
        total = int.from_bytes(frame[2:4], "big")
        if 20 <= ihl <= total <= len(frame) and frame[9] in (6, 17) and _ipv4_checksum_ok(frame, ihl):
            return 4
    if len(frame) >= 40 and (frame[0] >> 4) == 6:
        total = 40 + int.from_bytes(frame[4:6], "big")
        if total <= len(frame) and frame[6] in (6, 17, 0, 43, 44, 51, 60):
            return 6
    return None


def tcp_packet(link, data):
    """Decode one complete Ethernet or Raw IP packet, excluding IP fragments."""
    if link == 1:
        if len(data) < 14:
            raise ValueError("truncated_packet")
        frame = data
        protocol = int.from_bytes(data[12:14], "big")
        data = data[14:]
        while protocol in (0x8100, 0x88A8, 0x9100):
            if len(data) < 4:
                raise ValueError("truncated_packet")
            protocol = int.from_bytes(data[2:4], "big")
            data = data[4:]
        version = {0x0800: 4, 0x86DD: 6}.get(protocol)
        if version is None:
            if protocol in _NON_IP_ETHERTYPES:
                raise ValueError("non_ip")
            version = _raw_ip_version(frame)
            if version is None:
                raise ValueError("non_ip")
            data = frame
    elif link in (101, 228, 229):
        version = {228: 4, 229: 6}.get(link, data[0] >> 4 if data else 0)
    else:
        raise ValueError("unsupported_link")

    if not data or data[0] >> 4 != version:
        raise ValueError("invalid_ip")
    if version == 4 and len(data) >= 20:
        end = int.from_bytes(data[2:4], "big")
        start, protocol = (data[0] & 15) * 4, data[9]
        if int.from_bytes(data[6:8], "big") & 0x3FFF:
            raise ValueError("fragmented_ip")
        if not 20 <= start <= end <= len(data):
            raise ValueError("truncated_packet")
        src, dst = data[12:16], data[16:20]
    elif version == 6 and len(data) >= 40:
        end = 40 + int.from_bytes(data[4:6], "big")
        start, protocol = 40, data[6]
        if not start < end <= len(data):
            raise ValueError("truncated_packet")
        src, dst = data[8:24], data[24:40]
        while protocol in (0, 43, 44, 51, 60):
            if protocol == 44:
                raise ValueError("fragmented_ip")
            if start + 2 > end:
                raise ValueError("truncated_packet")
            count = data[start + 1]
            width = (count + 2) * 4 if protocol == 51 else (count + 1) * 8
            protocol = data[start]
            start += width
    else:
        raise ValueError("invalid_ip")
    if protocol != 6:
        raise ValueError("non_tcp")
    if start + 20 > end:
        raise ValueError("truncated_packet")
    src_port, dst_port, sequence = struct.unpack_from("!HHI", data, start)
    width = (data[start + 12] >> 4) * 4
    if width < 20 or start + width > end:
        raise ValueError("invalid_tcp")
    return ((ipaddress.ip_address(src), src_port, ipaddress.ip_address(dst), dst_port), sequence,
            data[start + width:end], data[start + 13])


def blocks(stream):
    order = None
    while header := stream.read(8):
        if len(header) != 8:
            raise ValueError("pcapng 块头被截断")
        prefix = b""
        if header[:4] == b"\x0a\x0d\x0d\x0a":
            prefix = stream.read(4)
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix)
        if order is None:
            raise ValueError("pcapng 缺少有效 Section Header")
        kind, length = struct.unpack(order + "II", header)
        if not 12 + len(prefix) <= length <= MAX_BLOCK or length % 4:
            raise ValueError("pcapng 块长度无效")
        payload = stream.read(length - 8 - len(prefix))
        if len(payload) != length - 8 - len(prefix) or struct.unpack(order + "I", payload[-4:])[0] != length:
            raise ValueError("pcapng 块被截断或首尾长度不一致")
        yield order, kind, prefix + payload[:-4]
    if order is None:
        raise ValueError("pcapng 没有 Section Header")


def interface(order, data):
    link = struct.unpack_from(order + "H", data)[0]
    resolution, offset = 1_000_000, 0
    pos = 8
    while pos < len(data):
        code, size = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        if code == 0:
            break
        padded = (size + 3) & ~3
        if pos + padded > len(data):
            raise ValueError("pcapng 接口选项被截断")
        if code == 9 and size == 1:
            value = data[pos]
            resolution = 2**(value & 127) if value & 128 else 10**value
        if code == 14 and size == 8:
            offset = struct.unpack_from(order + "q", data, pos)[0]
        pos += padded
    return link, resolution, offset


def read_pcapng(stream, *, local_ips=(), stats=None):
    """Yield JSONL-compatible SNI events. Supply a Counter for capture statistics."""
    local_ips = {ipaddress.ip_address(ip) for ip in local_ips}
    reassembler = ClientHelloReassembler(stats)
    counts = reassembler.stats
    interfaces = []
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    for order, kind, data in blocks(stream):
        if kind == 0x0A0D0D0A:
            if len(data) < 16 or struct.unpack_from(order + "H", data, 4)[0] != 1:
                raise ValueError("pcapng Section Header 版本或长度无效")
            reassembler.finish()
            reassembler = ClientHelloReassembler(counts)
            interfaces.clear()
        elif kind == 1:
            if len(data) < 8:
                raise ValueError("pcapng Interface Description 被截断")
            interfaces.append(interface(order, data))
        elif kind == 6:
            counts["packets"] += 1
            if len(data) < 20:
                raise ValueError("pcapng Enhanced Packet 被截断")
            index, high, low, captured, original = struct.unpack_from(order + "IIIII", data)
            if index >= len(interfaces) or captured > original or 20 + ((captured + 3) & ~3) > len(data):
                raise ValueError("pcapng Enhanced Packet 长度或接口无效")
            link, resolution, offset = interfaces[index]
            try:
                endpoints, sequence, payload, flags = tcp_packet(link, data[20:20 + captured])
            except ValueError as exc:
                counts[str(exc)] += 1
                continue
            if local_ips and endpoints[0] not in local_ips:
                continue
            micros = ((high << 32) + low) * 1_000_000 // resolution
            when = epoch + timedelta(seconds=offset, microseconds=micros)
            event = reassembler.feed(when, endpoints, sequence, payload, flags)
            if event:
                yield event
    reassembler.finish()


def pktmon_start(etl):
    subprocess.run(["pktmon.exe", "start", "--capture", "--comp", "nics", "--pkt-size", "0",
                    "--file-name", str(etl)], check=True)


def pktmon_stop():
    subprocess.run(["pktmon.exe", "stop"], check=True)


def pktmon_convert(etl, pcapng):
    subprocess.run(["pktmon.exe", "etl2pcap", str(etl), "--out", str(pcapng)], check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser("parse", help="输出 SNI JSONL，统计写到 stderr")
    parse.add_argument("pcapng", type=Path)
    parse.add_argument("--local-ip", action="append", type=ipaddress.ip_address, default=[])
    start = commands.add_parser("start")
    start.add_argument("etl", type=Path)
    commands.add_parser("stop")
    convert = commands.add_parser("convert")
    convert.add_argument("etl", type=Path)
    convert.add_argument("pcapng", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "parse":
            stats = Counter()
            with args.pcapng.open("rb") as stream:
                for row in read_pcapng(stream, local_ips=args.local_ip, stats=stats):
                    print(json.dumps(row))
            print(json.dumps(stats, sort_keys=True), file=sys.stderr)
        elif args.command == "start":
            pktmon_start(args.etl)
        elif args.command == "stop":
            pktmon_stop()
        else:
            pktmon_convert(args.etl, args.pcapng)
    except (OSError, ValueError, OverflowError, struct.error, subprocess.CalledProcessError) as exc:
        print(f"SNI 处理失败 {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
