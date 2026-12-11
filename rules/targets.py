"""Resolve target candidates from collected DNS events and the local target list."""

from __future__ import annotations

import ipaddress
import ntpath
import re
import sys
from bisect import bisect_left, insort
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from sni import server_name


ALLOWED = ("vendor", "approved_relay", "telemetry")
UNCLASSIFIED = "observed_unclassified"
PROXY_RECORD = "代理记录"
PROXY_UNKNOWN = "代理目标未知"
PROXY_ENDPOINT = "本机代理端点"
SNI = "SNI"
FAKE_IP = ipaddress.ip_network("198.18.0.0/15")
MIHOMO_LOCAL_PORT = 7890


def utc(value):
    # .NET can write seven fractional digits. Older Python versions accept six or three.
    if sys.version_info < (3, 11):
        value = re.sub(r"\.(\d+)(?=Z|[+-])", lambda m: "." + (m[1] + "000000")[:6], value).replace("Z", "+00:00")
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        raise ValueError(f"需要带时区的时间戳 {value!r}")
    return timestamp.astimezone(timezone.utc)


def host_name(value):
    return value.rstrip(".").casefold()


def parse_ip(value):
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def remote_ip(remote):
    if remote.startswith("["):
        return parse_ip(remote[1:].partition("]")[0])
    if remote.count(":") == 1:
        return parse_ip(remote.partition(":")[0])
    return parse_ip(remote)


@lru_cache(maxsize=256)
def exe_name(path):
    return ntpath.basename(path or "").casefold()


def endpoint_port(endpoint):
    address, separator, port = endpoint.rpartition(":")
    if separator and port.isdecimal() and (":" not in address or address.endswith("]")):
        return int(port)
    return None


@dataclass(frozen=True)
class ProxyTarget:
    route: str
    target: str = PROXY_UNKNOWN
    domain: str | None = None
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None

    @property
    def source(self):
        return PROXY_UNKNOWN if self.target == PROXY_UNKNOWN else PROXY_RECORD


@dataclass
class ProxyConnection:
    opened: datetime
    last_seen: datetime | None
    metadata: dict


class ProxyConnections:
    def __init__(self, proxies):
        self.proxies = set(map(exe_name, proxies))
        self.by_source = defaultdict(dict)
        self.active = {}
        self.listeners = defaultdict(list)
        self.listener_windows = defaultdict(set)

    def observe(self, row):
        if "active_ids" in row:
            seen = utc(row["utc"])
            for connection_id in row["active_ids"]:
                connection = self.active.get(connection_id)
                if connection is not None and (connection.last_seen is None or seen > connection.last_seen):
                    connection.last_seen = seen
            return

        key = (exe_name(row["exe"]), (row["network"] or "").casefold(), row["source_port"])
        entries = self.by_source[key]
        connection_id = row["id"]
        old = entries.get(connection_id)
        fields = ("host", "sniff_host", "destination_ip", "type", "inbound_port")
        metadata = {field: row.get(field) or (old.metadata[field] if old else None) for field in fields}
        closed = row["closed"]
        observed_at = row.get("last_seen_utc")
        # 旧文件只有首次观测和发现消失的时刻，后者不能证明连接仍在。
        if not closed and not observed_at:
            observed_at = row.get("utc")
        last_seen = utc(observed_at) if observed_at else (old.last_seen if old else None)
        connection = ProxyConnection(utc(row["start_utc"]), last_seen, metadata)
        entries[connection_id] = connection
        if closed:
            self.active.pop(connection_id, None)
        else:
            self.active[connection_id] = connection

    def observe_listener(self, event):
        if (event["type"] == "net" and event.get("direction") == "recv"
                and exe_name(event.get("exe")) in self.proxies and event.get("local")):
            endpoint = event["local"]
            key = (event.get("proto"), remote_ip(endpoint), endpoint_port(endpoint))
            insort(self.listeners[key], utc(event["utc"]))

    def observe_listener_window(self, row):
        port = row.get("local_port")
        if exe_name(row.get("exe")) not in self.proxies or not port or row.get("recv_bytes", 0) <= 0:
            return
        ip = remote_ip(row["remote"])
        if ip is not None and ip.is_loopback:
            key = (row["proto"], ip.version, port, utc(row["window_start"]), utc(row["window_end"]))
            addresses = self.listener_windows[key]
            local_addresses = row.get("local_recv_addresses")
            if local_addresses:
                addresses.update(local_ip for address in local_addresses if (local_ip := parse_ip(address)) is not None)
            else:
                addresses.add(None)  # 旧窗口只提供地址族和端口证据。

    def lookup(self, row, *, listener_lookback=0):
        ip = remote_ip(row["remote"])
        if ip is None:
            return None
        fake = ip in FAKE_IP
        start, end = utc(row["window_start"]), utc(row["window_end"])
        port = endpoint_port(row["remote"])
        times = self.listeners.get((row["proto"], ip, port), ())
        if not ip.is_loopback:
            listener_lookback = 0
        width = end - start
        pos = bisect_left(times, start - listener_lookback * width)
        window_key = (row["proto"], ip.version, port, start, end)
        window_listener = window_key in self.listener_windows
        if listener_lookback:
            same_window = self.listener_windows.get(window_key, ())
            window_listener = None in same_window or any(
                ip in self.listener_windows.get(
                    (row["proto"], ip.version, port, start - offset * width, end - offset * width), ())
                for offset in range(listener_lookback + 1))
        known_listener = ((ip.is_loopback and port == MIHOMO_LOCAL_PORT)
                          or (pos < len(times) and times[pos] < end)
                          or (ip.is_loopback and window_listener))
        if not (fake or ip.is_loopback or known_listener):
            return None
        route = "TUN 假 IP 范围" if fake else PROXY_ENDPOINT
        key = (exe_name(row.get("exe")), row["proto"].casefold(), row.get("local_port"))
        candidates = []
        if key[0] and key[-1]:
            for connection in self.by_source.get(key, {}).values():
                metadata = connection.metadata
                inbound = metadata["inbound_port"]
                tun = (metadata["type"] or "").casefold() == "tun"
                until = connection.last_seen
                if (connection.opened >= end or until is None
                        or until < max(start, connection.opened) or tun != fake):
                    continue
                if not fake and (inbound != port if inbound else not known_listener):
                    continue
                candidates.append(metadata)
        if not (fake or known_listener or candidates):
            return None
        if len(candidates) != 1:
            return ProxyTarget(route)
        metadata, = candidates
        for field in ("host", "sniff_host", "destination_ip"):
            value = (metadata[field] or "").strip()
            if not value:
                continue
            address = parse_ip(value)
            if address is not None:
                return ProxyTarget(route, str(address), ip=address)
            if field != "destination_ip":
                domain = host_name(value)
                if domain:
                    return ProxyTarget(route, domain, domain=domain)
        return ProxyTarget(route)


class DnsCandidates:
    def __init__(self, retention):
        self.retention = retention
        self.by_ip = {}

    def observe(self, event):
        if (event.get("type"), event.get("provider"), event.get("event_id")) != (
            "dns", "Microsoft-Windows-DNS-Client", 3008
        ):
            return
        payload = event.get("payload") or {}
        domain = host_name(payload.get("QueryName", "").strip())
        if not domain or payload.get("QueryStatus", "0") not in ("0", "0x0", "0x00000000", 0):
            return
        timestamp = utc(event["utc"])
        entry = (timestamp, event.get("proc") or "", domain)
        addresses = set()
        for field in payload.get("QueryResults", "").split(";"):
            typed = re.match(r"\s*type:\s*(\d+)\s+(.+)", field, re.IGNORECASE)
            if typed:
                if typed[1] not in ("1", "28"):
                    continue
                field = typed[2]
            for token in re.split(r"[\s,]+", field):
                ip = parse_ip(token.strip("[]"))
                if ip is not None:
                    addresses.add(ip)
        for ip in addresses:
            insort(self.by_ip.setdefault(ip, []), entry)
        return timestamp, addresses

    def lookup(self, ip, proc, end, through=None):
        entries = self.by_ip.get(ip, ())
        first = bisect_left(entries, (end - self.retention,))
        upper = end if through is None else through + timedelta.resolution
        after = bisect_left(entries, (upper,))
        if first == after:
            return []
        own = {domain for _, owner, domain in entries[first:after] if proc and owner == proc}
        if own:
            return sorted(own)
        newest = entries[after - 1][0]
        first = bisect_left(entries, (newest,), first, after)
        return sorted({domain for _, _, domain in entries[first:after]})

    def timestamps_after(self, ip, cutoff):
        entries = self.by_ip.get(ip, ())
        after = bisect_left(entries, (cutoff + timedelta.resolution,))
        for index in range(after, len(entries)):
            yield entries[index][0]

    def prune(self, through):
        cutoff = through - self.retention
        for ip, entries in list(self.by_ip.items()):
            first = bisect_left(entries, (cutoff,))
            if first == len(entries):
                del self.by_ip[ip]
            elif first:
                del entries[:first]


class SniCandidates:
    """Index nearby client handshakes by peer and, when available, local endpoint."""

    def __init__(self):
        self.by_peer = defaultdict(list)
        self.seen = set()

    @staticmethod
    def record(event):
        try:
            when = utc(event["utc"])
            remote = parse_ip(event["remote_ip"])
            local = parse_ip(event["local_ip"])
            local_port, remote_port = event["local_port"], event["remote_port"]
            name = server_name(event["sni_host"])
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            return None
        if not (remote and local and name and all(type(p) is int and 0 < p <= 65535 for p in (local_port, remote_port))):
            return None
        peer = str(remote), remote_port
        entry = (when, str(local), local_port, name)
        return peer, entry

    def observe(self, event):
        key = self.record(event)
        if key is None:
            return
        if key in self.seen:
            return
        peer, entry = key
        self.seen.add(key)
        insort(self.by_peer[peer], entry)

    def lookup(self, row, start, end):
        if (row.get("proto") or "").casefold() != "tcp":
            return None
        remote = row["remote"]
        ip = remote_ip(remote)
        if ip is None:
            return None
        local = row.get("local")
        local_ip = remote_ip(local) if local else None
        port = row.get("local_port") or (endpoint_port(local) if local else None)
        entries = self.by_peer.get((str(ip), endpoint_port(remote)), ())
        first = bisect_left(entries, (start,))
        after = bisect_left(entries, (end,), first)
        matches = {(address, source_port, name) for _, address, source_port, name in entries[first:after]
                   if (not port or port == source_port) and (local_ip is None or str(local_ip) == address)}
        return next(iter(matches))[2] if len(matches) == 1 else None


@dataclass(frozen=True)
class TargetMatch:
    category: str = UNCLASSIFIED
    method: str | None = None
    pending: bool = False


class Targets:
    def __init__(self, records):
        self.entries = []
        self.local = ()
        for record in records:
            category = record["category"]
            tools = record["tools"]
            if category not in (*ALLOWED, UNCLASSIFIED) or not isinstance(tools, list) or not tools:
                raise ValueError(f"名单分类或 tools 无效 {record!r}")
            host = host_name(record["host"]) if "host" in record else None
            network = ipaddress.ip_network(record["cidr"]) if "cidr" in record else None
            if bool(host) == bool(network) or host == ".":
                raise ValueError("名单条目必须指定一个域名、域名后缀或 CIDR")
            expires = utc(record["expires_at"]) if record["expires_at"] else None
            self.entries.append((category, set(tools), host, network, expires))

    def match(self, tool, domains, ip, end):
        domains = [host_name(domain) for domain in domains]
        matches = []
        for category, tools, host, network, expires in (*self.entries, *self.local):
            if "*" not in tools and tool not in tools:
                continue
            if host is not None:
                matches_host = any(
                    domain == host or (host.startswith(".") and (domain == host[1:] or domain.endswith(host)))
                    for domain in domains
                )
                if not matches_host:
                    continue
                method = "域名候选命中"
            else:
                if ip is None or ip not in network:
                    continue
                method = "候选命中"
            expired = expires is not None and expires <= end
            matches.append(TargetMatch(UNCLASSIFIED if expired else category, method, expired))

        def precedence(match):
            return (match.category == UNCLASSIFIED, match.method == "候选命中", not match.pending)

        return min(matches, key=precedence, default=TargetMatch())
