"""Install temporary, program-scoped Windows outbound block rules."""

import atexit
import base64
import ctypes
import ipaddress
import json
import logging
import ntpath
import os
import re
import socket
import subprocess
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from queue import Empty, Queue
from threading import Event, RLock, Thread
from time import monotonic
from uuid import UUID, uuid4


GROUP = "AiUploadMonitor-Block"
PREFIX = "AIUM-BLOCK-"
DEFAULT_TTL = 900
MAX_TTL = 3600
LOG = logging.getLogger(__name__)


def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("目标必须是单个 IP 地址")
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def program_path(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z]:\\[^*?"<>|:\x00-\x1f]+', value):
        raise ValueError("需要本机可执行程序的绝对路径")
    path = Path(value).resolve(strict=True)
    if path.suffix.lower() != ".exe" or not path.is_file():
        raise ValueError("程序路径须指向现有 .exe 文件")
    return str(path)


def resolve_host(host):
    return {address(info[4][0]) for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}


def pid_program(pid):
    if type(pid) is not int or not 0 < pid < 2 ** 32:
        raise ValueError("受保护 PID 无效")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.QueryFullProcessImageNameW.argtypes = (ctypes.c_void_p, ctypes.c_ulong, ctypes.c_wchar_p,
                                                ctypes.POINTER(ctypes.c_ulong))
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        path = ctypes.create_unicode_buffer(32768)
        size = ctypes.c_ulong(len(path))
        if not kernel.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return path.value
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def controller_lock():
    """Hold a machine-wide handle while the production firewall group is managed."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.CreateMutexW(None, False, r"Global\AiUploadMonitor-Block")
    error = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(error)
    try:
        if error == 183:
            raise OSError("已有网页实例负责管理本工具的防火墙规则")
        yield
    finally:
        kernel.CloseHandle(handle)


@dataclass(frozen=True)
class Rule:
    name: str
    group: str
    program: str
    remote: str
    expires_at: datetime
    remote_ports: tuple = ()
    protocol: int | None = None


class Protection:
    def __init__(self, *, programs=(), pids=(), hosts=(), addresses=(),
                 canonical=program_path, resolve=resolve_host, lookup_pid=pid_program):
        self.canonical = canonical
        self.programs = {self.key(path) for path in programs}
        self.programs.update(self.key(lookup_pid(pid)) for pid in pids)
        self.hosts = {host.casefold().rstrip(".") for host in hosts}
        if any(not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) for host in self.hosts):
            raise ValueError("受保护目标须填写完整域名")
        self.addresses = {address(ip) for ip in addresses}
        self.resolve = resolve

    def key(self, path):
        return ntpath.normcase(self.canonical(path))

    def check(self, path, remote, domains):
        if ntpath.normcase(path) in self.programs:
            raise ValueError("规则将作用于受保护主会话的程序路径（包括其当前和后续目标）")
        if remote in self.addresses or self.hosts.intersection(host.casefold().rstrip(".") for host in domains):
            raise ValueError("目标属于受保护主会话")
        for host in sorted(self.hosts):
            try:
                peers = self.resolve(host)
                if not peers:
                    raise OSError("无地址")
            except OSError as exc:
                raise ValueError(f"无法核实受保护域名 {host} 的地址") from exc
            if remote in peers:
                raise ValueError(f"目标 IP 与受保护域名 {host} 共用")


class PowerShellBackend:
    """Pass data separately from executable PowerShell code."""

    OWNED = """
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
    $_.Group -ceq $d.group -and $_.Name.StartsWith($d.prefix, [StringComparison]::Ordinal)
}
"""

    def __init__(self, *, group=GROUP, prefix=PREFIX):
        self.group, self.prefix = group, prefix

    def run(self, script, **values):
        data = base64.b64encode(json.dumps(dict(group=self.group, prefix=self.prefix, **values)).encode("ascii"))
        script = ("$ErrorActionPreference = 'Stop'\n"
                  "$payload = [Console]::In.ReadToEnd()\n"
                  "$d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json\n"
                  + script)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        try:
            result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                    input=data, capture_output=True, timeout=20,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise OSError("防火墙操作失败，请检查管理员权限与 Windows 防火墙服务") from exc
        return result.stdout.decode("ascii", errors="replace").strip()

    def install(self, rule):
        if rule.group != self.group or not rule.name.startswith(self.prefix):
            raise ValueError("规则不属于本工具")
        values = asdict(rule)
        values.pop("group")
        values.pop("remote_ports")
        values.pop("protocol")
        values["expires_at"] = rule.expires_at.isoformat()
        self.run("""
New-NetFirewallRule -PolicyStore PersistentStore -Name $d.name -DisplayName $d.name -Group $d.group `
    -Direction Outbound -Action Block -Enabled True -Profile Any -Program $d.program `
    -RemoteAddress $d.remote -Description ("AI Upload Monitor UTC expiry " + $d.expires_at) | Out-Null
""", **values)

    def names(self):
        return self.run(self.OWNED.rstrip() + " | ForEach-Object { $_.Name }").split()

    def remove(self, names):
        if names:
            self.run("$owned = @(" + self.OWNED + ")\n" +
                     "$owned | Where-Object { $d.names -ccontains $_.Name } | Remove-NetFirewallRule",
                     names=list(names))

    def blocked_connections(self, names, since):
        return json.loads(self.run("""
$queryErrors = @()
$start = [DateTimeOffset]::Parse($d.since).LocalDateTime
$rows = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=5157; StartTime=$start } `
    -ErrorAction SilentlyContinue -ErrorVariable queryErrors | ForEach-Object {
    $record = $_
    $fields = @{}
    foreach ($field in ([xml]$record.ToXml()).Event.EventData.Data) {
        $fields[$field.GetAttribute('Name')] = $field.InnerText
    }
    if ($d.names -contains $fields['FilterOrigin']) {
        @{
            record = [string]$record.RecordId
            utc = $record.TimeCreated.ToUniversalTime().ToString('o')
            name = $fields['FilterOrigin']
            remote = $fields['DestAddress']
        }
    }
})
foreach ($failure in $queryErrors) {
    if ($failure.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw $failure }
}
ConvertTo-Json -InputObject $rows -Compress
""", names=list(names), since=since.isoformat()))


class WfpBackend:
    """Own one dynamic session. An uncertain pipe exchange ends the session."""

    def __init__(self, executable, *, popen=subprocess.Popen, run=subprocess.run, timeout=20):
        self.executable = str(Path(executable).resolve())
        self.popen, self.run, self.timeout = popen, run, timeout
        self.process = None
        self.lock = RLock()
        self.session_lost = False

    @staticmethod
    def _options():
        return dict(encoding="utf-8", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    @staticmethod
    def _decode(line):
        reply = json.loads(line)
        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise ValueError("无效的 WFP JSON 响应")
        return reply

    def _end_process(self, *, lost, worker=None):
        process = self.process
        if process is None:
            return
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                if process.poll() is None:
                    raise
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired as exc:
            raise OSError("无法确认 WfpBlocker 已退出") from exc
        self.process = None
        self.session_lost |= lost
        if worker is not None:
            worker.join(timeout=1)
        if worker is None or not worker.is_alive():
            for pipe in (process.stdin, process.stdout):
                with suppress(OSError):
                    pipe.close()

    def _running(self):
        if self.process is not None and self.process.poll() is not None:
            self._end_process(lost=True)
        return self.process is not None

    def take_session_loss(self):
        with self.lock:
            self._running()
            lost = self.session_lost
            self.session_lost = False
            return lost

    def discard_session(self):
        with self.lock:
            self._end_process(lost=True)

    def _request(self, op, *, start=False, **fields):
        with self.lock:
            if not self._running():
                if not start:
                    return {"ok": True, "filters": []}
                self.process = self.popen([self.executable, "serve"], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, **self._options())
            process = self.process
            payload = json.dumps(dict(op=op, **fields), ensure_ascii=True)
            result = Queue(maxsize=1)

            def exchange():
                try:
                    # Read the error line even if the helper exited during startup.
                    try:
                        process.stdin.write(payload + "\n")
                        process.stdin.flush()
                    except (BrokenPipeError, OSError):
                        pass
                    result.put(self._decode(process.stdout.readline()))
                except (OSError, ValueError) as exc:
                    result.put(exc)

            worker = Thread(target=exchange, name="wfp-json", daemon=True)
            worker.start()
            try:
                reply = result.get(timeout=self.timeout)
                if isinstance(reply, Exception):
                    raise reply
            except (Empty, OSError, ValueError) as exc:
                self._end_process(lost=True, worker=worker)
                raise OSError(f"WFP {op} 通信失败，动态会话已结束") from exc
            if not reply["ok"]:
                if reply.get("fatal"):
                    self._end_process(lost=True, worker=worker)
                raise OSError(reply.get("error") or f"WFP {op} 失败")
            return reply

    def _filters(self, reply):
        try:
            rows = reply["filters"]
            if not isinstance(rows, list):
                raise ValueError
            keys = set()
            for row in rows:
                key = UUID(row["filter_key"])
                if (not key.int or key in keys or not isinstance(row["name"], str)
                        or not 0 < int(row["filter_id"]) < 2 ** 64):
                    raise ValueError
                keys.add(key)
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            self._end_process(lost=True)
            raise OSError("WFP 返回的过滤器标识无效") from exc
        return rows

    def install_batch(self, rules):
        with self.lock:
            payload = [dict(name=rule.name, program=rule.program, remote=rule.remote,
                            remote_ports=rule.remote_ports, protocol=rule.protocol) for rule in rules]
            filters = self._filters(self._request("install", start=True, rules=payload))
            expected = {rule.name: max(1, len(set(rule.remote_ports))) *
                        (2 if ipaddress.ip_address(rule.remote).version == 4 else 1) for rule in rules}
            for row in filters:
                if row["name"] not in expected or not all(row.get(key) for key in (
                        "application", "remote", "valid_from_utc")):
                    self._end_process(lost=True)
                    raise OSError("WFP 返回的安装记录不完整")
                expected[row["name"]] -= 1
            if any(expected.values()):
                self._end_process(lost=True)
                raise OSError("WFP 未确认全部过滤器已安装")
            return filters

    def names(self):
        with self.lock:
            return list(dict.fromkeys(row["name"] for row in self._filters(self._request("list"))))

    def remove(self, names):
        with self.lock:
            names = set(names)
            if names:
                keys = [row["filter_key"] for row in self._filters(self._request("list")) if row["name"] in names]
                if keys:
                    self._request("remove", filter_keys=keys)

    def audit(self, filters, since):
        payload = json.dumps(dict(filters=filters, since=since.isoformat()))
        try:
            result = self.run([self.executable, "audit"], input=payload, capture_output=True,
                              timeout=self.timeout, **self._options())
            reply = self._decode(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raise OSError("读取安全事件 5157 失败") from exc
        if not reply["ok"] or result.returncode != 0:
            raise OSError(reply.get("error") or "读取安全事件 5157 失败")
        return reply

    def close(self):
        with self.lock:
            if not self._running():
                return
            try:
                self._request("quit")
                if self.process is not None:
                    self.process.wait(timeout=5)
            finally:
                self._end_process(lost=False)


class Blocker:
    """Serialize dispositions and keep retrying removal of expired rules."""

    def __init__(self, backend, protection, *, log=None, group=GROUP, prefix=PREFIX,
                 clock=monotonic, poll=1):
        self.backend, self.protection, self.log = backend, protection, log
        self.wfp = isinstance(backend, WfpBackend)
        self.group, self.prefix = group, prefix
        self.clock, self.poll = clock, poll
        self.active = {}
        self.lock = RLock()
        self.audit_lock = RLock()
        self.stop = Event()
        self.worker = None
        self.audit_worker = None
        self.recently_removed = {}
        self.wfp_filters = {}
        self.audit_cursor = datetime.now(timezone.utc)
        self.audit_seen = {}

    def __enter__(self):
        atexit.register(self.close)
        self.worker = Thread(target=self._expire, name="firewall-expiry", daemon=True)
        self.worker.start()
        if self.log is not None and (self.wfp or hasattr(self.backend, "blocked_connections")):
            self.audit_worker = Thread(target=self._watch_audit, name="firewall-audit", daemon=True)
            self.audit_worker.start()
        return self

    def __exit__(self, *_):
        self.close()

    def _event(self, action, target, reason, *, effective, rules=(), **extra):
        if self.log is not None:
            names = [rule.name if isinstance(rule, Rule) else rule for rule in rules]
            if self.wfp:
                filters = [row for name in names for row in self.wfp_filters.get(name, ())]
                if filters:
                    extra["wfp_filters"] = filters
            self.log(action, target, reason, effective=effective,
                     rule_name=", ".join(names),
                     expires_at=max((rule.expires_at for rule in rules if isinstance(rule, Rule)), default=None),
                     **extra)

    def install(self, requests, ttl=DEFAULT_TTL, *, source_id=None, remote_ports=(), protocol=None):
        """Each request supplies (executable, single IP, observed domain candidates)."""
        requests = tuple(requests)
        with self.lock:
            rules = []
            attempted = []
            target = ", ".join(str(remote) for _, remote, _ in requests)
            try:
                self._check_wfp_session()
                if self.stop.is_set():
                    raise ValueError("阻断控制器已停止")
                if type(ttl) is not int or not 1 <= ttl <= MAX_TTL or not requests:
                    raise ValueError(f"至少需要一条规则，有效期须为 1 至 {MAX_TTL} 秒")
                remote_ports = tuple(remote_ports)
                if (remote_ports or protocol is not None) and not self.wfp:
                    raise ValueError("端口和协议条件需要 WFP 后端")
                if protocol is not None and (type(protocol) is not int or not 0 <= protocol <= 255):
                    raise ValueError("协议须为 0 至 255 的 IP 协议号")
                if remote_ports and (protocol not in (6, 17) or
                                     any(type(port) is not int or not 1 <= port <= 65535 for port in remote_ports)):
                    raise ValueError("端口须为 1 至 65535，且须指定 TCP 或 UDP")
                expires = datetime.now(timezone.utc) + timedelta(seconds=ttl)
                deadline = self.clock() + ttl
                for executable, remote, domains in requests:
                    path, remote = self.protection.canonical(executable), address(remote)
                    self.protection.check(path, remote, domains)
                    rules.append(Rule(self.prefix + uuid4().hex, self.group, path, remote, expires,
                                      remote_ports, protocol))
                if self.wfp:
                    filters = self.backend.install_batch(rules)
                    attempted = [rule.name for rule in rules]
                    self.active.update((rule.name, (rule, deadline)) for rule in rules)
                    for row in filters:
                        self.wfp_filters.setdefault(row["name"], []).append(row)
                else:
                    for rule in rules:
                        attempted.append(rule.name)
                        self.active[rule.name] = (rule, deadline)
                        self.backend.install(rule)
                if not set(attempted).issubset(self.backend.names()):
                    raise OSError("防火墙未确认全部规则已安装")
                if deadline <= self.clock():
                    raise ValueError("规则安装耗时已超过有效期")
                self._event("block_target", target, "出站规则已安装", effective=True, rules=rules,
                            program=", ".join(dict.fromkeys(rule.program for rule in rules)), source_id=source_id)
            except Exception as exc:
                try:
                    self._remove(attempted)
                except OSError as rollback:
                    for name in attempted:
                        if name in self.active:
                            self.active[name] = (self.active[name][0], self.clock())
                    self._event("block_target", target, "安装失败且回滚未完成", effective=False, rules=rules,
                                source_id=source_id)
                    raise OSError("安装失败且回滚未完成，后台将重试清理") from rollback
                self._event("block_target", target, str(exc), effective=False, rules=rules, source_id=source_id)
                raise
            return rules

    def _remove(self, names):
        if names:
            self.backend.remove(names)
            if set(names).intersection(self.backend.names()):
                raise OSError("仍有本工具规则未清理")
            self._retire(names)

    def _retire(self, names):
        now = datetime.now(timezone.utc)
        for name in names:
            state = self.active.pop(name, None)
            if name in self.wfp_filters:
                self.wfp_filters[name] = [dict(row, valid_to_utc=now.isoformat()) for row in self.wfp_filters[name]]
            if state and self.log is not None:
                self.recently_removed[name] = (state[0], now + timedelta(seconds=45))
            elif self.log is None:
                self.wfp_filters.pop(name, None)

    def _check_wfp_session(self):
        if self.wfp and self.backend.take_session_loss() and self.active:
            rules = [rule for rule, _ in self.active.values()]
            self._retire([rule.name for rule in rules])
            self._event("wfp_session_ended", self.group, "WfpBlocker 已退出，动态规则已失效",
                        effective=True, rules=rules)

    def rollback_all(self, reason="用户撤销全部防火墙规则"):
        with self.lock:
            names = []
            try:
                self._check_wfp_session()
                names = list(self.backend.names())
                self._remove(names)
                if self.backend.names():
                    raise OSError("仍有本工具规则未清理")
                self._check_wfp_session()
            except OSError as exc:
                self._event("rollback_all", self.group, str(exc), effective=False, rules=names)
                raise
            self._event("rollback_all", self.group, reason, effective=True, rules=names)
            return len(names)

    def allow(self, executable, remote, entry, *, source_id=None):
        with self.lock:
            rules = []
            try:
                self._check_wfp_session()
                if executable and remote:
                    # Use the captured path, also allowing removal after the executable has exited or moved.
                    try:
                        path = self.protection.key(executable)
                    except OSError:
                        path = ntpath.normcase(executable)
                    rules = [rule for rule, _ in self.active.values()
                             if ntpath.normcase(rule.program) == path
                             and rule.remote == remote]
                    self._remove([rule.name for rule in rules])
            except OSError as exc:
                self._event("allow_target", entry["target"], str(exc), effective=False, rules=rules,
                            program=executable, source_id=source_id)
                raise
            self._event("allow_target", entry["target"], "已加入本机名单", effective=True, rules=rules,
                        allow=entry, program=executable, source_id=source_id)
            return len(rules)

    def expire_due(self):
        with self.lock:
            self._check_wfp_session()
            rules = [rule for rule, deadline in self.active.values() if deadline <= self.clock()]
            if rules:
                try:
                    self._remove([rule.name for rule in rules])
                except OSError:
                    if not self.wfp:
                        raise
                    # An expired rule must not outlive a failed deletion.
                    self.backend.discard_session()
                    self._check_wfp_session()
                else:
                    self._event("expire_rules", self.group, "规则到期", effective=True, rules=rules)
            return len(rules)

    def _expire(self):
        while not self.stop.wait(self.poll):
            try:
                self.expire_due()
            except Exception:
                LOG.exception("清理到期防火墙规则失败")

    def collect_audit(self):
        if self.log is None:
            return
        with self.audit_lock:
            self._collect_audit()

    def _collect_audit(self):
        now = datetime.now(timezone.utc)
        with self.lock:
            self._check_wfp_session()
            for name, (_, until) in self.recently_removed.items():
                if until <= now:
                    self.wfp_filters.pop(name, None)
            self.recently_removed = {name: state for name, state in self.recently_removed.items() if state[1] > now}
            candidates = {name.casefold(): rule for name, (rule, _) in
                          (self.recently_removed | self.active).items()}
            filters = [row for rule in candidates.values() for row in self.wfp_filters.get(rule.name, ())]
        if filters:
            self._collect_wfp_audit(filters, candidates, now)
        elif candidates and not self.wfp:
            events = self.backend.blocked_connections(candidates, self.audit_cursor)
            for item in events:
                rule = candidates.get(item["name"].casefold())
                event_id = item["record"]
                if rule is None or event_id in self.audit_seen or rule.remote != address(item["remote"]):
                    continue
                self.log("firewall_block", rule.remote, "Windows 审计 5157 确认连接被拒",
                         effective=True, rule_name=rule.name, expires_at=rule.expires_at,
                         program=rule.program, source_id=event_id, when=item["utc"])
                self.audit_seen[event_id] = now
        self.audit_cursor = now - timedelta(seconds=15)
        self.audit_seen = {key: at for key, at in self.audit_seen.items() if at >= self.audit_cursor}

    def _collect_wfp_audit(self, filters, candidates, now):
        result = self.backend.audit(filters, self.audit_cursor)
        by_key = {(row["filter_key"], str(row["filter_id"])): row for row in filters}
        for match in result["matches"]:
            event = match["event"]
            identity = by_key.get((match["filter_key"], str(event["filter_id"])))
            rule = candidates.get(match["name"].casefold())
            key = (event["record"], event["utc"])
            if identity is None or rule is None or identity["name"] != rule.name or key in self.audit_seen:
                continue
            self.log("firewall_block", event["dest_address"], "Windows 审计 5157 确认 WFP 连接被拒",
                     effective=True, rule_name=rule.name, expires_at=rule.expires_at,
                     program=rule.program, source_id=event["record"], when=event["utc"],
                     wfp_filters=[identity], wfp_audit=event)
            self.audit_seen[key] = now

    def _watch_audit(self):
        failed = False
        while not self.stop.wait(5):
            try:
                self.collect_audit()
                failed = False
            except Exception:
                if not failed:
                    LOG.exception("读取 Windows 防火墙阻断审计失败")
                failed = True

    def close(self):
        self.stop.set()
        if self.worker:
            self.worker.join()
        with self.lock:
            try:
                self._check_wfp_session()
            except Exception:
                LOG.exception("记录 WFP 会话退出失败")
            if self.active:
                try:
                    names = list(self.active)
                    self._remove(names)
                    self._event("rollback_all", self.group, "退出时清理本进程安装的规则",
                                effective=True, rules=names)
                except Exception:
                    LOG.exception("退出时清理防火墙规则失败")
            if self.wfp:
                try:
                    self.backend.close()
                    if self.active:
                        rules = [rule for rule, _ in self.active.values()]
                        self._retire([rule.name for rule in rules])
                        self._event("rollback_all", self.group, "动态会话退出后清理规则", effective=True, rules=rules)
                except Exception:
                    LOG.exception("关闭 WFP 动态会话失败")
        if self.audit_worker:
            self.audit_worker.join()
            self.audit_worker = None
            try:
                self.collect_audit()
            except Exception:
                LOG.exception("退出时读取 Windows 防火墙阻断审计失败")
        atexit.unregister(self.close)
