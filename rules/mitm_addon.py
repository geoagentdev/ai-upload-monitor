"""Summary-only mitmdump adapter for outbound workspace content audits."""

import asyncio
import json
import logging
import os
from collections import Counter
from pathlib import Path
from uuid import uuid4

if __package__ == "rules":
    from . import content_fingerprint as fingerprint
else:
    import content_fingerprint as fingerprint


LOG = logging.getLogger(__name__)


def block_selector(value):
    kind, _, selector = value.partition("=")
    if kind == "file" and selector:
        path = Path(selector).resolve(strict=True)
        if path.is_file():
            return f"file={os.path.normcase(str(path))}"
    if kind == "credential" and selector in dict(fingerprint.KNOWN_CREDENTIALS):
        return value
    raise ValueError("阻断项须为 file=现有文件 或 credential=已知高危凭据类型")


def forbidden():
    from mitmproxy import http

    return http.Response.make(403, b'{"error":"blocked_by_ai_upload_monitor"}',
                              {"Content-Type": "application/json", "Cache-Control": "no-store"})


def merge_findings(results):
    sources, credentials = {}, {}
    for result in results:
        for source in result["sources"]:
            key = (source["path"], source["part"], source["token_start"], source["request_token_start"])
            sources[key] = source
        for credential in result["credentials"]:
            key = (credential["rule"], credential["part"], credential["char_start"], credential["length"])
            if key not in credentials:
                credentials[key] = dict(credential, sources=[])
            locations = credentials[key]["sources"]
            locations.extend(source for source in credential["sources"] if source not in locations)
    return dict(sources=list(sources.values()), credentials=list(credentials.values()))


class AuditAddon:
    """Flow hooks that can be exercised using ordinary Python objects."""

    def __init__(self, workspaces, events, *, proxy_instance, tool, proc, stats=None,
                 max_body_bytes=fingerprint.DEFAULT_BODY_LIMIT, exclude=(), block_rules=(),
                 block_log=None, http_denial=forbidden):
        self.events = Path(events).resolve()
        self.stats = Path(stats).resolve() if stats else None
        if self.events == self.stats:
            raise ValueError("审计事件和统计输出须使用不同文件")
        self.identity = dict(proxy_instance=proxy_instance, tool=tool, proc=proc)
        for value in self.identity.values():
            fingerprint.summary_text(value)
        self.limit = max_body_bytes
        self.block_rules = {block_selector(rule) for rule in block_rules}
        if self.block_rules and block_log is None:
            raise ValueError("启用代理阻断需要指定处置日志库")
        self.block_log, self.http_denial = block_log, http_denial
        self.decode_failures = Counter()
        self.tunnels = Counter()
        self.audit_errors = 0
        self._opaque_clients = set()
        excluded = {self.events, self.stats, *exclude}

        def excluded_path(path):
            name = path.name.casefold()
            return path in excluded or name == "out" or name.startswith((".venv", "mitmproxy-ca"))

        config = fingerprint.AuditConfig(max_body_bytes=self.limit)
        roots = dict.fromkeys(Path(path).resolve(strict=True) for path in workspaces)
        if not roots:
            raise ValueError("至少指定一个审计工作区")
        self.indexes = [fingerprint.WorkspaceIndex(root, config, exclude=excluded_path, absolute_paths=True)
                        for root in roots]
        for rule in self.block_rules:
            kind, _, path = rule.partition("=")
            if kind == "file" and (excluded_path(Path(path)) or not any(Path(path).is_relative_to(root) for root in roots)):
                raise ValueError(f"阻断文件须位于可审计工作区中 {path}")
        for index in self.indexes:
            index.refresh()
        self.events.parent.mkdir(parents=True, exist_ok=True)
        if self.stats:
            self.stats.parent.mkdir(parents=True, exist_ok=True)
        self.events.touch()

    def _audit(self, flow, analyze, deny):
        try:
            result = merge_findings(analyze(index) for index in self.indexes)
            host, port = flow.request.host, flow.request.port
            if ":" in host:
                host = f"[{host}]"
            event = fingerprint.content_match_event(result, flow_id=flow.id, target_host=f"{host}:{port}",
                                                    **self.identity)
        except fingerprint.RequestDecodeError as exc:
            self.decode_failures[str(exc)] += 1
            return
        except Exception:
            self.audit_errors += 1
            LOG.warning("P3b 内容审计失败")
            return
        if not event:
            return
        if self.block_rules:
            files = {f'file={os.path.normcase(os.path.normpath(source["path"]))}'
                     for source in event["sources"]}
            credentials = {f'credential={hit["rule"]}' for hit in event["credentials"]}
            hits = self.block_rules.intersection(files | credentials)
            if hits:
                deny()
                try:
                    self.block_log("proxy_block", event["target_host"], "命中已启用的内容阻断规则",
                                   effective=True, rule_name=", ".join(sorted(hits)), source_id=flow.id)
                except Exception:
                    self.audit_errors += 1
                    LOG.exception("代理处置日志写入失败")
        try:
            with self.events.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(event, ensure_ascii=True) + "\n")
        except OSError:
            self.audit_errors += 1
            LOG.warning("内容审计日志写入失败")

    def request(self, flow):
        request = flow.request
        if request.method == "CONNECT":
            return
        body = request.raw_content
        if body is None and request.stream:
            self.decode_failures["streamed_body"] += 1
        if body:
            self._audit(flow, lambda index: index.audit_request(
                body, content_type=request.headers.get("content-type"),
                content_encoding=request.headers.get("content-encoding"), strict=True),
                lambda: setattr(flow, "response", self.http_denial()))

    def websocket_message(self, flow):
        message = flow.websocket.messages[-1]
        if not (message.from_client and message.is_text):
            return
        try:
            if len(message.content) > self.limit:
                raise fingerprint.RequestDecodeError("websocket_limit")
            text = message.content.decode("utf-8")
            if fingerprint.NON_TEXT.search(text):
                raise UnicodeError
        except UnicodeError:
            self.decode_failures["websocket_encoding"] += 1
            return
        except fingerprint.RequestDecodeError as exc:
            self.decode_failures[str(exc)] += 1
            return
        self._audit(flow, lambda index: index.audit_websocket(text, outbound=True), lambda: message.drop())

    def _opaque(self, client, reason):
        if client.id not in self._opaque_clients:
            self._opaque_clients.add(client.id)
            self.tunnels[reason] += 1

    def next_layer(self, data):
        from mitmproxy.proxy.layers.tcp import TCPLayer

        client = data.context.client
        if isinstance(data.layer, TCPLayer) and not client.tls_established and data.context.server.address:
            self._opaque(client, "opaque_tcp")

    def tls_failed_client(self, data):
        self._opaque(data.context.client, "tls_client_failed")

    def tls_failed_server(self, data):
        self._opaque(data.context.client, "tls_upstream_failed")

    def client_disconnected(self, client):
        self._opaque_clients.discard(client.id)

    def finish(self, *, process=None):
        if self.stats:
            summary = dict(**self.identity, decode_failures=dict(self.decode_failures),
                           undecoded_tunnels=dict(self.tunnels), audit_errors=self.audit_errors)
            if process:
                summary["process"] = process
            self.stats.write_text(json.dumps(summary, ensure_ascii=True) + "\n", encoding="utf-8")


OPTIONS = {
    "workspaces": ("", "Workspace directories separated by the OS path separator"),
    "events": ("out/p3b/events.jsonl", "Content match JSONL output"),
    "stats": ("", "Decode and opaque tunnel counters JSON output"),
    "proxy_instance": ("", "Proxy instance identifier"),
    "tool": ("mitmdump", "Tool name"),
    "proc": ("", "Tool process instance identifier"),
    "max_body_bytes": (fingerprint.DEFAULT_BODY_LIMIT, "Maximum audited request or message bytes"),
}


class MitmdumpAddon:
    def __init__(self):
        self.addons = []
        self.control = None
        self.stop_task = None

    def load(self, loader):
        for key, (default, description) in OPTIONS.items():
            typ = type(default)
            value = typ(os.environ.get(f"P3B_{key.upper()}", default))
            loader.add_option(f"p3b_{key}", typ, value, description)

    def running(self):
        from mitmproxy import ctx

        settings = {key: getattr(ctx.options, f"p3b_{key}") for key in OPTIONS}
        roots = [path for path in settings.pop("workspaces").split(os.pathsep) if path]
        settings["proxy_instance"] = settings["proxy_instance"] or uuid4().hex
        settings["proc"] = settings["proc"] or settings["proxy_instance"]
        confdir = Path(ctx.options.confdir).expanduser().resolve()
        control = os.environ.get("P3B_CONTROL_DIR")
        if control:
            self.control = Path(control)
        excluded = [confdir, self.control]
        rules = json.loads(os.environ.get("P5A_BLOCK_RULES", "[]"))
        if rules:
            from storage import BlockJournal

            journal = BlockJournal(os.environ["P5A_BLOCK_DB"])
            excluded.extend((journal.path, journal.log_path, Path(str(journal.path) + "-wal"),
                             Path(str(journal.path) + "-shm")))
            settings.update(block_rules=rules, block_log=journal.record)
        self.audit = AuditAddon(roots, exclude=excluded, **settings)
        self.addons = [self.audit]
        if self.control:
            [(host, port)] = ctx.master.addons.get("proxyserver").listen_addrs()
            if host != "127.0.0.1":
                raise ValueError("P3b 启动器只接受 127.0.0.1 监听")
            (self.control / "ready").write_text(str(port), encoding="ascii")
            self.stop_task = asyncio.create_task(self._wait_for_stop(ctx.master))

    async def _wait_for_stop(self, master):
        while not (self.control / "stop").exists():
            await asyncio.sleep(0.05)
        master.shutdown()

    def done(self):
        if self.stop_task:
            self.stop_task.cancel()
        if self.addons:
            process = None
            if self.control and (self.control / "process.json").exists():
                process = json.loads((self.control / "process.json").read_text(encoding="ascii"))
            self.audit.finish(process=process)
            if self.control:
                (self.control / "finished").touch()


addons = [MitmdumpAddon()]
