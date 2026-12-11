"""Run one command with a dedicated loopback mitmdump and process-local trust."""

import argparse
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

from content_fingerprint import DEFAULT_BODY_LIMIT, is_link
from mitm_addon import block_selector
from storage import DatabaseACL


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "out" / "p3b"
PRIVATE_KEYS = ("mitmproxy-ca.pem", "mitmproxy-ca.p12")
PUBLIC_CA = "mitmproxy-ca-cert.pem"
CA_ENV = {
    "node": "NODE_EXTRA_CA_CERTS",
    "ssl": "SSL_CERT_FILE",
    "requests": "REQUESTS_CA_BUNDLE",
    "curl": "CURL_CA_BUNDLE",
}


def find_mitmdump(override=None):
    executable = "mitmdump.exe" if os.name == "nt" else "mitmdump"
    scripts = "Scripts" if os.name == "nt" else "bin"
    requested = override or os.environ.get("P3B_MITMDUMP")
    if requested:
        found = shutil.which(requested)
        if not found:
            raise FileNotFoundError(f"找不到指定的 mitmdump {requested}")
        return Path(found).resolve()
    # A linked worktree shares the main worktree's existing virtual environment.
    checkout = ROOT.parent.parent / ROOT.parent.name.removesuffix("-wt")
    for candidate in (ROOT, checkout):
        path = candidate / ".venv-p3" / scripts / executable
        if path.is_file():
            return path
    found = shutil.which(executable)
    if found:
        return Path(found).resolve()
    raise FileNotFoundError("找不到 mitmdump，请使用 --mitmdump 或 P3B_MITMDUMP 指定")


def child_environment(port, ca, preset, no_proxy):
    proxy = f"http://127.0.0.1:{port}"
    overrides = {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy}
    if no_proxy:
        overrides["NO_PROXY"] = no_proxy
    if preset == "all":
        ca_variables = CA_ENV.values()
    elif preset == "none":
        ca_variables = ()
    else:
        ca_variables = (CA_ENV[preset],)
    overrides.update(dict.fromkeys(ca_variables, str(ca)))
    replaced = {*overrides, "ALL_PROXY", "NO_PROXY"}
    env = {key: value for key, value in os.environ.items() if key.upper() not in replaced}
    env.update(overrides)
    if os.name != "nt":
        env.update({key.lower(): overrides[key] for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")
                    if key in overrides})
    return env


def protect_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"CA 文件须为独立的普通文件 {path}")
    DatabaseACL().protect(path, strict=True)


@contextmanager
def protected_ca_dir(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if is_link(directory.lstat()):
        raise ValueError("CA 专用目录不能是链接或重解析点")
    if any(os.path.lexists(directory / name) for name in ("config.yaml", "config.yml")):
        raise ValueError("CA 专用目录不能含 mitmproxy 全局配置文件")
    DatabaseACL(inherit=True).protect(directory, strict=True)
    lock = directory / ".p3b-ca.lock"
    protect_file(lock)
    with lock.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Closing the handle releases the lock, including on exceptions.
        for name in (*PRIVATE_KEYS, PUBLIC_CA):
            protect_file(directory / name)
        yield directory / PUBLIC_CA


def wait_for_proxy(proxy, control, requested_port, timeout):
    deadline = monotonic() + timeout
    ready = control / "ready"
    while monotonic() < deadline:
        code = proxy.poll()
        if code is not None:
            raise RuntimeError(f"mitmdump 启动失败（退出码 {code}）")
        try:
            port = int(ready.read_text(encoding="ascii"))
            if not (0 < port <= 65535) or (requested_port and port != requested_port):
                raise ValueError("mitmdump 回报的端口无效")
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return port
        except (OSError, ValueError):
            sleep(0.05)
    raise RuntimeError("等待 mitmdump 与审计插件就绪超时")


def stop_proxy(proxy, control):
    if proxy.poll() is None:
        (control / "stop").touch()
        try:
            proxy.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait()
    return proxy.returncode == 0 and (control / "finished").is_file()


def run_proxy(args):
    mitmdump = find_mitmdump(args.mitmdump)
    executable = shutil.which(args.command[0])
    if executable is None:
        raise FileNotFoundError(f"找不到被测命令 {args.command[0]}")
    command = [executable, *args.command[1:]]
    instance = uuid4().hex
    proc = args.proc or f"p3b:{instance}"
    workspace = [path.resolve(strict=True) for path in args.workspace]
    if not all(path.is_dir() and os.pathsep not in str(path) for path in workspace):
        raise ValueError("工作区须为有效目录，路径中不能含平台路径列表分隔符")
    run_dir = DEFAULT_OUT / instance
    events = args.events.resolve() if args.events else run_dir / "events.jsonl"
    stats = args.stats.resolve() if args.stats else run_dir / "stats.json"
    confdir = args.confdir.expanduser().absolute()
    control = confdir / f"control-{instance}"
    if events == stats:
        raise ValueError("审计事件和统计输出须使用不同文件")
    if any(path.is_relative_to(confdir.resolve()) for path in (events, stats)):
        raise ValueError("审计文件须放在 CA 专用目录之外")
    rules = [block_selector(rule) for rule in args.block_rules]
    block_db = args.block_db.resolve()
    if rules:
        reserved = {Path(str(block_db) + suffix) for suffix in ("", "-wal", "-shm", ".block-actions.jsonl")}
        if reserved.intersection((events, stats)) or block_db.is_relative_to(confdir.resolve()):
            raise ValueError("阻断日志库须与审计输出及 CA 目录分开")

    tool = args.tool or Path(args.command[0]).name
    proxy_env = dict(os.environ, P3B_WORKSPACES=os.pathsep.join(map(str, workspace)), P3B_EVENTS=str(events),
                     P3B_STATS=str(stats), P3B_PROXY_INSTANCE=instance, P3B_TOOL=tool, P3B_PROC=proc,
                     P3B_MAX_BODY_BYTES=str(args.max_body_bytes), P3B_CONTROL_DIR=str(control),
                     P5A_BLOCK_RULES=json.dumps(rules), P5A_BLOCK_DB=str(block_db))
    cmd = [str(mitmdump), "--quiet", "--mode", "regular", "--listen-host", "127.0.0.1",
           "--listen-port", str(args.port), "--set", f"confdir={confdir}",
           "--set", "connection_strategy=lazy", "--set", "onboarding=false",
           "--set", f"stream_large_bodies={args.max_body_bytes}", "-s", str(ROOT / "rules" / "mitm_addon.py")]
    if args.upstream_ca:
        cmd.extend(["--set", f"ssl_verify_upstream_trusted_ca={args.upstream_ca.resolve(strict=True)}"])
    for pattern in args.ignore_host:
        cmd.extend(["--ignore-hosts", pattern])

    proxy = None
    control_created = False
    try:
        with protected_ca_dir(confdir) as ca:
            control.mkdir()
            control_created = True
            proxy = subprocess.Popen(cmd, env=proxy_env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            port = wait_for_proxy(proxy, control, args.port, args.startup_timeout)
            for name in PRIVATE_KEYS:
                path = confdir / name
                if not path.is_file():
                    raise RuntimeError(f"mitmdump 未生成 {name}")
                protect_file(path)
            if not ca.is_file():
                raise RuntimeError("mitmdump 未生成公开 CA 证书")

        started = datetime.now(timezone.utc).isoformat()
        child = subprocess.Popen(command, env=child_environment(port, ca, args.ca, args.no_proxy))
        try:
            (control / "process.json").write_text(json.dumps(dict(pid=child.pid, launch_utc=started)),
                                                  encoding="ascii")
            code = child.wait()
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait()
    finally:
        try:
            flushed = stop_proxy(proxy, control) if proxy is not None else False
        finally:
            if control_created:
                shutil.rmtree(control)
    if not flushed:
        raise RuntimeError("mitmdump 未完成审计统计刷新")
    return code


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", action="append", type=Path, required=True)
    parser.add_argument("--events", type=Path)
    parser.add_argument("--stats", type=Path)
    parser.add_argument("--confdir", type=Path, default=DEFAULT_OUT / "ca")
    parser.add_argument("--mitmdump")
    parser.add_argument("--tool")
    parser.add_argument("--proc")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--startup-timeout", type=float, default=30)
    parser.add_argument("--max-body-bytes", type=int, default=DEFAULT_BODY_LIMIT)
    parser.add_argument("--ca", choices=("all", *CA_ENV, "none"), default="all")
    parser.add_argument("--no-proxy", default="")
    parser.add_argument("--upstream-ca", type=Path)
    parser.add_argument("--ignore-host", action="append", default=[])
    parser.add_argument("--block-rules", action="append", default=[], metavar="file=PATH|credential=TYPE")
    parser.add_argument("--block-db", type=Path, default=ROOT / "out" / "monitor.db")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command.pop(0)
    if not args.command:
        parser.error("请在 -- 后指定被测命令")
    if not 0 <= args.port <= 65535 or args.startup_timeout <= 0 or args.max_body_bytes < 1:
        parser.error("代理端口须在 0–65535，启动超时和请求体上限须为正数")
    return args


def main(argv=None):
    try:
        return run_proxy(parse_args(argv))
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"P3b 启动器：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
