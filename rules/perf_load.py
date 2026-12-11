"""Generate IDE-like activity using synthetic files and IPv4 loopback only."""

import argparse
from contextlib import contextmanager
import http.client
import json
import math
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import gettempdir
import time
from uuid import uuid4


LOOPBACK = "127.0.0.1"
PULSE_SECONDS = 1
BATCH_SECONDS = 0.05
PAYLOAD = b"synthetic extension message\n" * 32


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("duration must be a finite positive number")
    return seconds


def file_batch(source, cache, iteration):
    for index in range(iteration * 8, iteration * 8 + 8):
        name = f"module{index % 128:03d}"
        code = source / (name + ".py")
        artifact = cache / (name + ".cache")
        code.write_bytes(f"# synthetic source\nvalue = {iteration}\n".encode("ascii"))
        artifact.write_bytes(code.read_bytes())
        artifact.read_bytes()
    return 16


def process_pulse(cache):
    subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c",
         "from pathlib import Path; Path('build.cache').write_bytes(Path('../src/module000.py').read_bytes())"],
        cwd=cache, check=True, timeout=3,
    )


def loopback_pulse(listener):
    with socket.create_connection(listener.getsockname(), timeout=2) as client:
        with listener.accept()[0] as peer:
            peer.settimeout(2)
            client.sendall(PAYLOAD)
            client.shutdown(socket.SHUT_WR)
            received = 0
            while True:
                data = peer.recv(4096)
                if not data:
                    break
                received += len(data)
    if received != len(PAYLOAD):
        raise OSError("incomplete loopback transfer")
    return received


def request_page(port):
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=2)
    try:
        connection.request("GET", "/")
        with connection.getresponse() as response:
            if response.status != 200:
                raise OSError(f"local web returned HTTP {response.status}")
            response.read()
    finally:
        connection.close()


@contextmanager
def temporary_workspace(work_dir):
    parent = Path(work_dir or gettempdir()).resolve(strict=True)
    workspace = parent / ("ide-perf-" + uuid4().hex)
    # Inherit Windows ACLs so restricted tokens can use the directory.
    workspace.mkdir(mode=0o777 if os.name == "nt" else 0o700)
    try:
        yield workspace
    finally:
        if workspace.resolve() != workspace:
            raise OSError(f"unexpected temporary workspace target: {workspace}")
        shutil.rmtree(workspace)


def run_load(duration, work_dir=None, *, web_port=None, stop_file=None):
    counts = dict(file_pairs=0, sensitive_reads=0, child_processes=0,
                  loopback_bytes=0, web_requests=0)
    with temporary_workspace(work_dir) as workspace:
        source, cache = workspace / "src", workspace / "cache"
        source.mkdir()
        cache.mkdir()
        fixture = workspace / ".env"
        fixture.write_bytes(b"FAKE_TOKEN=synthetic-perf-fixture\n")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            listener.settimeout(2)
            start = time.monotonic()
            deadline = start + duration
            next_pulse = start
            iteration = 0
            while iteration == 0 or time.monotonic() < deadline:
                if stop_file is not None and stop_file.exists():
                    break
                counts["file_pairs"] += file_batch(source, cache, iteration)
                now = time.monotonic()
                if now >= next_pulse:
                    fixture.read_bytes()
                    counts["sensitive_reads"] += 1
                    process_pulse(cache)
                    counts["child_processes"] += 1
                    counts["loopback_bytes"] += loopback_pulse(listener)
                    if web_port is not None:
                        request_page(web_port)
                        counts["web_requests"] += 1
                    next_pulse = now + PULSE_SECONDS
                iteration += 1
                time.sleep(max(0, min(BATCH_SECONDS, deadline - time.monotonic())))
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=positive_seconds, default=60)
    parser.add_argument("--work-dir", type=Path, help="existing parent of the temporary workspace")
    parser.add_argument("--web-port", type=int, help="optional 127.0.0.1 web server port")
    parser.add_argument("--stop-file", type=Path, help="stop early when this file appears")
    args = parser.parse_args(argv)
    if args.web_port is not None and not 1 <= args.web_port <= 65535:
        parser.error("--web-port must be in 1..65535")
    try:
        counts = run_load(args.duration, args.work_dir, web_port=args.web_port, stop_file=args.stop_file)
    except (OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"IDE load failed: {exc}\n")
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
