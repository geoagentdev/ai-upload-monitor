import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import call, patch

from test_monitor import scratch
from content_fingerprint import MASKED
from mitm_addon import AuditAddon
from proxy_runner import DatabaseACL, PRIVATE_KEYS, find_mitmdump, parse_args, run_proxy


UNIQUE = 'def calculate_invoice(items, currency):\n    return sum(item.net for item in items) * rates[currency]'
SHARED = 'def label_receipt(record, day):\n    return format_receipt(record.id, day, "已核实\\t收据")'
SECRET = "Q7vG2mP9zR5xK4sD1nL8"
UNRELATED = "uncached notes follow another review process for an unrelated appointment"
BAD_GZIP = b"invalid gzip with a private payload marker"

CERTIFICATE = """
import ipaddress
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "P3b loopback test")])
now = datetime.now(timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .sign(key, hashes.SHA256()))
Path(sys.argv[1]).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
Path(sys.argv[2]).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
"""

CLIENT = """
import gzip
import http.client
import json
import os
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit

http_port, tls_port, fixture, observation = sys.argv[1:]
samples = json.loads(Path(fixture).read_text(encoding="utf-8"))
proxy = urlsplit(os.environ["HTTP_PROXY"])
assert proxy.hostname == "127.0.0.1" and proxy.port
assert os.environ["HTTPS_PROXY"] == os.environ["HTTP_PROXY"]
assert not os.environ.get("NO_PROXY")
ca = os.environ["SSL_CERT_FILE"]
assert all(os.environ[key] == ca for key in ("NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"))
assert b"PRIVATE KEY" not in Path(ca).read_bytes()

def post(port, data, content_type="text/plain", encoding=None, context=None):
    headers = {"Content-Type": content_type}
    if encoding:
        headers["Content-Encoding"] = encoding
    path = "/audit"
    if context is None:
        connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
        path = f"http://127.0.0.1:{port}{path}"
    else:
        connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=context, timeout=5)
        connection.set_tunnel("127.0.0.1", int(port))
    try:
        connection.request("POST", path, data, headers)
        response = connection.getresponse()
        assert (response.status, response.read()) == (200, b"received")
    finally:
        connection.close()

post(http_port, samples["unique"].encode())
post(http_port, samples["shared"].encode())
post(http_port, samples["unrelated"].encode())
post(http_port, samples["bad_gzip"].encode(), encoding="gzip")
try:
    post(tls_port, b"never sent", context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
except ssl.SSLCertVerificationError:
    pass
else:
    raise AssertionError("unexpected implicit trust for loopback CA")
trusted = ssl.create_default_context(cafile=ca)
body = gzip.compress(json.dumps({"payload": samples["unique"]}).encode())
post(tls_port, body, "application/json", "gzip", trusted)
post(tls_port, json.dumps({"token": samples["secret"]}).encode(), "application/json", context=trusted)
Path(observation).write_text(json.dumps({"pid": os.getpid(), "parent_pid": os.getppid(), "proxy_port": proxy.port}),
                             encoding="ascii")
"""


@contextmanager
def upstream(received, context=None):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"received")

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def system_proxy():
    if os.name != "nt":
        return {}
    import winreg

    names = {"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect"}
    settings = {}
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            for name in names:
                try:
                    settings[hive, name] = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    pass
    return settings


class MitmProxyTests(unittest.TestCase):
    def setUp(self):
        folder = scratch()
        self.folder = folder.__enter__()
        self.addCleanup(folder.__exit__, None, None, None)
        self.workspace = self.folder / "workspace"
        self.workspace.mkdir()
        self.events = self.folder / "events.jsonl"
        self.stats = self.folder / "stats.json"
        self.confdir = self.folder / "ca"
        self.confdir.mkdir()
        self.unique = self.write("invoice.py", "# local header\n\n" + UNIQUE + "\n")
        self.shared = self.write("shared.py", "# local header\n" + SHARED + "\n")
        self.other_shared = self.write("other.py", "\n\n" + SHARED)
        self.secret = self.write("fixtures.env", "note=synthetic\nTOKEN=" + SECRET + "\n")

    def write(self, name, text):
        path = self.workspace / name
        path.write_text(text, encoding="utf-8")
        return path

    def rows(self):
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]

    def args(self, extras, command):
        return parse_args(["--workspace", str(self.workspace), "--events", str(self.events),
                           "--stats", str(self.stats), "--confdir", str(self.confdir),
                           "--tool", "Loopback test", "--proc", "test:pid:instance",
                           *extras, "--", *command])

    def test_real_http_and_https_use_proxy_and_ca(self):
        try:
            mitmdump = find_mitmdump()
        except FileNotFoundError as exc:
            self.skipTest(str(exc))
        cert, key = self.folder / "upstream.crt", self.folder / "upstream.key"
        python = mitmdump.with_name("python.exe" if os.name == "nt" else "python")
        subprocess.run([str(python), "-c", CERTIFICATE, str(cert), str(key)], check=True, timeout=15)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        fixture = self.folder / "client-fixture.json"
        fixture.write_text(json.dumps(dict(unique=UNIQUE, shared=SHARED, unrelated=UNRELATED, secret=SECRET,
                                           bad_gzip=BAD_GZIP.decode())), encoding="utf-8")
        observation = self.folder / "client.json"
        env_before = dict(os.environ)
        system_before = system_proxy()
        http_received, https_received = [], []
        # The Windows restricted test token may lack WRITE_DAC. Intercept the ACL write
        # for this disposable synthetic CA, and check each required protection call.
        with upstream(http_received) as http_port, upstream(https_received, context) as tls_port, \
                patch.object(DatabaseACL, "protect") as protect:
            args = self.args(["--upstream-ca", str(cert)],
                             [sys.executable, "-c", CLIENT, str(http_port), str(tls_port),
                              str(fixture), str(observation)])
            self.assertEqual(0, run_proxy(args))
        self.assertEqual(env_before, dict(os.environ))
        self.assertEqual(system_before, system_proxy())
        self.assertIn(call(self.confdir, strict=True), protect.call_args_list)
        for name in PRIVATE_KEYS:
            self.assertIn(call(self.confdir / name, strict=True), protect.call_args_list)
        self.assertEqual([UNIQUE.encode(), SHARED.encode(), UNRELATED.encode(), BAD_GZIP], http_received)
        self.assertEqual(2, len(https_received))
        self.assertIn(SECRET.encode(), https_received[1])
        rows = self.rows()
        self.assertEqual(4, len(rows))
        self.assertEqual(4, len({row["flow_id"] for row in rows}))
        stats = json.loads(self.stats.read_text(encoding="utf-8"))
        self.assertEqual({"body_encoding_or_limit": 1}, stats["decode_failures"])
        self.assertEqual({"tls_client_failed": 1}, stats["undecoded_tunnels"])
        self.assertEqual(0, stats["audit_errors"])
        client = json.loads(observation.read_text(encoding="ascii"))
        # Windows venv Python may relay through its own launcher process.
        self.assertIn(stats["process"]["pid"], (client["pid"], client["parent_pid"]))
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", client["proxy_port"]), timeout=0.5).close()

        self.assertEqual([f"127.0.0.1:{port}" for port in (http_port, http_port, tls_port, tls_port)],
                         [row["target_host"] for row in rows])
        for row in rows:
            self.assertEqual(("content_match", "Loopback test", "test:pid:instance", stats["proxy_instance"]),
                             (row["type"], row["tool"], row["proc"], row["proxy_instance"]))
        for row in (rows[0], rows[2]):
            source, = row["sources"]
            self.assertEqual((self.unique.as_posix(), 3, 4),
                             (source["path"], source["line_start"], source["line_end"]))
            self.assertEqual(dict(mtime_ns=self.unique.stat().st_mtime_ns,
                                  sha256=hashlib.sha256(self.unique.read_bytes()).hexdigest()),
                             source["file_version"])
        self.assertEqual({(self.shared.as_posix(), 2, 3), (self.other_shared.as_posix(), 3, 4)},
                         {(hit["path"], hit["line_start"], hit["line_end"]) for hit in rows[1]["sources"]})
        credential, = rows[3]["credentials"]
        location, = credential["sources"]
        self.assertEqual((MASKED, len(SECRET), self.secret.as_posix(), 2),
                         (credential["masked"], credential["length"], location["path"], location["line_start"]))
        saved = self.events.read_text(encoding="utf-8") + self.stats.read_text(encoding="utf-8")
        for snippet in (UNIQUE.splitlines()[0], "format_receipt(record.id", UNRELATED, SECRET, BAD_GZIP.decode()):
            self.assertNotIn(snippet, saved)

    def test_websocket_only_audits_outbound_text_and_merges_roots(self):
        other = self.folder / "second"
        other.mkdir()
        source = other / self.unique.name
        source.write_text(UNIQUE, encoding="utf-8")
        addon = AuditAddon([self.workspace, other], self.events, proxy_instance="ws-proxy", tool="test", proc="ws")
        body = json.dumps({"prompt": UNIQUE}).encode()
        message = SimpleNamespace(content=body, from_client=False, is_text=True)
        flow = SimpleNamespace(id="ws-flow", request=SimpleNamespace(host="::1", port=8080),
                               websocket=SimpleNamespace(messages=[message]))
        addon.websocket_message(flow)
        message.from_client, message.is_text = True, False
        addon.websocket_message(flow)
        self.assertEqual([], self.rows())
        message.is_text = True
        addon.websocket_message(flow)
        row, = self.rows()
        self.assertEqual(("ws-flow", "[::1]:8080"), (row["flow_id"], row["target_host"]))
        self.assertEqual({self.unique.as_posix(), source.as_posix()}, {hit["path"] for hit in row["sources"]})

    def test_acl_error_prevents_launch(self):
        args = self.args([], [sys.executable, "-c", "raise AssertionError('must not run')"])
        with patch("proxy_runner.find_mitmdump", return_value=Path("mitmdump")), \
                patch.object(DatabaseACL, "protect", side_effect=PermissionError("WRITE_DAC")), \
                patch("proxy_runner.subprocess.Popen") as popen:
            with self.assertRaisesRegex(PermissionError, "WRITE_DAC"):
                run_proxy(args)
        popen.assert_not_called()

    def test_strict_text_decode_failure_increments_counter(self):
        addon = AuditAddon([self.workspace], self.events, stats=self.stats, proxy_instance="decode-proxy", tool="test", proc="p")
        for raw, ctype in ((b"\xff\xfe\xfd", "text/plain; charset=utf-8"), (b"abc", "text/plain; charset=no-such-charset-999")):
            flow = SimpleNamespace(
                id="bad-text",
                request=SimpleNamespace(method="POST", host="127.0.0.1", port=443, headers={"content-type": ctype}, raw_content=raw),
            )
            addon.request(flow)
        addon.finish()
        stats = json.loads(self.stats.read_text(encoding="utf-8"))
        self.assertEqual(2, sum(stats["decode_failures"].values()))
