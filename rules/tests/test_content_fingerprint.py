import gzip
import hashlib
import http.client
import json
import os
import subprocess
import sys
import unittest
import zlib
from urllib.parse import urlsplit
from unittest.mock import patch

from test_monitor import ROOT, scratch, write_rows
from content_fingerprint import (AuditConfig, CONTENT_MATCH, WorkspaceIndex, content_match_event,
                                 fingerprints, normalize, tokenize)
from storage import StorageReader
from web import background_web


FRAGMENT = ('def verify_invoice(invoice, region):\n'
            '    return invoice.total * lookup_rate(region, "标准\\t税率")')
SECRET = "Q7vG2mP9zR5xK4sD1nL8"
UNKNOWN_SECRET = "J2wS9bK4tN8zC6qR3hF1"


class ContentFingerprintTests(unittest.TestCase):
    def setUp(self):
        folder = scratch()
        self.folder = folder.__enter__()
        self.addCleanup(folder.__exit__, None, None, None)
        self.workspace = self.folder / "workspace"
        self.workspace.mkdir()

    def write(self, path, data):
        file = self.workspace / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return file

    def index(self, **config):
        index = WorkspaceIndex(self.workspace, AuditConfig(**config))
        index.refresh()
        return index

    def test_winnowing_rightmost_ties_and_threshold(self):
        equal = tokenize("a a a a a")
        self.assertEqual([2, 3], [offset for _, offset in fingerprints(equal, 2, 3)])
        self.assertEqual([], list(fingerprints(equal[:3], 2, 3)))

        fragment = "marker variable = calculate ( first , second ) + 73"
        left = tokenize("other prefix " + fragment + " end")
        right = tokenize("begin " + fragment + " other suffix")
        shared = set(value for value, _ in fingerprints(left, 8, 5))
        shared &= {value for value, _ in fingerprints(right, 8, 5)}
        self.assertTrue(shared)

    def test_unique_fragment_reports_exact_snapshot_and_lines(self):
        data = ("before_marker\r\n# retained\r\n" + FRAGMENT + "\rafter_marker\r\n").replace("\n    ", "\r\n    ")
        file = self.write("src/a.py", data)
        request = "request_prefix\r" + FRAGMENT + "\r\nrequest_suffix"
        result = self.index().audit_request(request.encode())
        hit, = result["sources"]
        self.assertEqual("src/a.py", hit["path"])
        self.assertEqual((3, 4), (hit["line_start"], hit["line_end"]))
        self.assertEqual((2, 3), (hit["request_line_start"], hit["request_line_end"]))
        self.assertEqual(len(FRAGMENT), hit["matched_chars"])
        self.assertEqual(len(tokenize(FRAGMENT)), hit["matched_tokens"])
        self.assertEqual(dict(mtime_ns=file.stat().st_mtime_ns, sha256=hashlib.sha256(file.read_bytes()).hexdigest()),
                         hit["file_version"])
        self.assertFalse(hit["contains_full_file"])
        self.assertNotIn(FRAGMENT, json.dumps(result, ensure_ascii=False))
        tokens = tokenize(normalize('before\r\n"""甲\r乙"""\nafter'))
        self.assertEqual(('"""甲\n乙"""', 2, 3), (tokens[1].value, tokens[1].line_start, tokens[1].line_end))

    def test_shared_fragment_reports_every_file(self):
        self.write("one.py", "prefix_one\n" + FRAGMENT + "\nsuffix_one")
        self.write("nested/two.py", "prefix_two\n\n" + FRAGMENT + "\nsuffix_two")
        hits = self.index().audit_request(FRAGMENT.encode())["sources"]
        self.assertEqual([("nested/two.py", 3, 4), ("one.py", 2, 3)],
                         [(row["path"], row["line_start"], row["line_end"]) for row in hits])

    def test_nested_json_escapes_and_compressed_requests(self):
        self.write("x.py", FRAGMENT)
        index = self.index()
        encoded = json.dumps(dict(items=[42, dict(text=FRAGMENT), False], empty=None)).encode()
        raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        for name, body in [("identity", encoded), ("gzip", gzip.compress(encoded)),
                           ("deflate", zlib.compress(encoded)), ("deflate", raw.compress(encoded) + raw.flush())]:
            with self.subTest(encoding=name):
                match, = index.audit_request(body, content_type="application/vnd.audit+json; charset=UTF-8",
                                             content_encoding=name)["sources"]
                self.assertEqual(("x.py", 1, 2, True), (match["path"], match["line_start"], match["line_end"],
                                                         match["contains_full_file"]))
        duplicates = b'{"same":' + json.dumps(FRAGMENT).encode() + b',"same":"new value"}'
        self.assertTrue(index.audit_request(duplicates, content_type="application/json")["sources"])

    def test_sse_and_outbound_websocket(self):
        self.write("x.py", FRAGMENT)
        index = self.index()
        sse = "event: input\r\ndata: {\"text\":\r\ndata: " + json.dumps(FRAGMENT) + "}\r\n\r\n"
        self.assertTrue(index.audit_request(sse.encode(), content_type="text/event-stream")["sources"])
        plain_sse = "\n".join("data: " + line for line in FRAGMENT.split("\n"))
        self.assertTrue(index.audit_request(plain_sse.encode(), content_type="text/event-stream")["sources"])
        self.assertTrue(index.audit_websocket(json.dumps([FRAGMENT]), outbound=True)["sources"])
        self.assertEqual({"sources": [], "credentials": []}, index.audit_websocket(FRAGMENT, outbound=False))
        self.assertEqual([], index.audit_websocket(FRAGMENT.encode(), outbound=True)["sources"])

    def test_body_limits_invalid_compression_and_binary_type(self):
        self.write("x.py", FRAGMENT)
        allowed = self.index(max_body_bytes=180)
        denied = self.index(max_body_bytes=len(FRAGMENT.encode()) - 1)
        body = FRAGMENT.encode()
        self.assertTrue(allowed.audit_request(gzip.compress(body), content_encoding="gzip")["sources"])
        for encoding, data in (("gzip", gzip.compress(body)), ("deflate", zlib.compress(body)), ("identity", body)):
            with self.subTest(encoding=encoding):
                self.assertEqual([], denied.audit_request(data, content_encoding=encoding)["sources"])
        bomb = gzip.compress(body + b" " * 100_000)
        self.assertLess(len(bomb), 512)
        bounded = self.index(max_body_bytes=512)
        self.assertEqual([], bounded.audit_request(bomb, content_encoding="gzip")["sources"])
        self.assertEqual([], allowed.audit_request(gzip.compress(body)[:-6], content_encoding="gzip")["sources"])
        self.assertEqual([], allowed.audit_request(zlib.compress(body)[:-1], content_encoding="deflate")["sources"])
        self.assertEqual([], allowed.audit_request(body, content_type="application/octet-stream")["sources"])

    def test_unrelated_content_and_hash_collision_do_not_match(self):
        self.write("x.py", FRAGMENT)
        index = self.index()
        unrelated = b"each local step checks whether a report needs a second review from a different owner"
        self.assertEqual({"sources": [], "credentials": []}, index.audit_request(unrelated))
        with patch("content_fingerprint.HASH_MASK", 0):
            collision_index = self.index()
            self.assertEqual({"sources": [], "credentials": []}, collision_index.audit_request(unrelated))

    def test_exact_full_file_requires_contiguous_content_in_one_part(self):
        text = FRAGMENT + '\nformat_receipt(invoice.identifier, invoice.status, "ready")\n'
        self.write("x.py", "\r\n \r\n" + text.replace("\n", "\r\n"))
        index = self.index()
        partial, = index.audit_request(FRAGMENT.encode())["sources"]
        self.assertFalse(partial["contains_full_file"])
        full, = index.audit_request(("other_prefix\n" + text + "other_suffix").encode())["sources"]
        self.assertTrue(full["contains_full_file"])
        reformatted = text.replace("invoice, region", "invoice,  region")
        matches = index.audit_request(reformatted.encode())["sources"]
        self.assertTrue(matches)
        self.assertFalse(any(match["contains_full_file"] for match in matches))
        parts = json.dumps([FRAGMENT, text.splitlines()[-1]]).encode()
        matches = index.audit_request(parts, content_type="application/json")["sources"]
        self.assertTrue(matches)
        self.assertFalse(any(match["contains_full_file"] for match in matches))
        self.write("x.py", "    " + text)
        index.refresh()
        without_indent, = index.audit_request(text.encode())["sources"]
        self.assertFalse(without_indent["contains_full_file"])

    def test_incremental_refresh_replaces_versions_and_excludes_files(self):
        source = self.write("src/a.py", FRAGMENT)
        self.write("bom.txt", ("\n" + FRAGMENT).encode("utf-16"))
        for name in (".git", "node_modules", "bin", "obj", "__pycache__"):
            self.write(f"{name}/ignored.py", FRAGMENT)
        self.write("binary.dat", b"\0" + FRAGMENT.encode())
        self.write("huge.txt", FRAGMENT.encode() + b" " * 600)
        index = self.index(max_file_bytes=512)
        request = FRAGMENT.encode()
        hits = index.audit_request(request)["sources"]
        self.assertEqual(["bom.txt", "src/a.py"], [source["path"] for source in hits])
        with patch.object(index, "_read_file", wraps=index._read_file) as read:
            self.assertEqual(2, index.refresh())
            read.assert_not_called()
        old_mtime = source.stat().st_mtime_ns
        updated = FRAGMENT.replace("return invoice.total", "return balance.total")
        source.write_bytes(updated.encode())
        os.utime(source, ns=(old_mtime, old_mtime + 1_000_000))
        (self.workspace / "bom.txt").unlink()
        self.assertEqual(1, index.refresh())
        new, = index.audit_request(updated.encode())["sources"]
        self.assertEqual(hashlib.sha256(updated.encode()).hexdigest(), new["file_version"]["sha256"])
        self.assertNotEqual(hits[1]["file_version"], new["file_version"])
        self.assertFalse(any(hit["contains_full_file"] for hit in index.audit_request(request)["sources"]))

    def test_short_credentials_exact_sources_and_redaction(self):
        # A bare value in a second file still matches a request-side assignment.
        for name, contents in (("settings.env", f'# synthetic\napi_key="{SECRET}"'),
                               ("nested/value.txt", SECRET), ("longer.txt", SECRET + "p")):
            self.write(name, contents)
        self.write(f"{SECRET}.env", f'token="{SECRET}"')
        index = self.index()
        request = f'api_key="{SECRET}"\nsecret="{UNKNOWN_SECRET}"\ntoken="aaaaaaaaaaaaaaaaaaaa"'
        self.assertLess(len(tokenize(request)), index.config.minimum_tokens)
        result = index.audit_request(request.encode())
        self.assertEqual([], result["sources"])
        matched, suspected = result["credentials"]
        self.assertEqual("assigned_secret", matched["rule"])
        self.assertEqual([("[已脱敏].env", 1), ("nested/value.txt", 1), ("settings.env", 2)],
                         [(hit["path"], hit["line_start"]) for hit in matched["sources"]])
        self.assertEqual("疑似短凭据（未在工作区文件命中）", suspected["conclusion"])
        self.assertEqual([], suspected["sources"])
        for secret in (SECRET, UNKNOWN_SECRET):
            self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))

    def test_known_rules_private_key_header_and_standalone_entropy(self):
        github = "ghp_" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1Ll2"
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----"
        self.write("header.txt", "\n" + pem)
        result = self.index().audit_request(("\n".join((github, pem, UNKNOWN_SECRET))).encode())
        self.assertEqual(["github_token", "private_key_header", "high_entropy"],
                         [finding["rule"] for finding in result["credentials"]])
        header = result["credentials"][1]
        self.assertEqual("私钥头标记与工作区文件相同", header["conclusion"])
        self.assertEqual(2, header["sources"][0]["line_start"])
        for original in (github, pem, UNKNOWN_SECRET):
            self.assertNotIn(original, json.dumps(result, ensure_ascii=False))

    def test_content_match_event_reaches_sqlite_and_web_without_raw_content(self):
        self.write("src/a.py", FRAGMENT)
        self.write("settings.env", f"api_key={SECRET}")
        index = self.index()
        metadata = dict(tool="Codex CLI", proc="boot:42:1", target_host="audit.example", proxy_instance="proxy-1")
        body = f"{FRAGMENT}\napi_key={SECRET}"
        result = index.audit_request(body.encode())
        event = content_match_event(result, flow_id="flow-full", **metadata)
        unknown = index.audit_request(f"token={UNKNOWN_SECRET}".encode())
        other = content_match_event(unknown, flow_id="flow-warning", **metadata)
        self.assertIsNone(content_match_event(index.audit_request(b"ordinary message"), flow_id="empty", **metadata))

        # Malformed producer extras must never be copied to the durable summaries.
        event["request_body"] = body
        event["sources"][0]["snippet"] = FRAGMENT
        event["credentials"][0]["masked"] = SECRET
        event["credentials"][0]["sources"][0]["raw"] = SECRET
        collector = self.folder / "collector"
        output = self.folder / "output"
        collector.mkdir()
        write_rows(collector / "events.jsonl", (event, other))
        command = [sys.executable, str(ROOT / "rules" / "monitor.py"), "--collector-out", str(collector),
                   "--out", str(output), "--targets", str(ROOT / "config" / "targets.json"),
                   "--config", str(ROOT / "config" / "rules.json"), "--once"]
        for _ in range(2):
            processed = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(0, processed.returncode, processed.stderr.decode("utf-8", "replace"))

        database = output / "monitor.db"
        reader = StorageReader(database)
        self.assertEqual(2, len(reader.recent_alerts()))
        self.assertEqual([], reader.configuration_alerts())
        inputs = reader.query("SELECT raw_json FROM input_records WHERE kind=?", (CONTENT_MATCH,))
        self.assertEqual(2, len(inputs))
        with background_web(database, 0) as url:
            endpoint = urlsplit(url)
            with_http = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=5)
            try:
                with_http.request("GET", "/api/alerts")
                response = with_http.getresponse()
                self.assertEqual(200, response.status)
                api = response.read().decode()
                with_http.request("GET", "/")
                response = with_http.getresponse()
                self.assertEqual(200, response.status)
                page = response.read().decode()
            finally:
                with_http.close()
        details = {row["detail"]["flow_id"]: row for row in json.loads(api)["alerts"]}
        self.assertEqual("高", details["flow-full"]["priority"])
        self.assertEqual("警告", details["flow-warning"]["priority"])
        self.assertEqual("boot:42:1", details["flow-full"]["instance_id"])
        self.assertEqual("proxy-1", details["flow-full"]["detail"]["proxy_instance"])
        self.assertEqual("audit.example", details["flow-full"]["detail"]["remote"])
        self.assertIn("与 src/a.py", page)
        self.assertIn("包含全文", page)
        self.assertIn("疑似短凭据（未在工作区文件命中）", page)
        durable = [row["raw_json"] for row in inputs] + [row["detail_json"] for row in reader.recent_alerts()]
        durable.extend((output / name).read_text(encoding="utf-8") for name in ("alerts.jsonl", "alerts-summary.json"))
        for text in [api, page, *durable]:
            for original in ("verify_invoice", SECRET, UNKNOWN_SECRET, "request_body", "snippet"):
                self.assertNotIn(original, text)


if __name__ == "__main__":
    unittest.main()
