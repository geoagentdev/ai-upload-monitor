"""In-memory workspace and outbound content auditing for the proxy adapter."""

import codecs
import gzip
import hashlib
import io
import json
import math
import os
import re
import stat
import zlib
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import Message
from itertools import chain
from pathlib import Path
from threading import RLock
from typing import NamedTuple


CONTENT_MATCH = "content_match"
DEFAULT_BODY_LIMIT = 4 * 1024 * 1024
SKIP_NAMES = {".git", "node_modules", "bin", "obj", "__pycache__"}
NON_TEXT = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
NON_TEXT_FILE = object()
TOKEN = re.compile(
    r"""(?P<triple>'{3}|"{3})(?:\\[\s\S]|[^\\])*?(?P=triple)"""
    r"""|"(?:\\[^\n]|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])*'"""
    r"""|0[xX][\da-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+"""
    r"""|\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?[\d_]+)?|\w+|[^\s]"""
)
HASH_BASE = 1_000_003
HASH_MASK = (1 << 64) - 1


@dataclass(frozen=True)
class AuditConfig:
    k: int = 8
    w: int = 5
    max_body_bytes: int = DEFAULT_BODY_LIMIT
    max_file_bytes: int = 1024 * 1024
    credential_entropy: float = 3.5
    standalone_entropy: float = 4.2

    def __post_init__(self):
        for value in (self.k, self.w, self.max_body_bytes, self.max_file_bytes):
            if type(value) is not int or value < 1:
                raise ValueError("指纹参数和大小上限须为正整数")
        for value in (self.credential_entropy, self.standalone_entropy):
            if type(value) not in (float, int) or not 0 < value <= 8:
                raise ValueError("凭据熵阈值须大于 0 且不超过 8")

    @property
    def minimum_tokens(self):
        return self.k + self.w - 1


class Token(NamedTuple):
    value: str
    start: int
    end: int
    line_start: int
    line_end: int


def normalize(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")


def tokenize(text):
    """Return tokens for normalized text, with half-open offsets and 1-based lines."""
    tokens = []
    previous_end = 0
    line = 1
    for match in TOKEN.finditer(text):
        start, end = match.span()
        line += text.count("\n", previous_end, start)
        value = match.group()
        end_line = line + value.count("\n")
        tokens.append(Token(value, start, end, line, end_line))
        previous_end, line = end, end_line
    return tokens


def fingerprints(tokens, k, w):
    """Yield (hash, token offset) once per selected rightmost window minimum."""
    if k < 1 or w < 1:
        raise ValueError("k 和 w 须为正整数")
    if len(tokens) < k + w - 1:
        return
    oldest_weight = pow(HASH_BASE, k - 1, HASH_MASK + 1)
    hashes = deque()
    minima = deque()
    rolling = 0
    last = -1
    for index, token in enumerate(tokens):
        token_digest = hashlib.blake2b(token.value.encode("utf-8", "surrogatepass"), digest_size=8)
        if len(hashes) == k:
            rolling -= hashes.popleft() * oldest_weight
        unit = int.from_bytes(token_digest.digest(), "big")
        hashes.append(unit)
        rolling = (rolling * HASH_BASE + unit) & HASH_MASK
        offset = index - k + 1
        if offset < 0:
            continue
        while minima and minima[0][1] <= offset - w:
            minima.popleft()
        while minima and minima[-1][0] >= rolling:
            minima.pop()
        minima.append((rolling, offset))
        if offset >= w - 1 and minima[0][1] != last:
            value, last = minima[0]
            yield value, last


BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_text(data, charset=None):
    encoding = next((encoding for marker, encoding in BOMS if data.startswith(marker)), charset or "utf-8")
    text = data.decode(encoding)
    return None if NON_TEXT.search(text) else normalize(text)


def decode_body(body, encoding, limit):
    if len(body) > limit:
        return None
    if encoding in ("", "identity"):
        return body
    try:
        if encoding == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                decoded = stream.read(limit + 1)
            return decoded if len(decoded) <= limit else None
        if encoding == "deflate":
            for window_bits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    decoder = zlib.decompressobj(window_bits)
                    decoded = decoder.decompress(body, limit + 1)
                except zlib.error:
                    continue
                if len(decoded) <= limit and decoder.eof and not decoder.unused_data:
                    return decoded
                return None
    except (OSError, EOFError, zlib.error):
        pass
    return None


def json_strings(text):
    # Keep every value even when the sender repeats a key.
    def object_values(pairs):
        return [value for _, value in pairs]

    try:
        parsed = json.loads(text, object_pairs_hook=object_values)
    except (ValueError, RecursionError):
        return None
    parts = []
    pending = [parsed]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            parts.append(normalize(value))
        elif isinstance(value, list):
            pending.extend(reversed(value))
    return parts


def sse_strings(text):
    lines = []
    for line in chain(text.split("\n"), ("",)):
        if not line and lines:
            data = "\n".join(lines)
            fields = json_strings(data)
            yield from [data] if fields is None else fields
            lines.clear()
        elif line == "data":
            lines.append("")
        elif line.startswith("data:"):
            data = line[5:]
            lines.append(data[1:] if data.startswith(" ") else data)


class RequestDecodeError(ValueError):
    """A text body could not be decoded within the configured limits."""


def extract_request(body, *, content_type=None, content_encoding=None, max_body_bytes=DEFAULT_BODY_LIMIT,
                    strict=False):
    """Return independent normalized text parts from a complete HTTP request body."""
    headers = Message()
    if content_type:
        headers["Content-Type"] = content_type
    media_type = headers.get_content_type()
    is_json = media_type == "application/json" or media_type.endswith("+json")
    if not is_json and not media_type.startswith("text/"):
        return []
    body = decode_body(body, (content_encoding or "").strip().lower(), max_body_bytes)
    if body is None:
        if strict:
            raise RequestDecodeError("body_encoding_or_limit")
        return []
    try:
        text = decode_text(body, headers.get_content_charset())
    except (UnicodeError, LookupError, ValueError) as exc:
        if strict:
            raise RequestDecodeError("text_encoding") from exc
        return []
    if text is None:
        if strict:
            raise RequestDecodeError("text_encoding")
        return []
    if is_json:
        fields = json_strings(text)
        if fields is None and strict:
            raise RequestDecodeError("invalid_json")
        return fields or []
    if media_type == "text/event-stream":
        return list(sse_strings(text))
    if not content_type and text.lstrip().startswith(("{", "[", '"')):
        fields = json_strings(text)
        if fields is not None:
            return fields
    return [text]


SECRET_CHARS = r"A-Za-z0-9_./+=-"


def bounded(pattern, alphabet=SECRET_CHARS):
    return re.compile(rf"(?<![{alphabet}])(?:{pattern})(?![{alphabet}])")


KNOWN_CREDENTIALS = (
    ("github_token", bounded(r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}", r"A-Za-z0-9_-")),
    ("anthropic_key", bounded(r"sk-ant-[A-Za-z0-9_-]{24,255}", r"A-Za-z0-9_-")),
    ("openai_style_key", bounded(r"sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}", r"A-Za-z0-9_-")),
    ("aws_access_key_id", bounded(r"(?:AKIA|ASIA)[A-Z0-9]{16}", r"A-Za-z0-9_")),
    ("google_api_key", bounded(r"AIza[A-Za-z0-9_-]{35}", r"A-Za-z0-9_-")),
    ("slack_token", bounded(r"xox[baprs]-[A-Za-z0-9-]{16,150}", r"A-Za-z0-9_-")),
    ("private_key_header", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
)
ASSIGNMENT = re.compile(
    r"""(?i)\b(?:api[_-]?key|(?:access[_-]?|auth[_-]?|refresh[_-]?)token|"""
    r"""(?:client[_-]?)?secret|password|passwd|pwd)["']?[ \t]*[:=][ \t]*["']?"""
    rf"""(?P<secret>[{SECRET_CHARS}]{{12,256}})(?![{SECRET_CHARS}])"""
)
BEARER = re.compile(rf"(?i)\bbearer[ \t]+(?P<secret>[{SECRET_CHARS}]{{12,256}})(?![{SECRET_CHARS}])")
STANDALONE = bounded(r"[A-Za-z0-9][A-Za-z0-9_./+-]{18,126}[A-Za-z0-9]=?=?", r"A-Za-z0-9_./+-")
CREDENTIAL_LABELS = {
    "github_token": "GitHub 令牌", "anthropic_key": "Anthropic 密钥", "openai_style_key": "OpenAI 格式密钥",
    "aws_access_key_id": "AWS 访问密钥 ID", "google_api_key": "Google API 密钥", "slack_token": "Slack 令牌",
    "private_key_header": "私钥头", "assigned_secret": "凭据字段", "bearer_token": "Bearer 令牌",
    "high_entropy": "高熵字符串",
}
MASKED = "[已脱敏]"
CREDENTIAL_UNLOCATED = "疑似短凭据（未在工作区文件命中）"


def shannon_entropy(value):
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in Counter(value).values())


def credential_spans(text, config):
    known, contextual, standalone = [], [], []
    for rule, pattern in KNOWN_CREDENTIALS:
        for match in pattern.finditer(text):
            start, end = match.span()
            if rule == "private_key_header" or shannon_entropy(match.group()) >= config.credential_entropy:
                known.append((start, end, rule))
    for rule, pattern in (("assigned_secret", ASSIGNMENT), ("bearer_token", BEARER)):
        for match in pattern.finditer(text):
            if shannon_entropy(match["secret"]) >= config.credential_entropy:
                start, end = match.span("secret")
                contextual.append((start, end, rule))
    for match in STANDALONE.finditer(text):
        value = match.group()
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value) and shannon_entropy(value) >= config.standalone_entropy):
            standalone.append((*match.span(), "high_entropy"))
    # Prefer specific rules to generic ones when they report the same characters.
    selected = []
    for group in (known, contextual, standalone):
        starts = [start for start, _, _ in selected]
        additions = []
        last_end = 0
        for start, end, rule in sorted(group):
            previous = bisect_left(starts, end) - 1
            if start < last_end or (previous >= 0 and selected[previous][1] > start):
                continue
            additions.append((start, end, rule))
            last_end = end
        selected = sorted(selected + additions)
    return selected


class FileVersion(NamedTuple):
    mtime_ns: int
    sha256: str


class FingerprintPosition(NamedTuple):
    token_start: int
    line_start: int
    line_end: int


@dataclass
class IndexedFile:
    signature: tuple
    version: FileVersion
    text: str
    tokens: list
    fingerprints: dict


def file_signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def same_tokens(query, requested, qi, source, local, fi, size):
    q_first, q_last = requested[qi], requested[qi + size - 1]
    f_first, f_last = local[fi], local[fi + size - 1]
    return (
        q_last.end - q_first.start == f_last.end - f_first.start
        and all(requested[qi + i].value == local[fi + i].value for i in range(size))
        and query[q_first.start:q_last.end] == source[f_first.start:f_last.end]
    )


def extend_match(query, requested, qi, source, local, fi, k):
    left, right = 0, k
    while qi + left > 0 and fi + left > 0:
        q1, q2 = requested[qi + left - 1:qi + left + 1]
        f1, f2 = local[fi + left - 1:fi + left + 1]
        if q1.value != f1.value or query[q1.end:q2.start] != source[f1.end:f2.start]:
            break
        left -= 1
    while qi + right < len(requested) and fi + right < len(local):
        q1, q2 = requested[qi + right - 1:qi + right + 1]
        f1, f2 = local[fi + right - 1:fi + right + 1]
        if q2.value != f2.value or query[q1.end:q2.start] != source[f1.end:f2.start]:
            break
        right += 1
    return left, right


def full_file_span(entry):
    first, last = entry.tokens[0], entry.tokens[-1]
    start = entry.text.rfind("\n", 0, first.start) + 1
    end = entry.text.find("\n", last.end)
    return start, len(entry.text) if end < 0 else end


def full_file_occurrence(query, tokens, starts, entry):
    start, end = full_file_span(entry)
    effective_text = entry.text[start:end]
    first_token = entry.tokens[0].start - start
    search_from = 0
    while True:
        offset = query.find(effective_text, search_from)
        if offset < 0:
            return None
        token_offset = offset + first_token
        qi = bisect_left(starts, token_offset)
        size = len(entry.tokens)
        if qi + size <= len(tokens) and starts[qi] == token_offset:
            if same_tokens(query, tokens, qi, entry.text, entry.tokens, 0, size):
                return qi
        search_from = offset + 1


def content_source(name, entry, tokens, part, qi, fi, count, *, full=False):
    first, last = entry.tokens[fi], entry.tokens[fi + count - 1]
    return dict(path=name, file_version=entry.version._asdict(), part=part,
                line_start=first.line_start, line_end=last.line_end, token_start=fi,
                request_line_start=tokens[qi].line_start, request_line_end=tokens[qi + count - 1].line_end,
                request_token_start=qi, matched_tokens=count, matched_chars=last.end - first.start,
                contains_full_file=full)


class WorkspaceIndex:
    """Refresh file snapshots explicitly, then audit requests against those versions."""

    def __init__(self, root, config=None, *, exclude=None, absolute_paths=False):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("工作区必须为目录")
        self.config = config or AuditConfig()
        self.exclude = exclude
        self.absolute_paths = absolute_paths
        self._files = {}
        self._excluded = {}
        self._postings = defaultdict(dict)
        self._lock = RLock()

    def _paths(self):
        for directory, folders, files in os.walk(self.root):
            base = Path(directory)
            folders[:] = [name for name in sorted(folders) if name.casefold() not in SKIP_NAMES
                          and not (self.exclude and self.exclude(base / name))
                          and self._file_info(base / name, stat.S_ISDIR) is not None]
            for name in sorted(files):
                if name.casefold() not in SKIP_NAMES and not (self.exclude and self.exclude(base / name)):
                    yield base / name

    @staticmethod
    def _file_info(path, kind=stat.S_ISREG):
        try:
            info = path.lstat()
        except OSError:
            return None
        return info if kind(info.st_mode) and not is_link(info) else None

    def _read_file(self, path, info):
        signature = file_signature(info)
        try:
            with path.open("rb") as stream:
                opened = file_signature(os.fstat(stream.fileno()))
                # Windows can report different ctime values for a path and an open handle.
                if opened[:-1] != signature[:-1]:
                    return None
                data = stream.read(self.config.max_file_bytes + 1)
                after = self._file_info(path)
                if (after is None or file_signature(after) != signature
                        or file_signature(os.fstat(stream.fileno())) != opened
                        or len(data) != info.st_size):
                    return None
            if len(data) > self.config.max_file_bytes:
                return None
        except OSError:
            return None
        try:
            text = decode_text(data)
        except UnicodeError:
            return NON_TEXT_FILE
        if text is None:
            return NON_TEXT_FILE
        version = FileVersion(info.st_mtime_ns, hashlib.sha256(data).hexdigest())
        tokens = tokenize(text)
        postings = defaultdict(list)
        for value, offset in fingerprints(tokens, self.config.k, self.config.w):
            postings[value].append(FingerprintPosition(
                offset, tokens[offset].line_start, tokens[offset + self.config.k - 1].line_end))
        return IndexedFile(signature, version, text, tokens, postings)

    def _remove(self, name):
        old = self._files.pop(name, None)
        if old is not None:
            for value in old.fingerprints:
                del self._postings[value][name]
                if not self._postings[value]:
                    del self._postings[value]

    def refresh(self):
        """Update changed snapshots/postings and remove deleted or excluded files."""
        with self._lock:
            seen = set()
            excluded = {}
            for path in self._paths():
                name = path.relative_to(self.root).as_posix()
                info = self._file_info(path)
                if info is None or info.st_size > self.config.max_file_bytes:
                    continue
                signature = file_signature(info)
                if self._excluded.get(name) == signature:
                    excluded[name] = signature
                    continue
                old = self._files.get(name)
                if old is not None and old.signature == signature:
                    seen.add(name)
                    continue
                entry = self._read_file(path, info)
                if entry is NON_TEXT_FILE:
                    excluded[name] = signature
                elif entry is not None:
                    self._remove(name)
                    self._files[name] = entry
                    for value, locations in entry.fingerprints.items():
                        self._postings[value][name] = locations
                    seen.add(name)
            for name in self._files.keys() - seen:
                self._remove(name)
            self._excluded = excluded
            return len(self._files)

    def _content_sources(self, text, part):
        tokens = tokenize(text)
        k, w = self.config.k, self.config.w
        starts = None
        checked, full = set(), set()
        covered_until = {}
        for value, qi in fingerprints(tokens, k, w):
            for name, positions in self._postings.get(value, {}).items():
                if name in full:
                    continue
                entry = self._files[name]
                local = entry.tokens
                if name not in checked:
                    checked.add(name)
                    if len(local) <= len(tokens):
                        if starts is None:
                            starts = [token.start for token in tokens]
                        complete = full_file_occurrence(text, tokens, starts, entry)
                        if complete is not None:
                            full.add(name)
                            yield content_source(name, entry, tokens, part, complete, 0, len(local), full=True)
                            continue
                for position in positions:
                    fi = position.token_start
                    alignment = name, fi - qi
                    if qi + k <= covered_until.get(alignment, 0):
                        continue
                    if not same_tokens(text, tokens, qi, entry.text, local, fi, k):
                        continue
                    left, right = extend_match(text, tokens, qi, entry.text, local, fi, k)
                    covered_until[alignment] = qi + right
                    if right - left < self.config.minimum_tokens:
                        continue
                    yield content_source(name, entry, tokens, part, qi + left, fi + left, right - left)

    def _credential_sources(self, value, rule):
        for name, entry in sorted(self._files.items()):
            for start, end in credential_locations(entry.text, value, rule):
                yield dict(path=name, file_version=entry.version._asdict(), char_start=start,
                           line_start=entry.text.count("\n", 0, start) + 1,
                           line_end=entry.text.count("\n", 0, end) + 1)

    def _audit_parts(self, parts):
        sources, credentials = [], []
        cached = {}
        with self._lock:
            for part, text in enumerate(parts, 1):
                sources.extend(self._content_sources(text, part))
                hits = credential_spans(text, self.config)
                if not hits:
                    continue
                newlines = [match.start() for match in re.finditer("\n", text)]
                for start, end, rule in hits:
                    value = text[start:end]
                    key = (value, rule)
                    if key not in cached:
                        cached[key] = list(self._credential_sources(value, rule))
                    credentials.append(dict(rule=rule, part=part, char_start=start,
                                            request_line_start=bisect_left(newlines, start) + 1,
                                            request_line_end=bisect_left(newlines, end) + 1,
                                            length=len(value), masked=MASKED, sources=cached[key],
                                            conclusion=credential_conclusion(rule, cached[key])))
        sources.sort(key=lambda row: (row["part"], row["request_token_start"], row["path"], row["token_start"]))
        if cached or self.absolute_paths:
            values = sorted({value for value, _ in cached}, key=lambda value: (-len(value), value))
            findings = chain(sources, *(locations for locations in cached.values()))
            paths = {}
            for finding in findings:
                path = finding["path"]
                if path not in paths:
                    redacted = (self.root / path).as_posix() if self.absolute_paths else path
                    for value in values:
                        redacted = redacted.replace(value, MASKED)
                    paths[path] = redacted
                finding["path"] = paths[path]
        return {"sources": sources, "credentials": credentials}

    def audit_request(self, body, *, content_type=None, content_encoding=None, strict=False):
        return self._audit_parts(extract_request(body, content_type=content_type, content_encoding=content_encoding,
                                                 max_body_bytes=self.config.max_body_bytes, strict=strict))

    def audit_websocket(self, message, *, outbound):
        if not outbound or not isinstance(message, str) or len(message) > self.config.max_body_bytes:
            return self._audit_parts(())
        try:
            body = message.encode("utf-8")
        except UnicodeEncodeError:
            return self._audit_parts(())
        if len(body) > self.config.max_body_bytes or NON_TEXT.search(message):
            return self._audit_parts(())
        text = normalize(message)
        fields = json_strings(text)
        return self._audit_parts([text] if fields is None else fields)


def credential_locations(text, value, rule):
    if rule == "private_key_header":
        pattern = re.compile(re.escape(value))
    else:
        # Quoted values, assignments and similar delimiters are outside the value.
        alphabet = r"A-Za-z0-9_+/.-"
        pattern = bounded(re.escape(value), alphabet)
    for match in pattern.finditer(text):
        yield match.span()


def credential_conclusion(rule, sources):
    if not sources:
        return CREDENTIAL_UNLOCATED
    if rule == "private_key_header":
        return "私钥头标记与工作区文件相同"
    return "短凭据与工作区文件相同"


def describe_source(source):
    version = source["file_version"]
    description = (f'与 {source["path"]}（mtime_ns={version["mtime_ns"]}，SHA-256={version["sha256"]}）'
                   f'第 {source["line_start"]}–{source["line_end"]} 行相同')
    if source.get("contains_full_file"):
        description += "（包含全文）"
    return description


def summary_text(value):
    if not isinstance(value, str) or not value or len(value) > 4096 or not value.isprintable():
        raise ValueError("内容审计摘要文本无效")
    return value


def summary_int(value, minimum):
    if type(value) is not int or value < minimum:
        raise ValueError("内容审计摘要位置或数量无效")
    return value


def summary_line_range(row, prefix=""):
    start, end = prefix + "line_start", prefix + "line_end"
    first = summary_int(row.get(start), 1)
    return {start: first, end: summary_int(row.get(end), first)}


def summary_source(row, *, credential=False):
    version = row["file_version"]
    digest = version.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("内容审计文件版本无效")
    source = dict(path=summary_text(row.get("path")),
                  file_version=dict(mtime_ns=summary_int(version.get("mtime_ns"), -(1 << 63)), sha256=digest),
                  **summary_line_range(row))
    if credential:
        source["char_start"] = summary_int(row.get("char_start"), 0)
    else:
        full = row.get("contains_full_file")
        if type(full) is not bool:
            raise ValueError("内容审计全文标记无效")
        source.update(part=summary_int(row.get("part"), 1), token_start=summary_int(row.get("token_start"), 0),
                      request_token_start=summary_int(row.get("request_token_start"), 0),
                      matched_tokens=summary_int(row.get("matched_tokens"), 1),
                      matched_chars=summary_int(row.get("matched_chars"), 1), contains_full_file=full,
                      **summary_line_range(row, "request_"))
    return source


def summary_credential(row):
    rule = row.get("rule")
    if rule not in CREDENTIAL_LABELS:
        raise ValueError("内容审计凭据规则无效")
    sources = [summary_source(source, credential=True) for source in row["sources"]]
    return dict(rule=rule, part=summary_int(row.get("part"), 1), char_start=summary_int(row.get("char_start"), 0),
                length=summary_int(row.get("length"), 1), masked=MASKED, sources=sources,
                conclusion=credential_conclusion(rule, sources), **summary_line_range(row, "request_"))


def sanitize_content_event(row):
    """Project untrusted extra fields out of the request evidence before any logging."""
    try:
        when = datetime.fromisoformat(summary_text(row.get("utc")).replace("Z", "+00:00"))
        host = summary_text(row.get("target_host"))
        if when.tzinfo is None or not re.fullmatch(r"[\w.:\[\]%-]{1,253}", host):
            raise ValueError
        event = dict(type=CONTENT_MATCH, utc=when.astimezone(timezone.utc).isoformat(),
                     flow_id=summary_text(row.get("flow_id")), tool=summary_text(row.get("tool")),
                     proc=summary_text(row.get("proc")), target_host=host,
                     sources=[summary_source(source) for source in row["sources"]],
                     credentials=[summary_credential(credential) for credential in row["credentials"]])
        if row.get("proxy_instance") is not None:
            event["proxy_instance"] = summary_text(row["proxy_instance"])
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
        raise ValueError("内容审计事件摘要格式无效") from None
    return event


def content_match_event(result, *, flow_id, tool, proc, target_host, proxy_instance=None, when=None):
    """Build a summary-only collector event, or return None when the audit found nothing."""
    if not result["sources"] and not result["credentials"]:
        return None
    when = datetime.now(timezone.utc) if when is None else when
    return sanitize_content_event(dict(result, utc=when.isoformat(), flow_id=flow_id, tool=tool, proc=proc,
                                       target_host=target_host, proxy_instance=proxy_instance))
