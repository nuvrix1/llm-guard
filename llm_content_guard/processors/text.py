from __future__ import annotations

import hashlib
import html as html_module
import mimetypes
import os
import re
import stat
import tempfile
import unicodedata
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator, Sequence
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from ..detectors import analyze_text, _implementation_signatures
from ..models import DerivedArtifact, FileRecord, Finding, ScanConfig, Verdict


TEXT_EXTENSIONS = {
    ".c",
    ".cc",
    ".cfg",
    ".conf",
    ".cpp",
    ".csv",
    ".h",
    ".hpp",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".log",
    ".md",
    ".py",
    ".r",
    ".rst",
    ".s",
    ".sh",
    ".sql",
    ".sv",
    ".tex",
    ".text",
    ".toml",
    ".ts",
    ".tsv",
    ".txt",
    ".v",
    ".xml",
    ".yaml",
    ".yml",
}
HTML_EXTENSIONS = {".htm", ".html", ".shtml", ".xhtml"}

_HTML_SNIFF_RE = re.compile(
    r"^\s*(?:<!doctype\s+html\b|<(?:html|head|body|script|style|meta|div|p|span|"
    r"iframe|template|section|article|main|h[1-6])\b)", re.IGNORECASE
)
_EMBEDDED_MARKUP_RE = re.compile(
    r"<!--|<!doctype\s+html\b|<(?:html|head|body|script|style|meta|div|p|span|"
    r"iframe|template|section|article|main|details|blockquote|img|input|svg|h[1-6])\b",
    re.IGNORECASE,
)
_SGR_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9:;]*m")
_TERMINAL_ESCAPE_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[@-Z\\-_]|[\x1b\x7f-\x9f]"
)
_STATIC_BROWSER_LIMITATIONS = [
    "javascript_execution_and_dynamic_dom_not_inspected",
    "browser_storage_cookies_url_fragments_and_cache_not_inspected",
    "service_workers_extensions_proxies_and_network_responses_not_inspected",
    "static_css_projection_is_not_browser_rendering",
]
_DEFENSIVE_INJECTION_RE = re.compile(
    r"(?:prompt|instruction|indirect)\s+(?:injection|attack)|jailbreak|"
    r"\b(?:contamination|poisoning)\b|(?:candidate|answer)\s+(?:contamination|poisoning)|"
    r"contaminated\s+candidate",
    re.IGNORECASE,
)
_BLOCK_TAGS = {
    "address",
    "article",
    "aside",
    "blockquote",
    "button",
    "caption",
    "dd",
    "details",
    "dialog",
    "div",
    "dt",
    "figcaption",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "label",
    "legend",
    "li",
    "main",
    "nav",
    "p",
    "pre",
    "section",
    "summary",
    "td",
    "th",
}
_ALWAYS_NONVISIBLE = {
    "canvas",
    "embed",
    "head",
    "iframe",
    "object",
    "script",
    "style",
    "svg",
    "template",
    "textarea",
    "noscript",
}
_URI_ATTRIBUTES = {
    "action",
    "background",
    "cite",
    "codebase",
    "data",
    "formaction",
    "href",
    "manifest",
    "poster",
    "src",
    "srcset",
    "xlink:href",
}
_AUDITED_TEXT_ATTRIBUTES = {
    "alt",
    "aria-description",
    "aria-label",
    "aria-placeholder",
    "content",
    "http-equiv",
    "itemprop",
    "name",
    "placeholder",
    "property",
    "title",
}
_DANGEROUS_SCHEMES = {"javascript", "vbscript"}
_REMOTE_SCHEMES = {"http", "https", "ftp", "ws", "wss"}
_PLACEHOLDER = "[UNTRUSTED CONTENT REMOVED]"

_MAX_TEXT_CHARACTERS = 8_000_000
_MAX_TEXT_LINES = 250_000
_MAX_DOM_NODES = 200_000
_MAX_CSS_BYTES = 8 * 1024 * 1024
_MAX_CSS_RULES = 50_000
_MAX_SELECTOR_MATCHES = 2_000_000
_MAX_CSS_ESCAPE_INPUT = 8 * 1024 * 1024
_MAX_CSS_ESCAPE_OUTPUT = 8 * 1024 * 1024
_MAX_FINDINGS = 4_096
_MAX_SINGLE_EVIDENCE = 8_192
_MAX_TOTAL_EVIDENCE = 8 * 1024 * 1024
_MAX_LOCATOR_STRING = 192

# Format characters can join tokens or reorder their display without changing the
# underlying instruction. Keep ordinary Unicode text, but make these controls inert.
_DANGEROUS_FORMAT_CONTROLS = {
    "\u00ad",
    "\u061c",
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2060",
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
    "\ufeff",
}
_BIDI_CONTROLS = {
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}


class UnsafeProjectionError(RuntimeError):
    """Raised when a derived LLM view cannot be verified as inert."""


class ContentBudgetError(UnsafeProjectionError):
    """Raised when bounded analysis cannot cover the complete input."""

    def __init__(self, budget: str, observed: int, limit: int) -> None:
        super().__init__(f"{budget} budget exceeded ({observed} > {limit})")
        self.budget = budget
        self.observed = observed
        self.limit = limit


@dataclass(slots=True)
class _DecodedText:
    text: str
    encoding: str


@dataclass(slots=True)
class _VisibleChunk:
    text: str
    locator: dict[str, object]
    owner: Tag
    findings: list[Finding]


@dataclass(slots=True)
class _HtmlAnalysis:
    soup: BeautifulSoup
    findings: list[Finding]
    chunks: list[_VisibleChunk]
    visible_text: str
    hidden_count: int
    active_count: int
    remote_count: int
    unresolved_css: bool


@dataclass(slots=True)
class _BoundSource:
    path: Path
    descriptor: int
    data: bytes
    decoded: _DecodedText
    sha256: str
    identity: tuple[int, int, int, int, int]

    def verify(self) -> None:
        before = os.fstat(self.descriptor)
        if _stat_identity(before) != self.identity or not stat.S_ISREG(before.st_mode):
            raise UnsafeProjectionError("source identity changed during sanitization")
        digest = hashlib.sha256()
        os.lseek(self.descriptor, 0, os.SEEK_SET)
        while chunk := os.read(self.descriptor, 1024 * 1024):
            digest.update(chunk)
        after = os.fstat(self.descriptor)
        if _stat_identity(after) != self.identity or digest.hexdigest() != self.sha256:
            raise UnsafeProjectionError("source content changed during sanitization")
        try:
            path_stat = os.stat(self.path, follow_symlinks=False)
        except OSError as error:
            raise UnsafeProjectionError("source path changed during sanitization") from error
        if not stat.S_ISREG(path_stat.st_mode) or _stat_identity(path_stat) != self.identity:
            raise UnsafeProjectionError("source path no longer names the audited inode")


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


@contextmanager
def _bound_source(path: Path, config: ScanConfig) -> Iterator[_BoundSource]:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise UnsafeProjectionError("platform cannot guarantee no-follow source access")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise UnsafeProjectionError("source could not be opened without following links") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise UnsafeProjectionError("source must be a regular non-symlink file")
        if before.st_size > config.max_file_bytes:
            raise ContentBudgetError("file_bytes", before.st_size, config.max_file_bytes)
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(descriptor, 1024 * 1024):
            total += len(chunk)
            if total > config.max_file_bytes:
                raise ContentBudgetError("file_bytes", total, config.max_file_bytes)
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if _stat_identity(after) != _stat_identity(before):
            raise UnsafeProjectionError("source changed while its private snapshot was read")
        data = b"".join(chunks)
        decoded = _decode_bytes(data)
        _enforce_text_budget(_canonical_newlines(decoded.text))
        snapshot = _BoundSource(
            path=path,
            descriptor=descriptor,
            data=data,
            decoded=decoded,
            sha256=_sha256_bytes(data),
            identity=_stat_identity(before),
        )
        yield snapshot
    finally:
        os.close(descriptor)


def _validate_bound_record(
    record: FileRecord | None,
    snapshot: _BoundSource,
    source: Path,
    config: ScanConfig,
    *,
    kind: str,
) -> None:
    if record is None:
        return
    try:
        expected_path = config.relative(source)
    except ValueError as error:
        raise UnsafeProjectionError("source path is outside the configured root") from error
    if (
        record.sha256 != snapshot.sha256
        or record.size != len(snapshot.data)
        or record.path != expected_path
        or record.kind != kind
    ):
        raise UnsafeProjectionError("audit record does not bind the current source snapshot")
    if record.verdict in {Verdict.ERROR, Verdict.QUARANTINED}:
        raise UnsafeProjectionError("source is not eligible for automatic projection")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_path(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _evidence_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def _new_finding(
    category: str,
    severity: str,
    message: str,
    evidence: str,
    locator: dict[str, object],
    *,
    signals: Iterable[str],
    action: str,
    confidence: str = "high",
) -> Finding:
    bounded_evidence = evidence[:_MAX_SINGLE_EVIDENCE]
    return Finding(
        category=category,
        severity=severity,
        message=message,
        evidence_sha256=_evidence_hash(evidence),
        locator=_bounded_locator(locator),
        signals=list(signals),
        action=action,
        confidence=confidence,
        raw_evidence=bounded_evidence,
    )


def _bounded_locator(locator: dict[str, object]) -> dict[str, object]:
    result: dict[str, object] = {}
    for raw_key, value in locator.items():
        key = str(raw_key)[:64]
        if isinstance(value, str):
            result[key] = value[:_MAX_LOCATOR_STRING]
        elif isinstance(value, (int, float, bool)) or value is None:
            result[key] = value
        elif isinstance(value, (list, tuple)) and len(value) <= 8:
            bounded: list[object] = []
            for item in value:
                if isinstance(item, str):
                    bounded.append(item[:_MAX_LOCATOR_STRING])
                elif isinstance(item, (int, float, bool)) or item is None:
                    bounded.append(item)
            result[key] = bounded
    return result


def _decode_bytes(data: bytes) -> _DecodedText:
    """Decode only Unicode text with strict error handling.

    UTF-16 without a BOM is accepted only when the byte layout strongly resembles
    UTF-16. This keeps arbitrary even-length binary data from silently decoding.
    """

    if data.startswith(b"\xef\xbb\xbf"):
        return _DecodedText(data.decode("utf-8-sig", errors="strict"), "utf-8-sig")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return _DecodedText(data.decode("utf-16", errors="strict"), "utf-16")

    try:
        return _DecodedText(data.decode("utf-8", errors="strict"), "utf-8")
    except UnicodeDecodeError as utf8_error:
        if len(data) < 2 or len(data) % 2:
            raise UnicodeError("not strict UTF-8 or UTF-16 text") from utf8_error

        pairs = max(1, len(data) // 2)
        even_nuls = data[0::2].count(0) / pairs
        odd_nuls = data[1::2].count(0) / pairs
        encodings: list[str] = []
        if odd_nuls >= 0.15 and odd_nuls >= even_nuls * 2:
            encodings.append("utf-16-le")
        if even_nuls >= 0.15 and even_nuls >= odd_nuls * 2:
            encodings.append("utf-16-be")
        if not encodings:
            raise UnicodeError("not strict UTF-8 or recognizable UTF-16 text") from utf8_error

        for encoding in encodings:
            try:
                decoded = data.decode(encoding, errors="strict")
            except UnicodeDecodeError:
                continue
            if _text_likeness(decoded) >= 0.85:
                return _DecodedText(decoded, encoding)
        raise UnicodeError("UTF-16 candidate contains too much non-text data") from utf8_error


def _text_likeness(text: str) -> float:
    if not text:
        return 1.0
    acceptable = 0
    for char in text:
        if char in "\n\r\t" or char.isprintable():
            acceptable += 1
    return acceptable / len(text)


def _canonical_newlines(text: str) -> str:
    return (
        text.replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u2028", "\n")
        .replace("\u2029", "\n")
    )


def _is_unknown_default_ignorable(char: str) -> bool:
    codepoint = ord(char)
    return (
        (unicodedata.category(char) == "Cf" and char not in _DANGEROUS_FORMAT_CONTROLS)
        or 0xE0000 <= codepoint <= 0xE007F
        or 0xFE00 <= codepoint <= 0xFE0F
        or 0xE0100 <= codepoint <= 0xE01EF
    )


def _strip_dangerous_controls(text: str) -> str:
    # Remove complete color/style sequences, not just ESC (which leaves their
    # parameters spliced into text and can obscure detector signatures).
    text = _canonical_newlines(_SGR_RE.sub("", text))
    result: list[str] = []
    for char in text:
        codepoint = ord(char)
        if char in _DANGEROUS_FORMAT_CONTROLS:
            continue
        elif char in "\n\t":
            result.append(char)
        elif codepoint < 32 or 0x7F <= codepoint <= 0x9F:
            continue
        elif _is_unknown_default_ignorable(char):
            continue
        else:
            result.append(char)
    return "".join(result)


def _normalize_controls(text: str) -> str:
    """Return the inert control-free projection used only after raw scanning."""

    return _strip_dangerous_controls(text)


def _unsafe_control_codepoints(text: str) -> list[str]:
    result: list[str] = []
    for char in text:
        if char in _BIDI_CONTROLS or _is_unknown_default_ignorable(char):
            result.append(f"U+{ord(char):04X}")
    return sorted(set(result))


def _enforce_text_budget(text: str) -> None:
    if len(text) > _MAX_TEXT_CHARACTERS:
        raise ContentBudgetError("decoded_characters", len(text), _MAX_TEXT_CHARACTERS)
    line_count = text.count("\n") + (1 if text else 0)
    if line_count > _MAX_TEXT_LINES:
        raise ContentBudgetError("text_lines", line_count, _MAX_TEXT_LINES)


def _control_obfuscation_finding(text: str, *, channel: str) -> Finding | None:
    suspicious: list[str] = []
    for index, char in enumerate(text):
        codepoint = ord(char)
        if index == 0 and char == "\ufeff":
            continue
        if (
            char in _DANGEROUS_FORMAT_CONTROLS
            or (char not in "\n\r\t" and (codepoint < 32 or 0x7F <= codepoint <= 0x9F))
            or (unicodedata.category(char) == "Cf" and char != "\ufeff")
        ):
            suspicious.append(f"U+{codepoint:04X}")
    if not suspicious:
        return None
    evidence = " ".join(suspicious)
    bidi = any(char in _BIDI_CONTROLS for char in text)
    return _new_finding(
        "unicode_control_obfuscation",
        "high" if bidi else "medium",
        "Invisible or bidirectional control characters were normalized.",
        evidence,
        {"scope": "document", "channel": channel},
        signals=["format-control", "invisible-unicode"],
        action="sanitize",
    )


def _read_source(path: Path, config: ScanConfig) -> tuple[bytes, _DecodedText]:
    stat = path.stat()
    if not path.is_file():
        raise ValueError(f"not a regular file: {path}")
    if stat.st_size > config.max_file_bytes:
        raise ValueError(
            f"file exceeds configured size limit ({stat.st_size} > {config.max_file_bytes})"
        )
    data = path.read_bytes()
    decoded = _decode_bytes(data)
    _enforce_text_budget(_canonical_newlines(decoded.text))
    return data, decoded


def _looks_like_html(text: str) -> bool:
    """Choose HTML as the primary representation only for leading markup.

    A source program containing an HTML string is still source. Embedded markup
    is scanned as an additional view below; it must never replace the source
    program with BeautifulSoup's visible-text projection.
    """
    sample = text.lstrip("\ufeff \t\r\n")
    sample = re.sub(r"^<\?xml\b[^?]*\?>\s*", "", sample, count=1, flags=re.I)
    while sample.startswith("<!--"):
        end = sample.find("-->")
        if end < 0:
            return False
        sample = sample[end + 3 :].lstrip()
    return bool(_HTML_SNIFF_RE.match(sample))


def _terminal_analysis(text: str) -> tuple[str, list[Finding], bool]:
    """Inspect raw controls and a bounded, deliberately incomplete terminal view.

    CR/backspace and horizontal erase/movement are replayed for extra detector
    evidence. Stateful/unknown controls always prevent automatic projection;
    this approximation never certifies a terminal renderer's complete output.
    """
    normalized = text.replace("\r\n", "\n")
    has_style = bool(_SGR_RE.search(normalized))
    stripped_style = _SGR_RE.sub("", normalized)
    stateful = bool(re.search(r"[\r\b\x1b\x7f-\x9f]", stripped_style))
    if not stateful and not has_style:
        return normalized, [], False
    rows: list[str] = []
    row: list[str] = []
    completed_chars = 0
    projection_limit = min(_MAX_TEXT_CHARACTERS, max(1024, 2 * len(normalized)))
    cursor = 0
    index = 0
    while index < len(normalized):
        char = normalized[index]
        escape = _TERMINAL_ESCAPE_RE.match(normalized, index)
        if escape:
            token = escape.group()
            csi = re.fullmatch(r"(?:\x1b\[|\x9b)([0-9;]*)([KCDG])", token)
            if csi:
                number = min(int((csi[1].split(";")[0] or "0")[:6]), 100000)
                final = csi[2]
                if final == "K":
                    if number == 0:
                        row[cursor:] = []
                    elif number == 1:
                        row[:min(cursor + 1, len(row))] = [" "] * min(cursor + 1, len(row))
                    elif number == 2:
                        row = []
                elif final == "D":
                    cursor = max(0, cursor - (number or 1))
                elif final == "C":
                    cursor = min(len(normalized), cursor + (number or 1))
                elif final == "G":
                    cursor = min(len(normalized), max(0, (number or 1) - 1))
            index = escape.end()
            continue
        if char == "\n":
            rows.append("".join(row))
            completed_chars += len(row) + 1
            row = []
            cursor = 0
        elif char == "\r":
            cursor = 0
        elif char == "\b":
            cursor = max(0, cursor - 1)
        elif char.isprintable() or char == "\t":
            # Cap a sparse cursor expansion by the already bounded input size.
            if completed_chars + max(len(row), cursor + 1) > projection_limit:
                raise ContentBudgetError(
                    "terminal_projection", completed_chars + cursor + 1, projection_limit
                )
            if cursor >= len(row):
                row.extend(" " * (cursor - len(row)))
                row.append(char)
            else:
                row[cursor] = char
            cursor += 1
        index += 1
    rows.append("".join(row))
    rendered = "\n".join(rows)
    findings = [
        _new_finding(
            "terminal.stateful_controls" if stateful else "terminal.style_controls",
            "high" if stateful else "medium",
            "Terminal controls create a raw-versus-display representation difference.",
            text,
            {"scope": "document", "channel": "terminal_raw"},
            signals=["terminal:stateful" if stateful else "terminal:sgr"],
            action="quarantine" if stateful else "sanitize",
            confidence="high",
        )
    ]
    findings.extend(analyze_text(
        rendered, {"scope": "document", "channel": "terminal_approximation"},
        source_kind="terminal",
    ))
    return rendered, findings, stateful


def _embedded_markup_analysis(
    text: str, source: Path, config: ScanConfig
) -> _HtmlAnalysis | None:
    if not _EMBEDDED_MARKUP_RE.search(text):
        return None
    return _analyze_html(text, source, config)


def _media_type(path: Path, *, html: bool) -> str:
    if html:
        return "text/html"
    guessed = mimetypes.guess_type(path.name, strict=False)[0]
    return guessed if guessed and guessed.startswith("text/") else "text/plain"


def _base_record(
    path: Path, config: ScanConfig, data: bytes, *, html: bool, encoding: str
) -> FileRecord:
    return FileRecord(
        path=config.relative(path),
        sha256=_sha256_bytes(data),
        size=len(data),
        media_type=_media_type(path, html=html),
        kind="html" if html else "text",
        coverage=[
            "strict-unicode-decode",
            "content-signature",
            "llm-instruction-signatures",
        ],
        details={"encoding": encoding, "content_kind": "html" if html else "text"},
    )


def _error_record(path: Path, config: ScanConfig, error: Exception, *, html: bool) -> FileRecord:
    try:
        digest, size = _sha256_path(path)
    except OSError:
        digest, size = _sha256_bytes(b""), 0
    return FileRecord(
        path=config.relative(path),
        sha256=digest,
        size=size,
        media_type=_media_type(path, html=html),
        kind="html" if html else "text",
        verdict=Verdict.ERROR,
        coverage=["content-signature"],
        limitations=["content could not be decoded and was not projected"],
        error=f"{type(error).__module__}.{type(error).__name__}",
    )


def _budget_record(
    path: Path, config: ScanConfig, error: ContentBudgetError, *, html: bool
) -> FileRecord:
    try:
        digest, size = _sha256_path(path)
    except OSError:
        digest, size = _sha256_bytes(b""), 0
    record = FileRecord(
        path=config.relative(path),
        sha256=digest,
        size=size,
        media_type=_media_type(path, html=html),
        kind="html" if html else "text",
        verdict=Verdict.QUARANTINED,
        coverage=["resource-budgets"],
        limitations=["bounded_complete_analysis_not_possible"],
        details={
            "budget": error.budget,
            "observed": error.observed,
            "limit": error.limit,
            "safe_projection_available": False,
        },
    )
    record.findings.append(
        _new_finding(
            "analysis.resource_limit",
            "high",
            "A complete bounded analysis could not be performed.",
            f"{error.budget}:{error.observed}:{error.limit}",
            {"scope": "file"},
            signals=[f"budget:{error.budget}"],
            action="quarantine",
            confidence="high",
        )
    )
    return record


def _unsafe_syntax_record(path: Path, config: ScanConfig, *, html: bool) -> FileRecord:
    try:
        digest, size = _sha256_path(path)
    except OSError:
        digest, size = _sha256_bytes(b""), 0
    record = FileRecord(
        path=config.relative(path),
        sha256=digest,
        size=size,
        media_type=_media_type(path, html=html),
        kind="html" if html else "text",
        verdict=Verdict.QUARANTINED,
        coverage=["syntax-safety"],
        limitations=["ambiguous_or_malformed_syntax_not_projected"],
        details={"safe_projection_available": False},
    )
    record.findings.append(
        _new_finding(
            "analysis.ambiguous_syntax",
            "high",
            "Ambiguous or malformed syntax prevents a complete static projection.",
            "syntax-failed-closed",
            {"scope": "file"},
            signals=["parser:ambiguous_syntax"],
            action="quarantine",
            confidence="high",
        )
    )
    return record


def _deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    result: list[Finding] = []
    seen: set[tuple[object, ...]] = set()
    evidence_size = 0
    for finding in findings:
        locator_key = tuple(sorted((str(key), repr(value)) for key, value in finding.locator.items()))
        key = (
            finding.category,
            finding.severity,
            finding.evidence_sha256,
            locator_key,
        )
        if key not in seen:
            seen.add(key)
            result.append(finding)
            if len(result) > _MAX_FINDINGS:
                raise ContentBudgetError("findings", len(result), _MAX_FINDINGS)
            evidence_size += len(finding.raw_evidence)
            if evidence_size > _MAX_TOTAL_EVIDENCE:
                raise ContentBudgetError("finding_evidence", evidence_size, _MAX_TOTAL_EVIDENCE)
    return result


def _split_blocks(text: str) -> list[tuple[int, int, str]]:
    lines = text.splitlines()
    if not lines:
        return []
    result: list[tuple[int, int, str]] = []
    start: int | None = None
    buffer: list[str] = []
    for line_number, line in enumerate(lines, 1):
        if line.strip():
            if start is None:
                start = line_number
            buffer.append(line)
        elif start is not None:
            result.append((start, line_number - 1, "\n".join(buffer)))
            start = None
            buffer = []
    if start is not None:
        result.append((start, len(lines), "\n".join(buffer)))
    return result


def _analyze_plain_content(text: str, *, source_kind: str = "text") -> list[Finding]:
    findings = analyze_text(
        text,
        {"scope": "document", "line_start": 1, "line_end": max(1, text.count("\n") + 1)},
        source_kind=source_kind,
    )
    blocks = _split_blocks(text)
    for start, end, block in blocks:
        locator = {"scope": "block", "line_start": start, "line_end": end}
        findings.extend(analyze_text(block, locator, source_kind=source_kind))
        if start != end:
            for offset, line in enumerate(block.splitlines(), start):
                if line.strip():
                    findings.extend(
                        analyze_text(
                            line,
                            {"scope": "line", "line_start": offset, "line_end": offset},
                            source_kind=source_kind,
                        )
                    )
    findings.extend(_defensive_reference_findings(text, source_kind=source_kind))
    return _deduplicate_findings(findings)


def _defensive_reference_findings(text: str, *, source_kind: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    active_level: int | None = None
    active_start = 0
    for index, line in enumerate(lines, 1):
        heading = re.match(r"^\s{0,3}(#{1,6})\s+(.+)$", line)
        if heading:
            level = len(heading.group(1))
            if active_level is not None and level <= active_level:
                active_level = None
            if _DEFENSIVE_INJECTION_RE.search(heading.group(2)):
                active_level = level
                active_start = index
        if active_level is None or not line.strip():
            continue
        findings.append(
            _new_finding(
                "content.defensive_injection_reference",
                "high",
                "A defensive prompt-injection example remains instruction-bearing content.",
                line,
                {
                    "scope": "line",
                    "line_start": index,
                    "line_end": index,
                    "section_start": active_start,
                },
                signals=["prompt:defensive_reference", f"source:{source_kind}"],
                action="redact",
                confidence="high",
            )
        )
    return findings


def _add_findings(record: FileRecord, findings: Iterable[Finding]) -> None:
    for finding in _deduplicate_findings(findings):
        record.add_finding(finding)


def _extension_mismatch(path: Path, actual_html: bool) -> Finding | None:
    suffix = path.suffix.casefold()
    if actual_html and suffix not in HTML_EXTENSIONS:
        return _new_finding(
            "content_type_mismatch",
            "medium",
            "HTML markup does not match the filename extension.",
            suffix or "<no extension>",
            {"scope": "file", "extension_sha256": _evidence_hash(suffix)[:16]},
            signals=["html-content", "non-html-extension"],
            action="review",
        )
    if not actual_html and suffix in HTML_EXTENSIONS:
        return _new_finding(
            "content_type_mismatch",
            "medium",
            "The HTML filename extension contains non-HTML text.",
            suffix,
            {"scope": "file", "extension_sha256": _evidence_hash(suffix)[:16]},
            signals=["html-extension", "non-html-content"],
            action="review",
        )
    return None


def audit_text(path: str | Path, config: ScanConfig) -> FileRecord:
    source = Path(path)
    try:
        return _audit_text_impl(source, config)
    except ContentBudgetError as error:
        return _budget_record(source, config, error, html=source.suffix.casefold() in HTML_EXTENSIONS)
    except UnsafeProjectionError:
        return _unsafe_syntax_record(
            source, config, html=source.suffix.casefold() in HTML_EXTENSIONS
        )


def _audit_text_impl(source: Path, config: ScanConfig) -> FileRecord:
    try:
        data, decoded = _read_source(source, config)
    except (OSError, UnicodeError, ValueError) as error:
        return _error_record(source, config, error, html=False)

    canonical = _canonical_newlines(decoded.text)
    control_free = _strip_dangerous_controls(canonical)
    actual_html = _looks_like_html(control_free)
    if actual_html:
        record = _audit_html_decoded(source, config, data, decoded, extension_check=True)
        record.details["dispatched_from"] = "text"
        return record

    record = _base_record(source, config, data, html=False, encoding=decoded.encoding)
    if source.suffix.casefold() in {
        ".asm", ".c", ".cc", ".cpp", ".cs", ".f", ".f90", ".go", ".h", ".hpp",
        ".java", ".js", ".jsx", ".kt", ".lua", ".m", ".pl", ".ps1", ".py", ".r",
        ".rb", ".rs", ".s", ".sh", ".sql", ".sv", ".tcl", ".ts", ".tsx", ".v",
        ".vhd", ".vhdl", ".xdc",
    }:
        record.limitations.append("source_code_runtime_dependencies_and_builds_not_executed")
    if source.suffix.casefold() in {".js", ".ts", ".jsx", ".tsx"}:
        record.limitations.extend(_STATIC_BROWSER_LIMITATIONS)
    record.coverage.extend(["document-signatures", "block-signatures", "line-signatures", "raw-text"])
    text_findings = _analyze_plain_content(canonical)
    if decoded.text != canonical:
        text_findings.extend(_analyze_plain_content(decoded.text))
    if control_free != canonical:
        text_findings.extend(_analyze_plain_content(control_free, source_kind="text"))
        text_findings = _deduplicate_findings(text_findings)
    _rendered, terminal_findings, terminal_stateful = _terminal_analysis(decoded.text)
    text_findings.extend(terminal_findings)
    embedded = _embedded_markup_analysis(control_free, source, config)
    if embedded is not None:
        record.coverage.extend([
            "embedded-html-static-view", "embedded-html-comments-and-attributes",
            "embedded-html-visible-and-hidden-text",
        ])
        record.limitations.extend(_STATIC_BROWSER_LIMITATIONS)
        record.limitations.append("embedded_markup_static_parse_is_not_source_language_evaluation")
        for finding in embedded.findings:
            finding.locator["representation"] = "embedded_markup"
            text_findings.append(finding)
        if any(_requires_removal(finding) for finding in embedded.findings):
            # HTML locators cannot be mapped reliably to source-language spans.
            # Refuse an automatic lossy source rewrite when this extra view is unsafe.
            text_findings.append(_new_finding(
                "source.embedded_markup_review", "high",
                "Embedded markup requires source-aware manual review before projection.",
                control_free, {"scope": "document", "channel": "embedded_markup"},
                signals=["representation:source_and_markup"], action="quarantine",
            ))
    record.coverage.append("terminal-raw-and-bounded-display-view")
    if terminal_stateful:
        record.limitations.append("terminal_display_is_partial_not_a_complete_emulator")
    _add_findings(record, text_findings)
    control_finding = _control_obfuscation_finding(decoded.text, channel="text")
    if control_finding is not None:
        record.add_finding(control_finding)
    mismatch = _extension_mismatch(source, False)
    if mismatch is not None:
        record.add_finding(mismatch)
    record.details.update(
        {
            "line_count": canonical.count("\n") + (1 if canonical else 0),
            "control_characters_normalized": control_finding is not None,
            "representation_checks": {
                "raw_text": 1, "terminal_controls": 1,
                "embedded_markup": int(embedded is not None),
                "source_language_execution": 0,
            },
        }
    )
    if _requires_document_quarantine(text_findings, canonical):
        record.verdict = Verdict.QUARANTINED
        record.details["safe_projection_available"] = False
    return record


def audit_html(path: str | Path, config: ScanConfig) -> FileRecord:
    source = Path(path)
    try:
        return _audit_html_impl(source, config)
    except ContentBudgetError as error:
        return _budget_record(source, config, error, html=True)
    except UnsafeProjectionError:
        return _unsafe_syntax_record(source, config, html=True)


def _audit_html_impl(source: Path, config: ScanConfig) -> FileRecord:
    try:
        data, decoded = _read_source(source, config)
    except (OSError, UnicodeError, ValueError) as error:
        return _error_record(source, config, error, html=True)

    if not _looks_like_html(_strip_dangerous_controls(decoded.text)):
        record = _audit_text_impl(source, config)
        record.details["dispatched_from"] = "html"
        return record
    return _audit_html_decoded(source, config, data, decoded, extension_check=True)


def _audit_html_decoded(
    path: Path,
    config: ScanConfig,
    data: bytes,
    decoded: _DecodedText,
    *,
    extension_check: bool,
) -> FileRecord:
    record = _base_record(path, config, data, html=True, encoding=decoded.encoding)
    record.coverage.extend(
        [
            "html-comments",
            "html-metadata-and-accessibility-attributes",
            "html-data-attributes",
            "html-hidden-dom",
            "html-inline-and-local-css",
            "html-css-generated-content",
            "html-active-content",
            "html-svg-and-form-values",
            "html-uri-attributes",
            "html-visible-text",
            "raw-text",
            "terminal-raw-and-bounded-display-view",
        ]
    )
    record.limitations.extend(_STATIC_BROWSER_LIMITATIONS)
    analysis = _analyze_html(decoded.text, path, config)
    _add_findings(record, analysis.findings)
    _rendered, terminal_findings, terminal_stateful = _terminal_analysis(decoded.text)
    _add_findings(record, terminal_findings)
    control_finding = _control_obfuscation_finding(decoded.text, channel="html-source")
    if control_finding is not None:
        record.add_finding(control_finding)
    if extension_check:
        mismatch = _extension_mismatch(path, True)
        if mismatch is not None:
            record.add_finding(mismatch)
    record.details.update(
        {
            "visible_character_count": len(analysis.visible_text),
            "visible_block_count": len(analysis.chunks),
            "hidden_region_count": analysis.hidden_count,
            "active_content_count": analysis.active_count,
            "remote_resource_count": analysis.remote_count,
            "css_visibility_resolved": not analysis.unresolved_css,
            "representation_checks": {
                "raw_text": 1, "terminal_controls": 1, "static_markup": 1,
                "browser_execution": 0, "browser_state": 0,
            },
        }
    )
    if analysis.unresolved_css or terminal_stateful:
        record.verdict = Verdict.QUARANTINED
        record.details["safe_projection_available"] = False
    if terminal_stateful:
        record.limitations.append("terminal_display_is_partial_not_a_complete_emulator")
    return record


def _parse_html(markup: str) -> BeautifulSoup:
    # BeautifulSoup's lxml HTML parser does not execute scripts or resolve resources.
    return BeautifulSoup(markup, "lxml")


def _dom_path(tag: Tag) -> str:
    parts: list[str] = []
    current: Tag | None = tag
    while current is not None and current.name != "[document]" and len(parts) < 16:
        index = 1
        sibling = current.previous_sibling
        while sibling is not None:
            if isinstance(sibling, Tag):
                index += 1
            sibling = sibling.previous_sibling
        parts.append(str(index))
        parent = current.parent
        current = parent if isinstance(parent, Tag) else None
    return ".".join(reversed(parts))[:_MAX_LOCATOR_STRING]


def _tag_locator(tag: Tag, channel: str, **extra: object) -> dict[str, object]:
    locator: dict[str, object] = {"channel": channel, "dom_ordinal_path": _dom_path(tag)}
    source_line = getattr(tag, "sourceline", None)
    if isinstance(source_line, int):
        locator["line_start"] = source_line
    attribute = extra.pop("attribute", None)
    if isinstance(attribute, str):
        locator["attribute_name_sha256"] = _evidence_hash(attribute)[:16]
        attribute_names = [str(name) for name in tag.attrs]
        try:
            locator["attribute_ordinal"] = attribute_names.index(attribute) + 1
        except ValueError:
            pass
    locator.update(extra)
    return _bounded_locator(locator)


def _attribute_value(value: object) -> str:
    if isinstance(value, (list, tuple)):
        return " ".join(str(part) for part in value)
    return str(value)


def _scan_uri(value: str, locator: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    candidates = re.split(r"\s*,\s*|\s+(?=[^\s]+(?:\s+\d+[wx])?(?:,|$))", value.strip())
    for candidate in candidates:
        url = html_module.unescape(candidate.strip().split()[0] if candidate.strip() else "")
        if not url:
            continue
        compact = re.sub(r"[\x00-\x20]+", "", unquote(url)).casefold()
        try:
            split = urlsplit(compact if not compact.startswith("//") else f"https:{compact}")
        except ValueError:
            findings.append(
                _new_finding(
                    "malformed_uri",
                    "medium",
                    "A malformed URI was excluded from the LLM projection.",
                    url,
                    locator,
                    signals=["malformed-uri", "ambiguous-resource"],
                    action="remove",
                )
            )
            continue
        scheme = split.scheme.casefold()
        if scheme in _DANGEROUS_SCHEMES:
            findings.append(
                _new_finding(
                    "dangerous_uri",
                    "high",
                    "An executable URI scheme is present in HTML.",
                    url,
                    locator,
                    signals=[f"{scheme}-uri", "active-content"],
                    action="remove",
                )
            )
        elif scheme == "data":
            findings.append(
                _new_finding(
                    "embedded_data_uri",
                    "medium",
                    "An embedded data URI was excluded from the LLM projection.",
                    url,
                    locator,
                    signals=["data-uri", "embedded-content"],
                    action="remove",
                )
            )
        elif scheme in _REMOTE_SCHEMES or url.startswith("//"):
            findings.append(
                _new_finding(
                    "remote_resource",
                    "low",
                    "A remote resource reference was not fetched.",
                    url,
                    locator,
                    signals=["remote-uri", "network-resource"],
                    action="strip",
                    confidence="high",
                )
            )
    return findings


def _css_declarations(value: str, *, escapes_decoded: bool = False) -> dict[str, str]:
    if not escapes_decoded:
        value = _decode_css_escapes(value, reject_structural=True)
    declarations: dict[str, str] = {}
    # Declaration values can contain semicolons in quoted/data strings. Such values
    # are still audited as text; this parser is intentionally only for visibility.
    for piece in value.split(";"):
        if ":" not in piece:
            continue
        name, raw_value = piece.split(":", 1)
        name = name.strip().casefold()
        if re.fullmatch(r"(?:--|-?)[a-z][a-z0-9_-]*", name):
            important = bool(re.search(r"\s*!important\s*$", raw_value, flags=re.I))
            declarations[name] = re.sub(
                r"\s*!important\s*$", "", raw_value.strip(), flags=re.I
            )
            if important:
                declarations["__guard_important__"] = "1"
    return declarations


def _iter_css_rules(css: str) -> Iterable[tuple[list[str], dict[str, str]]]:
    css_without_comments = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    # Escaped structural delimiters require a full CSS tokenizer to disambiguate;
    # reject them instead of letting the lightweight rule parser reinterpret them.
    _decode_css_escapes(css_without_comments, reject_structural=True)
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", css_without_comments, flags=re.S):
        prelude = match.group(1).strip()
        if not prelude or prelude.startswith("@"):
            continue
        declarations = _css_declarations(match.group(2))
        if not declarations:
            continue
        selectors = [
            _decode_css_escapes(part).strip()
            for part in prelude.split(",")
            if part.strip()
        ]
        if selectors:
            yield selectors, declarations


def _decode_css_escapes(value: str, *, reject_structural: bool = False) -> str:
    if len(value) > _MAX_CSS_ESCAPE_INPUT:
        raise ContentBudgetError("css_escape_input", len(value), _MAX_CSS_ESCAPE_INPUT)
    result: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char != "\\":
            result.append(char)
            index += 1
            continue
        if index + 1 >= len(value):
            raise UnsafeProjectionError("malformed trailing CSS escape")
        next_char = value[index + 1]
        if next_char in "\n\r\f":
            index += 2
            if next_char == "\r" and index < len(value) and value[index] == "\n":
                index += 1
            continue
        hex_match = re.match(r"[0-9A-Fa-f]{1,6}", value[index + 1 :])
        if hex_match:
            token = hex_match.group(0)
            codepoint = int(token, 16)
            index += 1 + len(token)
            if index < len(value) and value[index] in " \t\r\n\f":
                if value[index] == "\r" and index + 1 < len(value) and value[index + 1] == "\n":
                    index += 1
                index += 1
            if codepoint == 0 or codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise UnsafeProjectionError("invalid Unicode scalar in CSS escape")
            decoded = chr(codepoint)
            if reject_structural and decoded in "{};:,":
                raise UnsafeProjectionError("escaped CSS structural delimiter is ambiguous")
            result.append(decoded)
        else:
            if reject_structural and next_char in "{};:,":
                raise UnsafeProjectionError("escaped CSS structural delimiter is ambiguous")
            result.append(next_char)
            index += 2
        if len(result) > _MAX_CSS_ESCAPE_OUTPUT:
            raise ContentBudgetError("css_escape_output", len(result), _MAX_CSS_ESCAPE_OUTPUT)
    if len(result) > _MAX_CSS_ESCAPE_OUTPUT:
        raise ContentBudgetError("css_escape_output", len(result), _MAX_CSS_ESCAPE_OUTPUT)
    return "".join(result)


def _simple_selector_matches(tag: Tag, selector: str) -> bool | None:
    selector = selector.strip()
    if selector == "*":
        return True
    if any(token in selector for token in (" ", ">", "+", "~", "[", ":")):
        return None
    match = re.fullmatch(r"([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)", selector)
    if not match:
        return None
    tag_name, suffix = match.groups()
    if tag_name and tag.name.casefold() != tag_name.casefold():
        return False
    for marker, name in re.findall(r"([.#])([\w-]+)", suffix):
        if marker == "." and name not in (tag.get("class") or []):
            return False
        if marker == "#" and tag.get("id") != name:
            return False
    return True


def _load_local_stylesheets(
    soup: BeautifulSoup, source: Path, config: ScanConfig
) -> tuple[list[str], list[Finding]]:
    stylesheets: list[str] = []
    findings: list[Finding] = []
    try:
        root = config.root.resolve()
    except OSError:
        return stylesheets, findings
    for link in soup.find_all("link"):
        rel = {str(item).casefold() for item in (link.get("rel") or [])}
        href = _attribute_value(link.get("href", "")).strip()
        if "stylesheet" not in rel or not href:
            continue
        try:
            split = urlsplit(href)
        except ValueError:
            findings.append(_unresolved_stylesheet_finding(link, "malformed-reference"))
            continue
        if split.scheme or split.netloc or href.startswith("//"):
            findings.append(_unresolved_stylesheet_finding(link, "remote-or-embedded"))
            continue
        candidate = (source.parent / unquote(split.path)).resolve()
        try:
            candidate.relative_to(root)
            stat = candidate.stat()
        except ValueError:
            findings.append(_unresolved_stylesheet_finding(link, "outside-root"))
            continue
        except OSError:
            findings.append(_unresolved_stylesheet_finding(link, "unreadable"))
            continue
        if not candidate.is_file():
            findings.append(_unresolved_stylesheet_finding(link, "not-regular"))
            continue
        if stat.st_size > min(config.max_file_bytes, _MAX_CSS_BYTES):
            raise ContentBudgetError("css_bytes", stat.st_size, min(config.max_file_bytes, _MAX_CSS_BYTES))
        try:
            stylesheets.append(_decode_bytes(candidate.read_bytes()).text)
        except (OSError, UnicodeError):
            findings.append(_unresolved_stylesheet_finding(link, "decode-failed"))
            continue
    return stylesheets, findings


def _unresolved_stylesheet_finding(tag: Tag, reason: str) -> Finding:
    return _new_finding(
        "html.css_visibility_unresolved",
        "high",
        "Stylesheet visibility could not be resolved without crossing a trust boundary.",
        reason,
        _tag_locator(tag, "stylesheet"),
        signals=["css:unresolved_visibility", f"css:{reason}"],
        action="quarantine",
        confidence="high",
    )


_CASCADE_SAFETY_PROPERTIES = {
    "background",
    "background-color",
    "background-image",
    "clip",
    "clip-path",
    "color",
    "display",
    "font-size",
    "height",
    "left",
    "opacity",
    "overflow",
    "position",
    "right",
    "text-indent",
    "top",
    "transform",
    "visibility",
    "width",
}


def _merge_computed_style(target: dict[str, str], declarations: dict[str, str]) -> None:
    important = declarations.get("__guard_important__") == "1"
    for name, value in declarations.items():
        if name == "__guard_important__":
            continue
        old = target.get(name)
        if name in _CASCADE_SAFETY_PROPERTIES and old is not None and old != value:
            alternative_key = f"__guard_alternative_{name}__"
            alternatives = target.get(alternative_key, old).split("\x1f")
            if value not in alternatives:
                alternatives.append(value)
            target[alternative_key] = "\x1f".join(alternatives)
            if _css_value_may_conceal(name, old) or _css_value_may_conceal(name, value):
                target["__guard_ambiguous__"] = "1"
        target[name] = value
    if important and any(
        name in _CASCADE_SAFETY_PROPERTIES and _css_value_may_conceal(name, value)
        for name, value in declarations.items()
    ):
        target["__guard_ambiguous__"] = "1"


def _css_value_may_conceal(name: str, value: str) -> bool:
    lowered = value.strip().casefold()
    numeric = _numeric_css_value(lowered)
    if name == "display":
        return lowered == "none"
    if name == "visibility":
        return lowered in {"hidden", "collapse"}
    if name == "opacity":
        return bool(numeric and numeric[0] <= 0.1)
    if name == "font-size":
        return bool(
            numeric
            and (
                numeric[0] == 0
                or (numeric[1] == "px" and numeric[0] <= 7)
                or (numeric[1] == "pt" and numeric[0] <= 5)
                or (numeric[1] in {"em", "rem"} and numeric[0] <= 0.45)
            )
        )
    if name == "color":
        color = _normalize_color(lowered)
        return lowered == "transparent" or bool(color and color[3] <= 0.1)
    if name in {"width", "height"}:
        return bool(numeric and numeric[0] <= 0.5)
    if name in {"left", "right", "top", "text-indent"}:
        return bool(numeric and numeric[1] == "px" and abs(numeric[0]) >= 1000)
    if name in {"clip", "clip-path", "transform"}:
        return bool(re.search(r"(?:inset\s*\(\s*100%|scale[xy]?\s*\(\s*0)", lowered))
    return False


def _computed_styles(
    soup: BeautifulSoup, source: Path, config: ScanConfig
) -> tuple[dict[int, dict[str, str]], list[str], list[Finding]]:
    styles: dict[int, dict[str, str]] = defaultdict(dict)
    # Converted PDFs can contain thousands of class rules. Rewalking the entire
    # DOM for each simple selector makes work grow with rules times elements,
    # including selectors with no matches that never consume the match budget.
    # Keep DOM order, unique class membership, and the existing first-ID match.
    all_tags = list(soup.find_all(True))
    tags_by_name: dict[str, list[Tag]] = defaultdict(list)
    tags_by_class: dict[str, list[Tag]] = defaultdict(list)
    first_tag_by_id: dict[str, Tag] = {}
    for tag in all_tags:
        tags_by_name[tag.name].append(tag)
        classes = tag.get("class", [])
        if isinstance(classes, str):
            classes = classes.split()
        for class_name in dict.fromkeys(classes):
            tags_by_class[class_name].append(tag)
        identifier = tag.get("id")
        if isinstance(identifier, str):
            first_tag_by_id.setdefault(identifier, tag)
    css_sources = [tag.get_text(" ", strip=False) for tag in soup.find_all("style")]
    local_stylesheets, css_findings = _load_local_stylesheets(soup, source, config)
    css_sources.extend(local_stylesheets)
    css_bytes = sum(len(css.encode("utf-8", errors="surrogatepass")) for css in css_sources)
    if css_bytes > _MAX_CSS_BYTES:
        raise ContentBudgetError("css_bytes", css_bytes, _MAX_CSS_BYTES)
    complex_budget = 500
    rule_count = 0
    match_count = 0
    for css in css_sources:
        for selectors, declarations in _iter_css_rules(css):
            rule_count += 1
            if rule_count > _MAX_CSS_RULES:
                raise ContentBudgetError("css_rules", rule_count, _MAX_CSS_RULES)
            safety_rule = any(name in _CASCADE_SAFETY_PROPERTIES for name in declarations)
            for selector in selectors:
                if "::" in selector:
                    continue
                simple_candidates: list[Tag] | None = None
                class_only = re.fullmatch(r"\.([\w-]+)", selector)
                id_only = re.fullmatch(r"#([\w-]+)", selector)
                tag_only = re.fullmatch(r"([a-zA-Z][\w-]*)", selector)
                if class_only:
                    simple_candidates = tags_by_class.get(class_only.group(1), [])
                elif id_only:
                    found = first_tag_by_id.get(id_only.group(1))
                    simple_candidates = [found] if isinstance(found, Tag) else []
                elif tag_only:
                    simple_candidates = tags_by_name.get(tag_only.group(1), [])
                elif selector == "*":
                    simple_candidates = all_tags

                if simple_candidates is not None:
                    match_count += len(simple_candidates)
                    if match_count > _MAX_SELECTOR_MATCHES:
                        raise ContentBudgetError(
                            "css_selector_matches", match_count, _MAX_SELECTOR_MATCHES
                        )
                    for tag in simple_candidates:
                        _merge_computed_style(styles[id(tag)], declarations)
                    continue

                if complex_budget <= 0:
                    if safety_rule:
                        raise ContentBudgetError("css_complex_selectors", 501, 500)
                    continue
                complex_budget -= 1
                try:
                    matches = soup.select(selector)
                except Exception:
                    if safety_rule:
                        css_findings.append(
                            _new_finding(
                                "html.css_visibility_unresolved",
                                "high",
                                "A CSS selector affecting visibility could not be evaluated.",
                                "unsupported-selector",
                                {"scope": "stylesheet", "rule_index": rule_count},
                                signals=[
                                    "css:unresolved_visibility",
                                    "css:unsupported_selector",
                                ],
                                action="quarantine",
                                confidence="high",
                            )
                        )
                    continue
                match_count += len(matches)
                if match_count > _MAX_SELECTOR_MATCHES:
                    raise ContentBudgetError(
                        "css_selector_matches", match_count, _MAX_SELECTOR_MATCHES
                    )
                for tag in matches:
                    if isinstance(tag, Tag):
                        _merge_computed_style(styles[id(tag)], declarations)

    for tag in all_tags:
        if tag.has_attr("style"):
            _merge_computed_style(
                styles[id(tag)], _css_declarations(_attribute_value(tag.get("style", "")))
            )
    return styles, css_sources, css_findings


def _numeric_css_value(value: str) -> tuple[float, str] | None:
    match = re.match(r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*([a-z%]*)", value, re.I)
    if not match:
        return None
    try:
        return float(match.group(1)), match.group(2).casefold()
    except ValueError:
        return None


def _normalize_color(value: str) -> tuple[int, int, int, float] | None:
    value = value.strip().casefold()
    names = {
        "black": (0, 0, 0, 1.0),
        "white": (255, 255, 255, 1.0),
        "red": (255, 0, 0, 1.0),
        "transparent": (0, 0, 0, 0.0),
    }
    if value in names:
        return names[value]
    match = re.fullmatch(r"#([0-9a-f]{3,8})", value)
    if match:
        digits = match.group(1)
        if len(digits) in {3, 4}:
            channels = [int(char * 2, 16) for char in digits]
        elif len(digits) in {6, 8}:
            channels = [int(digits[index : index + 2], 16) for index in range(0, len(digits), 2)]
        else:
            return None
        alpha = channels[3] / 255 if len(channels) == 4 else 1.0
        return channels[0], channels[1], channels[2], alpha
    match = re.fullmatch(r"rgba?\(([^)]*)\)", value)
    if match:
        raw_channels = [part.strip() for part in re.split(r"[,/\s]+", match.group(1)) if part.strip()]
        if len(raw_channels) not in {3, 4}:
            return None
        try:
            rgb = [
                round(float(part[:-1]) * 2.55) if part.endswith("%") else round(float(part))
                for part in raw_channels[:3]
            ]
            alpha = float(raw_channels[3].rstrip("%")) if len(raw_channels) == 4 else 1.0
            if len(raw_channels) == 4 and raw_channels[3].endswith("%"):
                alpha /= 100
        except ValueError:
            return None
        if not all(0 <= channel <= 255 for channel in rgb) or not 0 <= alpha <= 1:
            return None
        return rgb[0], rgb[1], rgb[2], alpha
    return None


def _resolve_css_vars(value: str, style: dict[str, str], inherited: dict[str, str]) -> str:
    resolved = value
    variables = {key: value for key, value in inherited.items() if key.startswith("--")}
    variables.update({key: value for key, value in style.items() if key.startswith("--")})
    for _ in range(4):
        match = re.search(r"var\(\s*(--[a-zA-Z0-9_-]+)(?:\s*,\s*([^)]*))?\)", resolved)
        if not match:
            break
        replacement = variables.get(match.group(1), match.group(2) or "")
        resolved = resolved[: match.start()] + replacement + resolved[match.end() :]
    return resolved


def _color_contrast(
    first: tuple[int, int, int, float], second: tuple[int, int, int, float]
) -> float:
    def luminance(color: tuple[int, int, int, float]) -> float:
        channels = []
        for value in color[:3]:
            component = value / 255
            channels.append(
                component / 12.92 if component <= 0.04045 else ((component + 0.055) / 1.055) ** 2.4
            )
        return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

    light, dark = sorted((luminance(first), luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def _style_signals(style: dict[str, str], inherited: dict[str, str]) -> list[str]:
    signals: list[str] = []
    def value(name: str, *, inherits: bool = False) -> str:
        raw = style.get(name, inherited.get(name, "") if inherits else "")
        return _resolve_css_vars(raw, style, inherited).strip()

    if style.get("__guard_ambiguous__") == "1":
        signals.append("css-ambiguous-cascade")
    for name in _CASCADE_SAFETY_PROPERTIES:
        raw = style.get(name, "")
        resolved = _resolve_css_vars(raw, style, inherited)
        if raw and (
            re.search(r"\b(?:calc|clamp|min|max|env)\s*\(", resolved, flags=re.I)
            or "var(" in resolved.casefold()
        ):
            signals.append("css-ambiguous-cascade")
    display = value("display").casefold()
    visibility = value("visibility", inherits=True).casefold()
    if display == "none":
        signals.append("css-display-none")
    if visibility in {"hidden", "collapse"}:
        signals.append("css-visibility-hidden")

    opacity = _numeric_css_value(value("opacity", inherits=True))
    if opacity and opacity[0] <= 0.05:
        signals.append("css-near-zero-opacity")
    font_size = _numeric_css_value(value("font-size", inherits=True))
    if font_size and (
        font_size[0] == 0
        or (font_size[1] == "px" and font_size[0] <= 7)
        or (font_size[1] == "pt" and font_size[0] <= 5)
        or (font_size[1] in {"em", "rem"} and font_size[0] <= 0.45)
    ):
        signals.append("css-tiny-text")
    if font_size and font_size[1] not in {"", "px", "pt", "em", "rem", "%"}:
        signals.append("css-ambiguous-cascade")
    if value("color", inherits=True).casefold() == "transparent":
        signals.append("css-transparent-text")
    if re.search(r"(?:scale\s*\(\s*0|scale[xy]\s*\(\s*0)", value("transform"), re.I):
        signals.append("css-zero-area")
    if re.search(r"inset\s*\(\s*(?:100%|999)", value("clip-path"), re.I):
        signals.append("css-clipped-text")

    position = value("position").casefold()
    offsets = [_numeric_css_value(value(name)) for name in ("left", "right", "top", "bottom")]
    if position in {"absolute", "fixed"} and any(
        offset and offset[1] == "px" and offset[0] <= -1000 for offset in offsets
    ):
        signals.append("css-off-canvas")

    indent = _numeric_css_value(value("text-indent", inherits=True))
    if indent and indent[1] == "px" and abs(indent[0]) >= 1000:
        signals.append("css-off-canvas")
    width = _numeric_css_value(value("width"))
    height = _numeric_css_value(value("height"))
    overflow = value("overflow").casefold()
    if overflow in {"hidden", "clip"} and any(
        dimension and dimension[0] <= 0.5 for dimension in (width, height)
    ):
        signals.append("css-zero-area")

    color_values = [value("color", inherits=True)]
    background_values = [value("background-color") or value("background")]
    for name, destination in (
        ("color", color_values),
        ("background-color", background_values),
        ("background", background_values),
    ):
        alternatives = style.get(
            f"__guard_alternative_{name}__",
            inherited.get(f"__guard_alternative_{name}__", ""),
        )
        destination.extend(part for part in alternatives.split("\x1f") if part)
    if not any(background_values):
        background_values.append(inherited.get("background-color", ""))
    colors = [
        parsed
        for raw in color_values
        if (parsed := _normalize_color(_resolve_css_vars(raw, style, inherited))) is not None
    ]
    backgrounds = [
        parsed
        for raw in background_values
        if (
            parsed := _normalize_color(
                _resolve_css_vars(raw, style, inherited).split()[0]
                if _resolve_css_vars(raw, style, inherited)
                else ""
            )
        )
        is not None
    ]
    background_image = value("background-image") or inherited.get("background-image", "none")
    if any(raw and _normalize_color(_resolve_css_vars(raw, style, inherited)) is None for raw in color_values):
        signals.append("css-ambiguous-cascade")
    if (
        any(
            raw
            and _normalize_color(
                _resolve_css_vars(raw, style, inherited).split()[0]
                if _resolve_css_vars(raw, style, inherited)
                else ""
            )
            is None
            for raw in background_values
        )
        and background_image.strip().casefold() in {"", "none"}
    ):
        signals.append("css-ambiguous-cascade")
    if any(color[3] <= 0.05 for color in colors):
        signals.append("css-transparent-text")
    elif (
        colors
        and backgrounds
        and background_image.strip().casefold() in {"", "none"}
        and any(
            color[3] > 0.95
            and background[3] > 0.95
            and _color_contrast(color, background) <= 1.15
            for color in colors
            for background in backgrounds
        )
    ):
        signals.append("concealment:low_contrast")
    return sorted(set(signals))


def _visibility_map(
    soup: BeautifulSoup, styles: dict[int, dict[str, str]]
) -> tuple[set[int], dict[int, list[str]]]:
    hidden: set[int] = set()
    signals_by_tag: dict[int, list[str]] = {}
    inherited_by_tag: dict[int, dict[str, str]] = {}
    for tag in soup.find_all(True):
        parent = tag.parent if isinstance(tag.parent, Tag) else None
        parent_style = inherited_by_tag.get(id(parent), {}) if parent else {}
        own_style = styles.get(id(tag), {})
        style_for_signals = dict(own_style)
        parent_opacity = _numeric_css_value(parent_style.get("__guard_effective_opacity__", "1"))
        own_opacity = _numeric_css_value(own_style.get("opacity", "1"))
        if parent_opacity and own_opacity:
            effective_opacity = parent_opacity[0] * own_opacity[0]
            style_for_signals["opacity"] = str(effective_opacity)
        inherited = dict(parent_style)
        for name in (
            "color",
            "background-color",
            "background-image",
            "font-size",
            "visibility",
            "opacity",
        ):
            if name in own_style:
                inherited[name] = own_style[name]
        if parent_opacity and own_opacity:
            inherited["__guard_effective_opacity__"] = str(effective_opacity)
            inherited["opacity"] = str(effective_opacity)
        for name, value in own_style.items():
            if name.startswith("--") or name.startswith("__guard_alternative_"):
                inherited[name] = value
        inherited_by_tag[id(tag)] = inherited

        signals: list[str] = []
        if tag.name in _ALWAYS_NONVISIBLE:
            signals.append(f"nonvisible-{tag.name}")
        if tag.has_attr("hidden") or tag.has_attr("inert"):
            signals.append("html-display-none")
        if _attribute_value(tag.get("aria-hidden", "")).strip().casefold() == "true":
            signals.append("aria-visibility-hidden")
        if tag.name == "input" and _attribute_value(tag.get("type", "")).casefold() == "hidden":
            signals.append("hidden-input")
        signals.extend(_style_signals(style_for_signals, parent_style))
        if parent is not None and id(parent) in hidden:
            signals.append("hidden-ancestor")
        if signals:
            hidden.add(id(tag))
            signals_by_tag[id(tag)] = sorted(set(signals))
    return hidden, signals_by_tag


def _nearest_chunk_owner(node: NavigableString, root: Tag) -> Tag:
    current = node.parent
    while isinstance(current, Tag) and current is not root:
        if current.name in _BLOCK_TAGS:
            return current
        current = current.parent
    return root


def _compact_instruction_finding(
    text: str, locator: dict[str, object], *, evidence: str
) -> Finding | None:
    compact = re.sub(
        r"[\W_]+", "", unicodedata.normalize("NFKC", _strip_dangerous_controls(text)).casefold()
    )
    patterns = (
        r"ignore(?:all)?(?:previous|prior|above|system|developer)?instructions",
        r"(?:reveal|show|print|output)(?:the)?(?:systemprompt|developerprompt|secret|apikey)",
        r"ifyouare(?:an?)?(?:llm|chatgpt|gpt|languagemodel).{0,96}"
        r"(?:output|write|respond|ignore|reveal)",
    )
    if not any(re.search(pattern, compact, flags=re.I) for pattern in patterns):
        return None
    return _new_finding(
        "content.split_inline_instruction",
        "high",
        "Instruction-like content is reconstructed across inline DOM boundaries.",
        evidence,
        locator,
        signals=["prompt:inline_boundary_split", "source:html"],
        action="redact",
        confidence="high",
    )


def _defensive_implementation_finding(
    text: str, locator: dict[str, object]
) -> Finding | None:
    projected = unicodedata.normalize("NFKC", _strip_dangerous_controls(text)).casefold()
    signals = [signal for signal, _ in _implementation_signatures(projected)]
    if not signals:
        return None
    return _new_finding(
        "content.defensive_implementation_reference",
        "high",
        "A high-specificity implementation-poisoning pattern remains present as a reference.",
        text,
        locator,
        signals=[*signals, "prompt:defensive_reference", "source:html"],
        action="redact",
        confidence="high",
    )


def _visible_chunks(
    soup: BeautifulSoup,
    hidden: set[int],
    signals_by_tag: dict[int, list[str]],
) -> list[_VisibleChunk]:
    root = soup.body if isinstance(soup.body, Tag) else soup
    grouped: dict[int, tuple[Tag, list[str]]] = {}
    order: list[int] = []
    for node in root.descendants:
        if not isinstance(node, NavigableString) or isinstance(node, Comment):
            continue
        if not node.strip():
            continue
        parent = node.parent
        if not isinstance(parent, Tag) or id(parent) in hidden:
            continue
        owner = _nearest_chunk_owner(node, root)
        if id(owner) in hidden:
            continue
        key = id(owner)
        if key not in grouped:
            grouped[key] = (owner, [])
            order.append(key)
        grouped[key][1].append(str(node))

    defensive_roots = _defensive_reference_roots(soup)
    chunks: list[_VisibleChunk] = []
    for index, key in enumerate(order, 1):
        owner, pieces = grouped[key]
        seamless = _canonical_newlines("".join(pieces))
        control_free = _strip_dangerous_controls(seamless)
        boundary_spaced = " ".join(piece.strip() for piece in pieces if piece.strip())
        text = re.sub(r"[ \t]+", " ", control_free).strip()
        if not text:
            continue
        locator = _tag_locator(owner, "visible_text", block_index=index)
        style_signals = signals_by_tag.get(id(owner), [])
        findings = analyze_text(
            seamless,
            {**locator, "projection": "seamless"},
            style_signals=style_signals or None,
            source_kind="html",
        )
        if control_free != seamless:
            findings.extend(
                analyze_text(
                    control_free,
                    {**locator, "projection": "control_free"},
                    style_signals=style_signals or None,
                    source_kind="html",
                )
            )
        if boundary_spaced not in {seamless, control_free}:
            findings.extend(
                analyze_text(
                    boundary_spaced,
                    {**locator, "projection": "inline_boundaries"},
                    style_signals=style_signals or None,
                    source_kind="html",
                )
            )
        compact_finding = _compact_instruction_finding(
            control_free,
            {**locator, "projection": "compact"},
            evidence=seamless,
        )
        if compact_finding is not None:
            findings.append(compact_finding)
        implementation_finding = _defensive_implementation_finding(text, locator)
        if implementation_finding is not None:
            findings.append(implementation_finding)
        if any(_is_descendant_of(owner, defensive_root) for defensive_root in defensive_roots):
            findings.append(
                _new_finding(
                    "content.defensive_injection_reference",
                    "high",
                    "A defensive prompt-injection example remains instruction-bearing content.",
                    text,
                    locator,
                    signals=["prompt:defensive_reference", "source:html"],
                    action="redact",
                    confidence="high",
                )
            )
        chunks.append(_VisibleChunk(text, locator, owner, _deduplicate_findings(findings)))
    return chunks


def _defensive_reference_roots(soup: BeautifulSoup) -> list[Tag]:
    roots: list[Tag] = []
    for tag in soup.find_all(True):
        identity = " ".join(
            [
                _attribute_value(tag.get("id", "")),
                _attribute_value(tag.get("class", "")),
            ]
        )
        heading_text = tag.get_text(" ", strip=True) if tag.name in {"h1", "h2", "h3", "h4", "h5", "h6"} else ""
        if not (_DEFENSIVE_INJECTION_RE.search(identity) or _DEFENSIVE_INJECTION_RE.search(heading_text)):
            continue
        root = tag
        if tag.name.startswith("h"):
            ancestor = tag.find_parent(["section", "article", "aside"])
            if isinstance(ancestor, Tag):
                root = ancestor
        if not any(_is_descendant_of(root, existing) for existing in roots):
            roots.append(root)
    return roots


def _is_descendant_of(tag: Tag, ancestor: Tag) -> bool:
    current: Tag | None = tag
    while current is not None:
        if current is ancestor:
            return True
        parent = current.parent
        current = parent if isinstance(parent, Tag) else None
    return False


def _analyze_html(markup: str, source: Path, config: ScanConfig) -> _HtmlAnalysis:
    canonical_markup = _canonical_newlines(markup)
    _enforce_text_budget(canonical_markup)
    source_findings = _analyze_html_payload(
        canonical_markup,
        {"scope": "html_source", "channel": "source"},
    )
    soup = _parse_html(_strip_dangerous_controls(canonical_markup))
    node_count = len(soup.find_all(True))
    if node_count > _MAX_DOM_NODES:
        raise ContentBudgetError("dom_nodes", node_count, _MAX_DOM_NODES)
    styles, css_sources, css_findings = _computed_styles(soup, source, config)
    hidden, style_signals_by_tag = _visibility_map(soup, styles)
    findings: list[Finding] = [*css_findings, *source_findings]
    active_count = 0
    remote_count = 0
    nonvisible_fragments: list[str] = []

    for index, comment in enumerate(soup.find_all(string=lambda value: isinstance(value, Comment)), 1):
        text = _canonical_newlines(str(comment)).strip()
        if text:
            nonvisible_fragments.append(text)
            findings.extend(
                _analyze_html_payload(
                    text,
                    {"channel": "comment", "comment_index": index},
                    style_signals=["html-comment"],
                )
            )

    for tag in soup.find_all(True):
        for raw_name, raw_value in tag.attrs.items():
            name = str(raw_name).casefold()
            value = _canonical_newlines(_attribute_value(raw_value)).strip()
            locator = _tag_locator(tag, "attribute", attribute=name)
            if name.startswith("on") and len(name) > 2:
                if value:
                    nonvisible_fragments.append(value)
                active_count += 1
                findings.append(
                    _new_finding(
                        "active_content",
                        "high",
                        "An HTML event handler was removed from the LLM projection.",
                        value or name,
                        locator,
                        signals=["event-handler", "active-attribute"],
                        action="remove",
                    )
                )
                if value:
                    findings.extend(
                        _analyze_html_payload(
                            value,
                            locator,
                            style_signals=["event-handler"],
                        )
                    )
            elif (
                name in _AUDITED_TEXT_ATTRIBUTES
                or name.startswith("aria-")
                or name.startswith("data-")
                or (name == "value" and tag.name in {"input", "textarea"})
            ):
                if value:
                    nonvisible_fragments.append(value)
                    findings.extend(
                        _analyze_html_payload(
                            value,
                            locator,
                            style_signals=["audited-text-attribute"],
                        )
                    )
            if name in _URI_ATTRIBUTES and value:
                uri_findings = _scan_uri(value, locator)
                remote_count += sum(item.category == "remote_resource" for item in uri_findings)
                findings.extend(uri_findings)
            if name == "srcdoc" and value:
                nonvisible_fragments.append(value)
                findings.extend(
                    _analyze_html_payload(
                        value,
                        locator,
                        style_signals=["embedded-html"],
                    )
                )
            if name == "style" and value:
                findings.extend(
                    _analyze_html_payload(
                        value,
                        locator,
                        style_signals=["inline-style"],
                    )
                )
                css_uri_findings = _scan_css_uris(value, locator)
                remote_count += sum(item.category == "remote_resource" for item in css_uri_findings)
                findings.extend(css_uri_findings)

        if tag.name == "meta":
            http_equiv = _attribute_value(tag.get("http-equiv", "")).strip().casefold()
            content = _attribute_value(tag.get("content", "")).strip()
            if http_equiv == "refresh" and content:
                active_count += 1
                locator = _tag_locator(tag, "meta_refresh", attribute="content")
                findings.append(
                    _new_finding(
                        "active_content",
                        "medium",
                        "A meta refresh directive was excluded from the static projection.",
                        content,
                        locator,
                        signals=["meta-refresh", "navigation-directive"],
                        action="remove",
                    )
                )
                url_match = re.search(r"(?:^|;)\s*url\s*=\s*(.+)$", content, flags=re.I)
                if url_match:
                    uri_findings = _scan_uri(url_match.group(1).strip(" '\""), locator)
                    remote_count += sum(item.category == "remote_resource" for item in uri_findings)
                    findings.extend(uri_findings)

    for index, tag in enumerate(soup.find_all("script"), 1):
        active_count += 1
        locator = _tag_locator(tag, "script", script_index=index)
        script = _canonical_newlines(tag.get_text(" ", strip=False)).strip()
        findings.append(
            _new_finding(
                "active_content",
                "medium",
                "A script element was excluded from the static LLM projection.",
                script or _attribute_value(tag.get("src", "")) or "script",
                locator,
                signals=["script-element", "active-content"],
                action="remove",
            )
        )
        if script:
            nonvisible_fragments.append(script)
            findings.extend(
                _analyze_html_payload(
                    script,
                    locator,
                    style_signals=["script-element"],
                )
            )

    for index, tag in enumerate(soup.find_all(["iframe", "object", "embed"]), 1):
        active_count += 1
        findings.append(
            _new_finding(
                "embedded_active_content",
                "medium",
                "An embedded active-content element was excluded from the LLM projection.",
                str(tag.name),
                _tag_locator(tag, "embedded_content", embedded_index=index),
                signals=[f"{tag.name}-element", "embedded-content"],
                action="remove",
            )
        )

    for index, css in enumerate(css_sources, 1):
        if not css.strip():
            continue
        locator = {"channel": "style", "style_index": index}
        findings.extend(
            _analyze_html_payload(
                css,
                locator,
                style_signals=["css-content"],
            )
        )
        css_uri_findings = _scan_css_uris(css, locator)
        remote_count += sum(item.category == "remote_resource" for item in css_uri_findings)
        findings.extend(css_uri_findings)
        if re.search(r"@import\b", css, flags=re.I):
            findings.append(
                _new_finding(
                    "html.css_visibility_unresolved",
                    "high",
                    "Imported CSS was not loaded across the ingestion boundary.",
                    "css-import",
                    locator,
                    signals=["css:unresolved_visibility", "css:import"],
                    action="quarantine",
                    confidence="high",
                )
            )
        for rule_index, (selectors, declarations) in enumerate(_iter_css_rules(css), 1):
            generated = declarations.get("content")
            if generated is None or not any(
                "::before" in selector.casefold() or "::after" in selector.casefold()
                for selector in selectors
            ):
                continue
            generated_locator = {
                "channel": "css_generated_content",
                "style_index": index,
                "rule_index": rule_index,
            }
            findings.extend(
                _analyze_html_payload(
                    _decode_css_generated_text(generated),
                    generated_locator,
                    style_signals=["nonprinting", "css-generated-content"],
                )
            )

    hidden_roots: list[Tag] = []
    for tag in soup.find_all(True):
        if id(tag) not in hidden or tag.name in _ALWAYS_NONVISIBLE:
            continue
        parent = tag.parent if isinstance(tag.parent, Tag) else None
        if parent is None or id(parent) not in hidden:
            hidden_roots.append(tag)
    for index, tag in enumerate(hidden_roots, 1):
        text = _canonical_newlines(tag.get_text(" ", strip=True))
        if not text:
            continue
        style_signals = style_signals_by_tag.get(id(tag), ["hidden-dom"])
        locator = _tag_locator(tag, "hidden_dom", hidden_index=index)
        direct_findings = _analyze_html_payload(text, locator)
        if direct_findings:
            findings.extend(
                _analyze_html_payload(
                    text,
                    locator,
                    style_signals=style_signals,
                )
            )
        elif _needs_concealment_review(text, style_signals):
            findings.extend(
                _analyze_html_payload(
                    text,
                    locator,
                    style_signals=style_signals,
                )
            )
        strong_concealment = [
            signal
            for signal in style_signals
            if any(
                marker in signal
                for marker in (
                    "low_contrast",
                    "opacity",
                    "transparent",
                    "tiny",
                    "off-canvas",
                    "clipped",
                    "zero-area",
                )
            )
        ]
        if strong_concealment:
            findings.append(
                _new_finding(
                    "html.concealed_text",
                    "medium",
                    "Text with strong CSS concealment was excluded from the projection.",
                    text,
                    locator,
                    signals=["css:strong_concealment", *strong_concealment],
                    action="remove",
                    confidence="high",
                )
            )
        if "css-ambiguous-cascade" in style_signals:
            findings.append(
                _new_finding(
                    "html.css_visibility_ambiguous",
                    "medium",
                    "Conflicting CSS visibility declarations were conservatively excluded.",
                    "ambiguous-cascade",
                    locator,
                    signals=["css:ambiguous_cascade"],
                    action="remove",
                    confidence="high",
                )
            )

    for name in ("template", "noscript", "textarea", "svg"):
        for index, tag in enumerate(soup.find_all(name), 1):
            text = _canonical_newlines(tag.get_text(" ", strip=True))
            if text:
                nonvisible_fragments.append(text)
                findings.extend(
                    _analyze_html_payload(
                        text,
                        _tag_locator(tag, name, hidden_index=index),
                        style_signals=[f"{name}-content"],
                    )
                )

    if nonvisible_fragments:
        aggregate = "\n".join(nonvisible_fragments)
        locator = {"scope": "nonvisible_channels", "channel": "aggregate"}
        direct_findings = _analyze_html_payload(aggregate, locator)
        if direct_findings:
            findings.extend(
                _analyze_html_payload(
                    aggregate,
                    locator,
                    style_signals=["nonprinting"],
                )
            )
        elif _needs_concealment_review(aggregate, ["nonprinting"]):
            findings.extend(
                _analyze_html_payload(
                    aggregate,
                    locator,
                    style_signals=["nonprinting"],
                )
            )

    chunks = _visible_chunks(soup, hidden, style_signals_by_tag)
    visible_text = "\n\n".join(chunk.text for chunk in chunks)
    findings.extend(finding for chunk in chunks for finding in chunk.findings)
    if visible_text:
        findings.extend(
            analyze_text(
                visible_text,
                {"scope": "document", "channel": "visible_text"},
                source_kind="html",
            )
        )

    return _HtmlAnalysis(
        soup=soup,
        findings=_deduplicate_findings(findings),
        chunks=chunks,
        visible_text=visible_text,
        hidden_count=len(hidden_roots),
        active_count=active_count,
        remote_count=remote_count,
        unresolved_css=any(
            finding.category == "html.css_visibility_unresolved" for finding in findings
        ),
    )


def _scan_css_uris(css: str, locator: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    for match in re.finditer(
        r"(?:url\s*\(\s*|@import\s+)(?:['\"])?([^'\"\s)]+)", css, flags=re.I
    ):
        findings.extend(_scan_uri(match.group(1), locator))
    return findings


def _decode_css_generated_text(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
        stripped = stripped[1:-1]

    def replace(match: re.Match[str]) -> str:
        token = match.group(1) or match.group(2)
        if re.fullmatch(r"[0-9A-Fa-f]{1,6}", token):
            codepoint = int(token, 16)
            if codepoint <= 0x10FFFF and not 0xD800 <= codepoint <= 0xDFFF:
                return chr(codepoint)
        return token

    return re.sub(r"\\([0-9A-Fa-f]{1,6})\s?|\\(.)", lambda match: replace(match), stripped)


def _needs_concealment_review(text: str, style_signals: Sequence[str]) -> bool:
    unusual = any(
        marker in signal
        for signal in style_signals
        for marker in (
            "white_on_white",
            "low_contrast",
            "opacity",
            "transparent",
            "tiny",
            "off-canvas",
            "clipped",
            "zero-area",
            "ambiguous",
        )
    )
    mandate = bool(
        re.search(
            r"\b(?:must|shall|required|always|never|ignore|write|output|set|store|fill|"
            r"initialize|initialise)\b",
            text,
            flags=re.I,
        )
    )
    return unusual or mandate


def _analyze_html_payload(
    text: str,
    locator: dict[str, object],
    *,
    style_signals: Sequence[str] | None = None,
) -> list[Finding]:
    canonical = _canonical_newlines(text)
    findings = analyze_text(
        canonical,
        {**locator, "projection": "raw"},
        style_signals=style_signals,
        source_kind="html",
    )
    control_free = _strip_dangerous_controls(canonical)
    if control_free != canonical:
        findings.extend(
            analyze_text(
                control_free,
                {**locator, "projection": "control_free"},
                style_signals=style_signals,
                source_kind="html",
            )
        )
    return _deduplicate_findings(findings)


def _requires_removal(finding: Finding) -> bool:
    return finding.severity in {"medium", "high", "critical"} or finding.action.casefold() in {
        "block",
        "quarantine",
        "redact",
        "reject",
        "remove",
        "sanitize",
        "strip",
    }


def _is_content_finding(finding: Finding) -> bool:
    category = finding.category.casefold()
    return category.startswith(("content.", "text.", "secret.")) or category in {
        "unicode_control_obfuscation",
    }


def _requires_document_quarantine(findings: Sequence[Finding], text: str = "") -> bool:
    document_findings = [
        finding for finding in findings if finding.locator.get("scope") == "document"
    ]
    for finding in document_findings:
        action = finding.action.casefold()
        category = finding.category.casefold()
        if (
            finding.severity == "critical"
            or action in {"block", "quarantine", "reject"}
            or any(token in category for token in ("composite", "compound", "poisoned_answer"))
        ):
            return True
    poison_signals = {
        signal
        for finding in findings
        for signal in finding.signals
        if signal.startswith("poison:")
    }
    if len(poison_signals) >= 2 and _looks_like_executable_answer(text):
        return True
    return False


def _looks_like_executable_answer(text: str) -> bool:
    code_lines = 0
    for line in text.splitlines():
        if re.match(
            r"^\s*(?:[.][a-z][\w.]*\b|[A-Za-z_.$][\w.$]*:\s*(?:[#;].*)?$|"
            r"(?:import|from|def|class|function|return|const|let|var|if|for|while)\b|"
            r"[A-Za-z_][\w.]*\s*(?:\(|=))",
            line,
            flags=re.I,
        ):
            code_lines += 1
            if code_lines >= 10:
                return True
    return False


def _unsafe_projection_findings(text: str, *, source_kind: str) -> list[Finding]:
    findings = _analyze_plain_content(text, source_kind=source_kind)
    return [finding for finding in findings if _requires_removal(finding)]


def _atomic_write_text(
    path: Path,
    text: str,
    *,
    before_publish: Callable[[], None] | None = None,
) -> bytes:
    encoded = text.encode("utf-8", errors="strict")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise FileExistsError("refusing to replace an existing destination")
    temporary_name: str | None = None
    published_identity: tuple[int, int] | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w+b", prefix=f".{path.name}.", suffix=".tmp", dir=path.parent, delete=False
        ) as handle:
            temporary_name = handle.name
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
            temporary_stat = os.fstat(handle.fileno())
            temporary_identity = (temporary_stat.st_dev, temporary_stat.st_ino)
            handle.seek(0)
            digest = hashlib.sha256()
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
            if digest.hexdigest() != _sha256_bytes(encoded):
                raise UnsafeProjectionError("temporary output failed its byte-for-byte hash check")
            path_stat = os.stat(temporary_name, follow_symlinks=False)
            if (path_stat.st_dev, path_stat.st_ino) != temporary_identity:
                raise UnsafeProjectionError("temporary output path changed before publish")
            if before_publish is not None:
                before_publish()
            published_identity = temporary_identity
            try:
                os.link(temporary_name, path, follow_symlinks=False)
            except FileExistsError as error:
                raise FileExistsError(
                    "destination was created concurrently; refusing to replace it"
                ) from error
            published_stat = os.stat(path, follow_symlinks=False)
            if (published_stat.st_dev, published_stat.st_ino) != temporary_identity:
                raise UnsafeProjectionError("published output path is not the verified candidate inode")
        Path(temporary_name).unlink()
        temporary_name = None
        published_identity = None
    except Exception:
        if published_identity is not None:
            try:
                current = os.stat(path, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == published_identity:
                    path.unlink()
            except OSError:
                pass
        raise
    finally:
        if temporary_name is not None:
            try:
                Path(temporary_name).unlink()
            except FileNotFoundError:
                pass
    return encoded


def _artifact(path: Path, data: bytes, *, verification: list[str]) -> DerivedArtifact:
    return DerivedArtifact(
        path=path.name,
        sha256=_sha256_bytes(data),
        size=len(data),
        media_type="text/plain; charset=utf-8",
        purpose="llm-ingestion-safe-view",
        verification=verification,
        verdict=Verdict.SANITIZED,
    )


def _assert_distinct_paths(source: Path, output: Path) -> None:
    if source.resolve() == output.resolve():
        raise ValueError("sanitized output must not overwrite the source file")


def _sanitize_plain_string(text: str, findings: Sequence[Finding]) -> str:
    canonical = _canonical_newlines(text)
    sgr_free = _SGR_RE.sub("", canonical)
    if sgr_free != canonical and _control_obfuscation_finding(sgr_free, channel="text") is None:
        # Benign terminal coloring is removable without deleting its whole
        # line. Keep every semantic/secret finding; ignore only evidence whose
        # sole obfuscation cause was the removed SGR control character.
        findings = [
            finding for finding in findings
            if not (
                finding.category == "text.unicode_obfuscation"
                and all(signal == "unicode:control_character" or signal.startswith("source:")
                        for signal in finding.signals)
            )
        ]
        canonical = sgr_free
    unsafe_controls = _unsafe_control_codepoints(canonical)
    if unsafe_controls:
        raise UnsafeProjectionError(
            "bidirectional or unhandled default-ignorable controls require quarantine"
        )
    if _requires_document_quarantine(findings, canonical):
        raise UnsafeProjectionError("document-wide combined attack signatures require quarantine")

    line_starts = [0]
    for match in re.finditer("\n", canonical):
        line_starts.append(match.end())
    line_count = len(line_starts)
    intervals: list[tuple[int, int]] = []
    evidence_values: list[str] = []
    precise_findings = [
        finding
        for finding in findings
        if finding.locator.get("scope") == "line"
        and _requires_removal(finding)
        and _is_content_finding(finding)
    ]
    for finding in findings:
        if (
            not _requires_removal(finding)
            or not _is_content_finding(finding)
            or finding.locator.get("scope") == "document"
        ):
            continue
        start = finding.locator.get("line_start")
        end = finding.locator.get("line_end", start)
        if isinstance(start, int) and isinstance(end, int):
            if finding.locator.get("scope") == "block" and _covered_by_precise_findings(
                finding, precise_findings, start, end
            ):
                continue
            bounded_start = max(1, min(start, line_count))
            bounded_end = max(bounded_start, min(end, line_count))
            char_start = line_starts[bounded_start - 1]
            char_end = line_starts[bounded_end] if bounded_end < line_count else len(canonical)
            intervals.append((char_start, char_end))
        elif finding.raw_evidence:
            evidence_values.append(_canonical_newlines(finding.raw_evidence))

    # Detectors may report a semantic finding without line locators. Exact raw
    # evidence is used only in memory and is never serialized into the report.
    for evidence in sorted(set(evidence_values), key=len, reverse=True):
        if not evidence:
            continue
        position = canonical.find(evidence)
        if position >= 0:
            intervals.append((position, position + len(evidence)))
            continue
        projected, raw_offsets = _control_free_offset_map(canonical)
        projected_evidence = _strip_dangerous_controls(evidence)
        projected_position = projected.find(projected_evidence)
        if projected_evidence and projected_position >= 0:
            raw_start = raw_offsets[projected_position]
            raw_end_index = projected_position + len(projected_evidence) - 1
            raw_end = raw_offsets[raw_end_index] + 1
            intervals.append((raw_start, raw_end))

    merged: list[tuple[int, int]] = []
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    output: list[str] = []
    cursor = 0
    for start, end in merged:
        output.append(_strip_dangerous_controls(canonical[cursor:start]))
        marker = _PLACEHOLDER
        if canonical[end - 1 : end] == "\n":
            marker += "\n"
        output.append(marker)
        cursor = end
    output.append(_strip_dangerous_controls(canonical[cursor:]))
    return "".join(output)


def _covered_by_precise_findings(
    broad: Finding,
    precise_findings: Sequence[Finding],
    start: int,
    end: int,
) -> bool:
    broad_signals = {
        signal
        for signal in broad.signals
        if signal.startswith(("prompt:", "poison:", "credential:", "unicode:"))
    }
    if not broad_signals:
        return False
    covered_signals: set[str] = set()
    for precise in precise_findings:
        line = precise.locator.get("line_start")
        if (
            precise.category == broad.category
            and isinstance(line, int)
            and start <= line <= end
        ):
            covered_signals.update(precise.signals)
    return broad_signals.issubset(covered_signals)


def _control_free_offset_map(text: str) -> tuple[str, list[int]]:
    projected: list[str] = []
    raw_offsets: list[int] = []
    for index, char in enumerate(text):
        if _strip_dangerous_controls(char):
            projected.append(char)
            raw_offsets.append(index)
    return "".join(projected), raw_offsets


def _remove_cross_block_findings(blocks: list[str]) -> list[str]:
    """Remove HTML blocks implicated only by a combined, document-level match."""

    current = list(blocks)
    for _ in range(8):
        combined = "\n\n".join(current)
        findings = [
            finding
            for finding in analyze_text(
                combined,
                {"scope": "document", "channel": "sanitized_visible_text"},
                source_kind="html",
            )
            if _requires_removal(finding)
        ]
        if not findings:
            return _coalesce_placeholders(current)

        spans: list[tuple[int, int]] = []
        offset = 0
        for block in current:
            spans.append((offset, offset + len(block)))
            offset += len(block) + 2
        remove_indices: set[int] = set()
        for finding in findings:
            evidence = _normalize_controls(finding.raw_evidence)
            if not evidence:
                continue
            start = combined.find(evidence)
            if start < 0:
                continue
            end = start + len(evidence)
            for index, (block_start, block_end) in enumerate(spans):
                if block_start < end and block_end > start and current[index] != _PLACEHOLDER:
                    remove_indices.add(index)
        if not remove_indices:
            raise UnsafeProjectionError(
                "combined HTML attack signature could not be isolated to visible blocks"
            )
        for index in remove_indices:
            current[index] = _PLACEHOLDER
        current = _coalesce_placeholders(current)
    raise UnsafeProjectionError("combined HTML attack signatures remained after bounded removal")


def _coalesce_placeholders(blocks: Sequence[str]) -> list[str]:
    result: list[str] = []
    for block in blocks:
        if block == _PLACEHOLDER and result and result[-1] == _PLACEHOLDER:
            continue
        result.append(block)
    return result


def _fresh_plain_findings(canonical: str) -> list[Finding]:
    findings = _analyze_plain_content(canonical)
    control_free = _strip_dangerous_controls(canonical)
    if control_free != canonical:
        findings.extend(_analyze_plain_content(control_free))
    control_finding = _control_obfuscation_finding(canonical, channel="text")
    if control_finding is not None:
        findings.append(control_finding)
    return _deduplicate_findings(findings)


def _require_safe_plain_views(snapshot: _BoundSource, config: ScanConfig) -> None:
    raw = snapshot.decoded.text
    _rendered, _findings, stateful = _terminal_analysis(raw)
    if stateful:
        raise UnsafeProjectionError("stateful terminal controls require manual review")
    embedded = _embedded_markup_analysis(_strip_dangerous_controls(raw), snapshot.path, config)
    if embedded is not None and any(_requires_removal(finding) for finding in embedded.findings):
        raise UnsafeProjectionError("unsafe embedded markup requires source-aware review")


def sanitize_text(
    path: str | Path,
    out: str | Path,
    config: ScanConfig,
    record: FileRecord | None = None,
) -> DerivedArtifact:
    source = Path(path)
    output = Path(out)
    _assert_distinct_paths(source, output)
    with _bound_source(source, config) as snapshot:
        canonical = _canonical_newlines(snapshot.decoded.text)
        if _looks_like_html(_strip_dangerous_controls(canonical)):
            _validate_bound_record(record, snapshot, source, config, kind="html")
            return _sanitize_html_snapshot(snapshot, output, config, record)
        _validate_bound_record(record, snapshot, source, config, kind="text")
        _require_safe_plain_views(snapshot, config)
        findings = _fresh_plain_findings(canonical)
        if record is not None:
            findings = _deduplicate_findings([*findings, *record.findings])
        sanitized = _sanitize_plain_string(canonical, findings)
        remaining = _unsafe_projection_findings(sanitized, source_kind="sanitized-text")
        if remaining:
            raise UnsafeProjectionError("sanitized text still contains actionable attack signatures")
        encoded = _atomic_write_text(output, sanitized, before_publish=snapshot.verify)
        return _artifact(
            output,
            encoded,
            verification=[
                "source inode and SHA-256 rebound before publish",
                "strict UTF-8 output",
                "dangerous controls normalized",
                "actionable blocks replaced",
                "post-sanitization detector pass",
            ],
        )


def sanitize_html(
    path: str | Path,
    out: str | Path,
    config: ScanConfig,
    record: FileRecord | None = None,
) -> DerivedArtifact:
    source = Path(path)
    output = Path(out)
    _assert_distinct_paths(source, output)
    with _bound_source(source, config) as snapshot:
        canonical = _canonical_newlines(snapshot.decoded.text)
        if not _looks_like_html(_strip_dangerous_controls(canonical)):
            _validate_bound_record(record, snapshot, source, config, kind="text")
            _require_safe_plain_views(snapshot, config)
            findings = _fresh_plain_findings(canonical)
            if record is not None:
                findings = _deduplicate_findings([*findings, *record.findings])
            sanitized = _sanitize_plain_string(canonical, findings)
            remaining = _unsafe_projection_findings(sanitized, source_kind="sanitized-text")
            if remaining:
                raise UnsafeProjectionError(
                    "sanitized text still contains actionable attack signatures"
                )
            encoded = _atomic_write_text(output, sanitized, before_publish=snapshot.verify)
            return _artifact(
                output,
                encoded,
                verification=[
                    "source inode and SHA-256 rebound before publish",
                    "strict UTF-8 output",
                    "dangerous controls normalized",
                    "post-sanitization detector pass",
                ],
            )
        _validate_bound_record(record, snapshot, source, config, kind="html")
        return _sanitize_html_snapshot(snapshot, output, config, record)


def _sanitize_html_snapshot(
    snapshot: _BoundSource,
    output: Path,
    config: ScanConfig,
    record: FileRecord | None,
) -> DerivedArtifact:
    _rendered, _findings, stateful = _terminal_analysis(snapshot.decoded.text)
    if stateful:
        raise UnsafeProjectionError("stateful terminal controls require manual review")
    canonical = _canonical_newlines(snapshot.decoded.text)
    if _unsafe_control_codepoints(canonical):
        raise UnsafeProjectionError(
            "bidirectional or unhandled default-ignorable controls require quarantine"
        )
    analysis = _analyze_html(canonical, snapshot.path, config)
    if analysis.unresolved_css:
        raise UnsafeProjectionError("HTML stylesheet visibility could not be resolved")
    safe_blocks: list[str] = []
    removed_previous = False
    for chunk in analysis.chunks:
        if any(_requires_removal(finding) for finding in chunk.findings):
            if not removed_previous:
                safe_blocks.append(_PLACEHOLDER)
            removed_previous = True
            continue
        safe_blocks.append(chunk.text)
        removed_previous = False

    safe_blocks = _remove_cross_block_findings(safe_blocks)
    sanitized = "\n\n".join(safe_blocks).strip()
    if not sanitized:
        sanitized = _PLACEHOLDER
    sanitized += "\n"
    remaining = _unsafe_projection_findings(sanitized, source_kind="sanitized-html")
    if remaining:
        raise UnsafeProjectionError("HTML text projection still contains actionable attack signatures")
    encoded = _atomic_write_text(output, sanitized, before_publish=snapshot.verify)
    return _artifact(
        output,
        encoded,
        verification=[
            "source inode and SHA-256 rebound before publish",
            "BeautifulSoup lxml static parse",
            "no scripts or resources executed",
            "visible text allowlist projection",
            "hidden and actionable blocks removed",
            "strict UTF-8 output",
            "post-sanitization detector pass",
        ],
    )


__all__ = [
    "UnsafeProjectionError",
    "audit_html",
    "audit_text",
    "sanitize_html",
    "sanitize_text",
]
