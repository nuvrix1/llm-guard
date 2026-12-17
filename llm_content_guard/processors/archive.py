"""Read-only, budgeted auditing for ZIP-family containers.

No member is extracted to the filesystem or executed. Member names, comments,
and extra fields are untrusted input: serialized audit records contain only
stable ordinals, hashes, numeric metadata, and controlled reason strings.
In-memory finding locators retain member names for the local human monitor;
Finding.to_dict hashes these names before they enter a safe audit manifest.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import hashlib
import io
import mimetypes
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
from typing import Any, BinaryIO
import unicodedata
import zipfile

from ..detectors import analyze_text
from ..models import FileRecord, Finding, ScanConfig, Verdict


_CHUNK_SIZE = 1024 * 1024
_PREFIX_BYTES = 64 * 1024
_MAX_SEMANTIC_BYTES = 1024 * 1024
_MAX_CENTRAL_DIRECTORY_BYTES = 128 * 1024 * 1024
_SPOOL_MEMORY_BYTES = 8 * 1024 * 1024
_MAX_ARCHIVE_FINDINGS = 2048
_MAX_CONTENT_SEMANTIC_CALLS = 512
_MAX_CONTENT_SEMANTIC_CHARS = 8 * 1024 * 1024
_MAX_METADATA_SEMANTIC_CALLS = 25_000
_MAX_METADATA_SEMANTIC_CHARS = 16 * 1024 * 1024
_BOUNDARY_EDGE_CHARS = 256
_MAX_BOUNDARY_FRAGMENTS = 2048
_MAX_BOUNDARY_STORED_CHARS = 2 * 1024 * 1024
_MAX_BOUNDARY_CALLS = 8192
_MAX_BOUNDARY_CANDIDATE_CHARS = 8 * 1024 * 1024
_BOUNDARY_WINDOW_CHARS = 2048
_BOUNDARY_WINDOW_FRAGMENTS = 8
_ZIP_MAGICS = {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}

_TEXT_EXTENSIONS = {
    ".asm", ".c", ".cc", ".cfg", ".conf", ".cpp", ".cs", ".css",
    ".csv", ".diff", ".f", ".f90", ".go", ".h", ".hpp", ".htm",
    ".html", ".ini", ".java", ".js", ".json", ".jsx", ".kt", ".lhs",
    ".log", ".lua", ".m", ".markdown", ".md", ".ml", ".php", ".pl",
    ".properties", ".ps1", ".py", ".r", ".rb", ".rs", ".rst", ".s",
    ".scala", ".scss", ".sh", ".sql", ".sv", ".svg", ".tex", ".toml",
    ".ts", ".tsv", ".tsx", ".txt", ".v", ".vhd", ".vhdl", ".xml",
    ".yaml", ".yml",
}
_MARKUP_EXTENSIONS = {".css", ".htm", ".html", ".svg", ".xml"}
_IMAGE_EXTENSIONS = {
    ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jpeg", ".jpg",
    ".png", ".tif", ".tiff", ".webp",
}
_EXECUTABLE_EXTENSIONS = {
    ".apk", ".appx", ".class", ".com", ".dll", ".dmg", ".exe", ".ipa",
    ".jar", ".msi", ".so", ".vsix", ".whl", ".xpi",
}
_OFFICE_EXTENSIONS = {
    ".doc", ".docm", ".docx", ".dotm", ".dotx", ".odp", ".ods", ".odt",
    ".potm", ".potx", ".pps", ".ppsm", ".ppsx", ".ppt", ".pptm",
    ".pptx", ".xls", ".xlsb", ".xlsm", ".xlsx", ".xltm", ".xltx",
}
_NESTED_ZIP_EXTENSIONS = {".jar", ".zip", ".zipx"}
_DRIVE_PATH = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED = re.compile(
    r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$", re.IGNORECASE
)

# Known structured-binary APPNOTE and Info-ZIP fields. Unknown fields are not
# silently trusted because different consumers may interpret them differently.
_KNOWN_BINARY_EXTRA_IDS = {
    0x0001, 0x0007, 0x0009, 0x000A, 0x000C, 0x000D, 0x000E, 0x000F,
    0x0014, 0x0015, 0x0016, 0x0018, 0x0019, 0x0065, 0x0066, 0x4690,
    0x5455, 0x5855, 0x7855, 0x7875, 0xA220,
}
_TEXT_EXTRA_IDS = {0x6375, 0x7075}  # Unicode comment, Unicode path
_ENCRYPTION_EXTRA_IDS = {0x0017, 0x9901}

_VERDICT_RANK = {
    Verdict.CLEAN: 0,
    Verdict.SANITIZED: 1,
    Verdict.REVIEW_REQUIRED: 2,
    Verdict.QUARANTINED: 3,
    Verdict.ERROR: 4,
}


class _ArchiveBudgetExceeded(Exception):
    """Raised before a member stream can exceed a shared hard limit."""


@dataclass(frozen=True, slots=True)
class _EndRecord:
    entries: int
    central_size: int
    central_offset: int
    comment: bytes
    zip64: bool


@dataclass(frozen=True, slots=True)
class _MemberRef:
    ordinals: tuple[int, ...]
    name_sha256: str
    declared_size: int
    names: tuple[str, ...] = field(repr=False)

    @property
    def identifier(self) -> str:
        return ".".join(f"m{ordinal:06d}" for ordinal in self.ordinals)

    def public(self) -> dict[str, object]:
        return {
            "member_ordinal": self.identifier,
            "name_sha256": self.name_sha256,
            "declared_size": self.declared_size,
        }


@dataclass(slots=True)
class _BoundaryFragment:
    sequence: int
    channel: str
    kind: str
    member_ordinal: str | None
    member_name_sha256: str | None
    member_names: tuple[str, ...] = field(repr=False)
    text_sha256: str
    head: str
    tail: str
    complete: str | None


@dataclass(slots=True)
class _AuditState:
    config: ScanConfig
    record: FileRecord
    member_count: int = 0
    declared_bytes: int = 0
    streamed_bytes: int = 0
    nested_archives: int = 0
    text_scanned: int = 0
    pdf_members: int = 0
    image_members: int = 0
    office_members: int = 0
    opaque_members: int = 0
    executable_members: int = 0
    detector_errors: int = 0
    content_semantic_chars: int = 0
    metadata_semantic_calls: int = 0
    metadata_semantic_chars: int = 0
    content_semantic_exhausted: bool = False
    metadata_semantic_exhausted: bool = False
    content_semantic_limit_reported: bool = False
    metadata_semantic_limit_reported: bool = False
    boundary_fragment_count: int = 0
    boundary_sequence: int = 0
    boundary_stored_chars: int = 0
    boundary_calls: int = 0
    boundary_candidate_chars: int = 0
    boundary_findings: int = 0
    boundary_exhausted: bool = False
    boundary_compromised: bool = False
    boundary_limit_reported: bool = False
    snapshot_verified: bool = False
    exhausted: bool = False
    exhausted_reason: str | None = None
    finding_limit_reported: bool = False
    crc_member_ids: set[str] = field(default_factory=set)
    safe_members: list[dict[str, object]] = field(default_factory=list)
    excluded_members: dict[str, dict[str, Any]] = field(default_factory=dict)
    archives: list[dict[str, object]] = field(default_factory=list)
    pending_boundary: dict[str, list[_BoundaryFragment]] = field(default_factory=dict)
    boundary_history: list[_BoundaryFragment] = field(default_factory=list)
    content_boundary_history: list[_BoundaryFragment] = field(default_factory=list)
    metadata_boundary_history: list[_BoundaryFragment] = field(default_factory=list)
    boundary_finding_keys: set[tuple[str, str]] = field(default_factory=set)

    @property
    def verify_crc(self) -> bool:
        for attribute in (
            "verify_archive_crc", "archive_verify_crc", "check_archive_crc",
            "archive_crc", "verify_crc",
        ):
            value = getattr(self.config, attribute, None)
            if value is not None:
                return bool(value)
        return bool(self.config.strict)

    def consume(self, amount: int) -> None:
        if amount < 0:
            raise ValueError("negative archive stream accounting")
        if self.streamed_bytes + amount > self.config.max_archive_total_bytes:
            raise _ArchiveBudgetExceeded("streamed_total_limit")
        self.streamed_bytes += amount

    def exclude(self, ref: _MemberRef, reason: str) -> None:
        entry = self.excluded_members.setdefault(
            ref.identifier, {**ref.public(), "reasons": set()}
        )
        entry["reasons"].add(reason)

    def mark_safe(self, ref: _MemberRef, content_sha256: str) -> None:
        if self.boundary_compromised or self.boundary_exhausted:
            self.exclude(ref, "cross_boundary_scan_blocked")
            return
        self.safe_members.append({**ref.public(), "content_sha256": content_sha256})


def _digest_bytes(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(value).hexdigest()


def _controlled_error(exc: BaseException) -> str:
    return f"{type(exc).__module__}.{type(exc).__name__}"


def _promote(record: FileRecord, verdict: Verdict) -> None:
    if _VERDICT_RANK[verdict] > _VERDICT_RANK[record.verdict]:
        record.verdict = verdict


def _append_finding(
    state: _AuditState, finding: Finding, *, quarantine: bool = False
) -> bool:
    if len(state.record.findings) >= _MAX_ARCHIVE_FINDINGS - 1:
        if not state.finding_limit_reported:
            state.finding_limit_reported = True
            state.record.findings.append(Finding(
                category="archive_budget",
                severity="critical",
                message="Archive finding budget was exhausted",
                evidence_sha256=state.record.sha256,
                locator={"archive_sha256": state.record.sha256},
                signals=["finding_count_limit"],
                action="quarantine",
                confidence="high",
            ))
        state.exhausted = True
        state.exhausted_reason = "finding_count_limit"
        state.safe_members.clear()
        _promote(state.record, Verdict.QUARANTINED)
        return False

    state.record.findings.append(finding)
    if quarantine:
        _promote(state.record, Verdict.QUARANTINED)
    elif finding.severity in {"medium", "high", "critical"}:
        _promote(state.record, Verdict.REVIEW_REQUIRED)
    return True


def _add_finding(
    state: _AuditState,
    *,
    category: str,
    severity: str,
    message: str,
    evidence: bytes | str,
    locator: dict[str, object],
    signals: list[str],
    action: str = "review",
    confidence: str = "high",
    quarantine: bool = False,
) -> bool:
    raw_evidence = (
        evidence.decode("utf-8", errors="replace")
        if isinstance(evidence, bytes) else evidence
    )
    return _append_finding(state, Finding(
        category=category,
        severity=severity,
        message=message,
        evidence_sha256=_digest_bytes(evidence),
        locator=locator,
        signals=signals,
        action=action,
        confidence=confidence,
        raw_evidence=raw_evidence,
    ), quarantine=quarantine)


def _fail_budget(
    state: _AuditState,
    reason: str,
    locator: dict[str, object],
    evidence: bytes | str,
) -> None:
    if state.exhausted:
        _promote(state.record, Verdict.QUARANTINED)
        return
    _add_finding(
        state,
        category="archive_budget",
        severity="critical",
        message="Shared recursive archive budget was exhausted",
        evidence=evidence,
        locator=locator,
        signals=[reason],
        action="quarantine",
        quarantine=True,
    )
    state.exhausted = True
    state.exhausted_reason = reason
    state.safe_members.clear()


def _run_detector(
    state: _AuditState,
    text: str,
    locator: dict[str, object],
    *,
    style_signals: list[str],
    source_kind: str,
) -> int:
    if not text or state.exhausted:
        return 0
    is_content = source_kind == "archive_member"
    if is_content:
        over_budget = (
            state.text_scanned >= _MAX_CONTENT_SEMANTIC_CALLS
            or state.content_semantic_chars + len(text) > _MAX_CONTENT_SEMANTIC_CHARS
        )
        if over_budget:
            state.content_semantic_exhausted = True
            if not state.content_semantic_limit_reported:
                state.content_semantic_limit_reported = True
                _add_finding(
                    state,
                    category="archive_semantic_budget",
                    severity="high",
                    message="Archive content semantic-analysis budget was exhausted",
                    evidence=f"{state.text_scanned}:{state.content_semantic_chars}",
                    locator=locator,
                    signals=["content_semantic_budget_limit"],
                    action="exclude",
                )
            return 1
        state.text_scanned += 1
        state.content_semantic_chars += len(text)
    else:
        over_budget = (
            state.metadata_semantic_calls >= _MAX_METADATA_SEMANTIC_CALLS
            or state.metadata_semantic_chars + len(text) > _MAX_METADATA_SEMANTIC_CHARS
        )
        if over_budget:
            state.metadata_semantic_exhausted = True
            if not state.metadata_semantic_limit_reported:
                state.metadata_semantic_limit_reported = True
                _add_finding(
                    state,
                    category="archive_semantic_budget",
                    severity="high",
                    message="Archive metadata semantic-analysis budget was exhausted",
                    evidence=(
                        f"{state.metadata_semantic_calls}:"
                        f"{state.metadata_semantic_chars}"
                    ),
                    locator=locator,
                    signals=["metadata_semantic_budget_limit"],
                    action="exclude",
                )
            return 1
        state.metadata_semantic_calls += 1
        state.metadata_semantic_chars += len(text)
    try:
        findings = analyze_text(
            text, locator, style_signals=style_signals, source_kind=source_kind
        )
    except Exception as exc:
        state.detector_errors += 1
        _add_finding(
            state,
            category="archive_semantic_failure",
            severity="high",
            message="Semantic analysis failed closed for archive metadata or content",
            evidence=_controlled_error(exc),
            locator=locator,
            signals=["semantic_detector_failure"],
            action="exclude",
        )
        return 1

    appended = 0
    for finding in findings:
        # The generic detector bounds list locators. Preserve the complete
        # archive chain for human review even with a larger nesting policy.
        if "member_chain" in locator:
            finding.locator["member_chain"] = locator["member_chain"]
        if not _append_finding(state, finding):
            break
        appended += 1
    return appended


def _block_boundary_scan(
    state: _AuditState,
    locator: dict[str, object],
    reason: str,
) -> None:
    state.boundary_exhausted = True
    state.boundary_compromised = True
    state.safe_members.clear()
    if state.boundary_limit_reported:
        _promote(state.record, Verdict.REVIEW_REQUIRED)
        return
    state.boundary_limit_reported = True
    _add_finding(
        state,
        category="archive_boundary_budget",
        severity="high",
        message="Cross-member semantic boundary budget was exhausted",
        evidence=(
            f"{state.boundary_fragment_count}:{state.boundary_calls}:"
            f"{state.boundary_candidate_chars}"
        ),
        locator=locator,
        signals=[reason],
        action="exclude",
    )
    _promote(state.record, Verdict.REVIEW_REQUIRED)


def _new_boundary_fragment(
    state: _AuditState,
    text: str,
    *,
    channel: str,
    kind: str,
    ref: _MemberRef | None,
    locator: dict[str, object],
) -> _BoundaryFragment | None:
    if not text or state.boundary_exhausted or state.exhausted:
        return None
    head = text[:_BOUNDARY_EDGE_CHARS]
    tail = text[-_BOUNDARY_EDGE_CHARS:]
    complete = text if len(text) <= _BOUNDARY_WINDOW_CHARS else None
    stored_chars = len(head) + len(tail) + (len(complete) if complete else 0)
    if (
        state.boundary_fragment_count + 1 > _MAX_BOUNDARY_FRAGMENTS
        or state.boundary_stored_chars + stored_chars > _MAX_BOUNDARY_STORED_CHARS
    ):
        _block_boundary_scan(state, locator, "boundary_fragment_limit")
        return None
    state.boundary_fragment_count += 1
    state.boundary_stored_chars += stored_chars
    return _BoundaryFragment(
        sequence=0,
        channel=channel,
        kind=kind,
        member_ordinal=ref.identifier if ref is not None else None,
        member_name_sha256=ref.name_sha256 if ref is not None else None,
        member_names=ref.names if ref is not None else (),
        text_sha256=_digest_bytes(text),
        head=head,
        tail=tail,
        complete=complete,
    )


def _boundary_locator(
    state: _AuditState,
    fragments: list[_BoundaryFragment],
    join_mode: str,
) -> dict[str, object]:
    previous = fragments[0]
    current = fragments[-1]
    locator: dict[str, object] = {
        "archive_sha256": state.record.sha256,
        "boundary_previous_sequence": previous.sequence,
        "boundary_current_sequence": current.sequence,
        "boundary_previous_channel": previous.channel,
        "boundary_current_channel": current.channel,
        "boundary_previous_sha256": previous.text_sha256,
        "boundary_current_sha256": current.text_sha256,
        "boundary_join_mode": join_mode,
        "boundary_fragment_count": len(fragments),
        "boundary_fragment_sequences": [
            fragment.sequence for fragment in fragments
        ],
        "boundary_fragment_channels": [
            fragment.channel for fragment in fragments
        ],
        "boundary_fragment_sha256": [
            fragment.text_sha256 for fragment in fragments
        ],
    }
    if previous.member_ordinal is not None:
        locator["boundary_previous_member_ordinal"] = previous.member_ordinal
        locator["boundary_previous_name_sha256"] = previous.member_name_sha256
    if current.member_ordinal is not None:
        locator["boundary_current_member_ordinal"] = current.member_ordinal
        locator["boundary_current_name_sha256"] = current.member_name_sha256
    member_fragments = [
        fragment for fragment in fragments if fragment.member_ordinal is not None
    ]
    locator["boundary_fragment_member_ordinals"] = [
        fragment.member_ordinal for fragment in member_fragments
    ]
    locator["boundary_fragment_member_name_sha256"] = [
        fragment.member_name_sha256 for fragment in member_fragments
    ]
    unique_members: list[tuple[str, str | None]] = []
    member_chains: list[list[str]] = []
    seen_ordinals: set[str] = set()
    for fragment in member_fragments:
        ordinal = fragment.member_ordinal
        if ordinal is None or ordinal in seen_ordinals:
            continue
        seen_ordinals.add(ordinal)
        unique_members.append((ordinal, fragment.member_name_sha256))
        member_chains.append(list(fragment.member_names))
    locator["boundary_member_ordinals"] = [item[0] for item in unique_members]
    locator["boundary_member_name_sha256"] = [item[1] for item in unique_members]
    locator["boundary_member_chains"] = member_chains
    return locator


def _boundary_window_parts(
    history: list[_BoundaryFragment],
    current: _BoundaryFragment,
) -> list[tuple[_BoundaryFragment, str]]:
    remaining = max(0, _BOUNDARY_WINDOW_CHARS - len(current.head))
    reverse_parts: list[tuple[_BoundaryFragment, str]] = []
    for fragment in reversed(history[-_BOUNDARY_WINDOW_FRAGMENTS + 1 :]):
        if remaining <= 0:
            break
        if fragment.complete is None:
            value = fragment.tail[-remaining:]
            reverse_parts.append((fragment, value))
            break
        value = fragment.complete
        if len(value) > remaining:
            value = value[-remaining:]
            reverse_parts.append((fragment, value))
            break
        reverse_parts.append((fragment, value))
        remaining -= len(value)
    return [*reversed(reverse_parts), (current, current.head)]


def _scan_boundary_window(
    state: _AuditState,
    history: list[_BoundaryFragment],
    current: _BoundaryFragment,
) -> None:
    parts = _boundary_window_parts(history, current)
    if len(parts) < 2:
        return
    fragments = [fragment for fragment, _ in parts]
    values = [value for _, value in parts]
    candidates = {
        "direct": "".join(values),
        "newline": "\n".join(values),
    }
    seen_candidates: set[str] = set()
    for join_mode, candidate in candidates.items():
        if candidate in seen_candidates:
            continue
        seen_candidates.add(candidate)
        if (
            state.boundary_calls + 1 > _MAX_BOUNDARY_CALLS
            or state.boundary_candidate_chars + len(candidate)
            > _MAX_BOUNDARY_CANDIDATE_CHARS
        ):
            _block_boundary_scan(
                state,
                _boundary_locator(state, fragments, join_mode),
                "boundary_candidate_limit",
            )
            return
        state.boundary_calls += 1
        state.boundary_candidate_chars += len(candidate)
        locator = _boundary_locator(state, fragments, join_mode)
        try:
            findings = analyze_text(
                candidate,
                locator,
                style_signals=[
                    "archive_cross_boundary",
                    f"boundary_join:{join_mode}",
                ],
                source_kind="archive_boundary",
            )
        except Exception as exc:
            state.detector_errors += 1
            state.boundary_compromised = True
            state.safe_members.clear()
            _add_finding(
                state,
                category="archive_semantic_failure",
                severity="high",
                message="Cross-member semantic boundary analysis failed closed",
                evidence=_controlled_error(exc),
                locator=locator,
                signals=["cross_boundary_detector_failure"],
                action="exclude",
            )
            return
        if not findings:
            continue
        state.boundary_compromised = True
        state.safe_members.clear()
        _promote(state.record, Verdict.REVIEW_REQUIRED)
        for finding in findings:
            # Nested lists are intentionally omitted by generic detector
            # locators; restore this untrusted human-only location mapping.
            finding.locator["boundary_member_chains"] = locator["boundary_member_chains"]
            finding.signals.extend(["archive_cross_boundary", f"boundary_join:{join_mode}"])
            key = (finding.category, finding.evidence_sha256)
            if key in state.boundary_finding_keys:
                continue
            state.boundary_finding_keys.add(key)
            if not _append_finding(state, finding):
                return
            state.boundary_findings += 1


def _append_boundary_history(
    history: list[_BoundaryFragment], fragment: _BoundaryFragment
) -> None:
    if fragment.complete is None:
        history[:] = [fragment]
        return
    history.append(fragment)
    if len(history) > _BOUNDARY_WINDOW_FRAGMENTS:
        del history[: len(history) - _BOUNDARY_WINDOW_FRAGMENTS]


def _emit_boundary_fragment(
    state: _AuditState,
    fragment: _BoundaryFragment | None,
) -> None:
    if fragment is None or state.boundary_exhausted or state.exhausted:
        return
    state.boundary_sequence += 1
    fragment.sequence = state.boundary_sequence
    histories = [state.boundary_history]
    same_kind_history = (
        state.content_boundary_history
        if fragment.kind == "content"
        else state.metadata_boundary_history
    )
    if (
        same_kind_history
        and (
            not state.boundary_history
            or [item.sequence for item in same_kind_history]
            != [item.sequence for item in state.boundary_history]
        )
    ):
        histories.append(same_kind_history)
    candidate_sequence_sets: set[tuple[int, ...]] = set()
    for history in histories:
        parts = _boundary_window_parts(history, fragment)
        sequences = tuple(item.sequence for item, _ in parts)
        if sequences in candidate_sequence_sets:
            continue
        candidate_sequence_sets.add(sequences)
        _scan_boundary_window(state, history, fragment)
        if state.boundary_exhausted or state.exhausted:
            return
    _append_boundary_history(state.boundary_history, fragment)
    _append_boundary_history(same_kind_history, fragment)


def _queue_member_boundary(
    state: _AuditState,
    ref: _MemberRef,
    text: str,
    *,
    channel: str,
    depth: int,
) -> None:
    fragment = _new_boundary_fragment(
        state,
        text,
        channel=channel,
        kind="metadata",
        ref=ref,
        locator=_member_locator(state, ref, depth, metadata_channel=channel),
    )
    if fragment is not None:
        state.pending_boundary.setdefault(ref.identifier, []).append(fragment)


def _emit_pending_boundaries(state: _AuditState, ref: _MemberRef) -> None:
    for fragment in state.pending_boundary.pop(ref.identifier, []):
        _emit_boundary_fragment(state, fragment)


def _emit_content_boundary(
    state: _AuditState,
    ref: _MemberRef,
    text: str,
    *,
    depth: int,
) -> None:
    _emit_boundary_fragment(
        state,
        _new_boundary_fragment(
            state,
            text,
            channel="member_content",
            kind="content",
            ref=ref,
            locator=_member_locator(state, ref, depth),
        ),
    )


def _hash_handle(handle: BinaryIO) -> str:
    digest = hashlib.sha256()
    handle.seek(0)
    while chunk := handle.read(_CHUNK_SIZE):
        digest.update(chunk)
    handle.seek(0)
    return digest.hexdigest()


def _read_exact_at(handle: BinaryIO, offset: int, length: int) -> bytes:
    if offset < 0:
        raise zipfile.BadZipFile("negative ZIP metadata offset")
    handle.seek(offset)
    value = handle.read(length)
    if len(value) != length:
        raise zipfile.BadZipFile("truncated ZIP metadata")
    return value


def _find_end_record(handle: BinaryIO) -> _EndRecord:
    """Read EOCD/ZIP64 records without loading the central directory."""

    handle.seek(0, io.SEEK_END)
    file_size = handle.tell()
    if file_size < 22:
        raise zipfile.BadZipFile("file is too short to contain a ZIP end record")
    tail_size = min(file_size, 22 + 65_535)
    handle.seek(file_size - tail_size)
    tail = handle.read(tail_size)
    eocd_index = -1
    comment_length = 0
    search_end = len(tail)
    while search_end >= 0:
        candidate = tail.rfind(b"PK\x05\x06", 0, search_end)
        if candidate < 0:
            break
        if candidate + 22 <= len(tail):
            candidate_length = struct.unpack_from("<H", tail, candidate + 20)[0]
            if candidate + 22 + candidate_length == len(tail):
                eocd_index = candidate
                comment_length = candidate_length
                break
        search_end = candidate
    if eocd_index < 0:
        raise zipfile.BadZipFile("ZIP end record was not found at end of input")

    eocd_offset = file_size - tail_size + eocd_index
    fields = struct.unpack_from("<4s4H2LH", tail, eocd_index)
    (
        _, disk_number, central_disk, disk_entries, total_entries,
        central_size, central_offset, _,
    ) = fields
    comment = tail[eocd_index + 22 : eocd_index + 22 + comment_length]
    uses_zip64 = any(
        value == sentinel
        for value, sentinel in (
            (disk_entries, 0xFFFF), (total_entries, 0xFFFF),
            (central_size, 0xFFFFFFFF), (central_offset, 0xFFFFFFFF),
        )
    )
    central_boundary = eocd_offset
    if uses_zip64:
        locator = _read_exact_at(handle, eocd_offset - 20, 20)
        signature64, locator_disk, zip64_offset, total_disks = struct.unpack(
            "<4sLQL", locator
        )
        if signature64 != b"PK\x06\x07":
            raise zipfile.BadZipFile("ZIP64 locator is missing")
        if locator_disk != 0 or total_disks != 1:
            raise zipfile.BadZipFile("multi-disk ZIP64 archives are unsupported")
        zip64_record = _read_exact_at(handle, zip64_offset, 56)
        zip64_fields = struct.unpack("<4sQ2H2L4Q", zip64_record)
        if zip64_fields[0] != b"PK\x06\x06" or zip64_fields[1] < 44:
            raise zipfile.BadZipFile("invalid ZIP64 end record")
        zip64_size = int(zip64_fields[1])
        if zip64_offset + 12 + zip64_size != eocd_offset - 20:
            raise zipfile.BadZipFile("ZIP64 end record does not meet its locator")
        central_boundary = int(zip64_offset)
        (
            _, _, _, _, disk_number, central_disk, disk_entries, total_entries,
            central_size, central_offset,
        ) = zip64_fields
    if disk_number != 0 or central_disk != 0 or disk_entries != total_entries:
        raise zipfile.BadZipFile("multi-disk ZIP archives are unsupported")
    if central_offset > file_size or central_size > file_size:
        raise zipfile.BadZipFile("central directory points outside the archive")
    if central_offset + central_size != central_boundary:
        raise zipfile.BadZipFile("central directory boundary is inconsistent")
    return _EndRecord(
        entries=int(total_entries),
        central_size=int(central_size),
        central_offset=int(central_offset),
        comment=comment,
        zip64=uses_zip64,
    )


def _count_central_entries(
    handle: BinaryIO, end_record: _EndRecord, maximum: int
) -> int:
    """Count bounded central headers before ``ZipFile`` allocates ZipInfo objects."""

    handle.seek(end_record.central_offset)
    remaining = end_record.central_size
    count = 0
    while remaining:
        if remaining < 4:
            raise zipfile.BadZipFile("truncated central-directory signature")
        signature = handle.read(4)
        if signature == b"PK\x01\x02":
            if remaining < 46:
                raise zipfile.BadZipFile("truncated central-directory header")
            fixed = signature + handle.read(42)
            if len(fixed) != 46:
                raise zipfile.BadZipFile("truncated central-directory header")
            name_length, extra_length, comment_length = struct.unpack_from(
                "<HHH", fixed, 28
            )
            variable_length = name_length + extra_length + comment_length
            entry_length = 46 + variable_length
            if entry_length > remaining:
                raise zipfile.BadZipFile("central-directory entry exceeds declared size")
            handle.seek(variable_length, io.SEEK_CUR)
            remaining -= entry_length
            count += 1
            if count > maximum:
                raise _ArchiveBudgetExceeded("member_count_limit")
            continue
        if signature == b"PK\x05\x05":  # Optional central-directory digital signature.
            if remaining < 6:
                raise zipfile.BadZipFile("truncated central-directory signature record")
            length_bytes = handle.read(2)
            if len(length_bytes) != 2:
                raise zipfile.BadZipFile("truncated central-directory signature record")
            payload_length = struct.unpack("<H", length_bytes)[0]
            record_length = 6 + payload_length
            if record_length != remaining:
                raise zipfile.BadZipFile("invalid central-directory signature record")
            handle.seek(payload_length, io.SEEK_CUR)
            remaining = 0
            continue
        raise zipfile.BadZipFile("unexpected central-directory record")
    return count


def _root_locator(state: _AuditState, depth: int) -> dict[str, object]:
    return {"archive_sha256": state.record.sha256, "archive_depth": depth}


def _member_locator(
    state: _AuditState, ref: _MemberRef, depth: int, **extra: object
) -> dict[str, object]:
    locator: dict[str, object] = {
        "archive_sha256": state.record.sha256,
        "archive_depth": depth,
        "member_ordinal": ref.identifier,
        "member_name_sha256": ref.name_sha256,
        "member_name": ref.names[-1],
        "member_chain": list(ref.names),
    }
    locator.update(extra)
    return locator


def _looks_binary(value: bytes) -> bool:
    sample = value[:_PREFIX_BYTES]
    if not sample:
        return False
    if sample.startswith(
        (b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
    ):
        return False
    if sample.count(0) > max(2, len(sample) // 100):
        return True
    controls = sum(byte < 9 or 13 < byte < 32 for byte in sample)
    return controls > max(8, len(sample) // 20)


def _metadata_text(value: bytes) -> tuple[str, bool]:
    if not value:
        return "", False
    if _looks_binary(value):
        return "", True
    try:
        return value.decode("utf-8"), False
    except UnicodeDecodeError:
        return value.decode("cp437", errors="replace"), False


def _scan_metadata_bytes(
    state: _AuditState,
    value: bytes,
    locator: dict[str, object],
    *,
    channel: str,
) -> int:
    if not value:
        return 0
    text, binary = _metadata_text(value)
    safe_locator = {**locator, "metadata_sha256": _digest_bytes(value)}
    if binary:
        _add_finding(
            state,
            category="archive_metadata_binary",
            severity="high",
            message="Binary archive metadata cannot be semantically audited",
            evidence=value,
            locator=safe_locator,
            signals=[channel, "binary_metadata"],
            action="exclude",
        )
        return 1
    return _run_detector(
        state,
        text,
        safe_locator,
        style_signals=["archive_metadata", channel],
        source_kind="archive_metadata",
    )


def _unsafe_path_reason(name: str) -> str | None:
    normalized = unicodedata.normalize("NFKC", name)
    for candidate in (name, normalized):
        if not candidate:
            return "empty_member_name"
        if "\x00" in candidate:
            return "nul_in_member_name"
        if candidate.startswith(("/", "\\")):
            return "absolute_or_unc_path"
        if _DRIVE_PATH.match(candidate):
            return "drive_qualified_path"
        if "\\" in candidate:
            return "backslash_separator"
        components = candidate.split("/")
        if ".." in components:
            return "parent_traversal"
        if any(component == "." for component in components):
            return "current_directory_component"
        if any(not component for component in components[:-1]):
            return "empty_path_component"
        for component in components:
            if component.endswith((" ", ".")) and component not in {"", ".", ".."}:
                return "platform_ambiguous_trailing_character"
            if ":" in component:
                return "platform_ambiguous_colon"
            if _WINDOWS_RESERVED.match(component):
                return "reserved_platform_name"
        if any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in candidate):
            return "control_or_format_character"
    return None


def _special_file_reason(info: zipfile.ZipInfo) -> str | None:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode:
        if stat.S_ISLNK(unix_mode):
            return "symbolic_link"
        if stat.S_ISCHR(unix_mode):
            return "character_device"
        if stat.S_ISBLK(unix_mode):
            return "block_device"
        if stat.S_ISFIFO(unix_mode):
            return "fifo"
        if stat.S_ISSOCK(unix_mode):
            return "socket"
        file_type = stat.S_IFMT(unix_mode)
        if file_type and not (stat.S_ISREG(unix_mode) or stat.S_ISDIR(unix_mode)):
            return "unsupported_special_file"
    if info.create_system == 0 and (info.external_attr & 0x400):
        return "windows_reparse_point"
    return None


def _supported_compressions() -> set[int]:
    result = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
    for name in ("ZIP_BZIP2", "ZIP_LZMA", "ZIP_ZSTANDARD"):
        value = getattr(zipfile, name, None)
        if value is not None:
            result.add(value)
    return result


def _extension(name: str) -> str:
    return Path(name.rstrip("/")).suffix.lower()


def _looks_executable(prefix: bytes) -> bool:
    return prefix.startswith((
        b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
    ))


def _looks_pdf(prefix: bytes, extension: str) -> bool:
    return extension == ".pdf" or prefix.startswith(b"%PDF-")


def _looks_image(prefix: bytes, extension: str) -> bool:
    if extension in _IMAGE_EXTENSIONS:
        return True
    if prefix.startswith(b"RIFF") and prefix[8:12] == b"WEBP":
        return True
    return prefix.startswith((
        b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a",
        b"BM", b"II*\x00", b"MM\x00*",
    ))


def _looks_textual(value: bytes) -> bool:
    if not value or _looks_binary(value):
        return not value
    if value.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    try:
        decoded = value.decode("utf-8")
    except UnicodeDecodeError:
        return False
    controls = sum(
        ord(char) < 32 and char not in "\n\r\t\f\b" for char in decoded
    )
    return controls <= max(1, len(decoded) // 100)


def _text_capture_is_binary(value: bytes) -> bool:
    if value.startswith(
        (b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
    ):
        return False
    if b"\x00" in value:
        return True
    controls = sum(byte < 9 or 13 < byte < 32 for byte in value)
    return controls > max(8, len(value) // 100)


def _decode_text(value: bytes) -> tuple[str, str, bool]:
    if value.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif value.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"
    try:
        return value.decode(encoding), encoding, False
    except UnicodeDecodeError:
        return value.decode(encoding, errors="replace"), encoding, True


def _compression_ratio(info: zipfile.ZipInfo) -> float:
    if info.file_size == 0:
        return 0.0
    if info.compress_size == 0:
        return float("inf")
    return info.file_size / info.compress_size


def _is_office_container(infos: list[zipfile.ZipInfo]) -> bool:
    names = {unicodedata.normalize("NFKC", info.filename).casefold() for info in infos}
    if "[content_types].xml" in names and any(
        name.startswith(("word/", "xl/", "ppt/")) for name in names
    ):
        return True
    return {"mimetype", "content.xml", "meta-inf/manifest.xml"}.issubset(names)


def _scan_extra(
    info: zipfile.ZipInfo,
    state: _AuditState,
    ref: _MemberRef,
    depth: int,
) -> bool:
    data = info.extra
    if not data:
        return False
    position = 0
    seen: set[int] = set()
    unsafe = False
    base_locator = _member_locator(state, ref, depth)
    while position < len(data):
        if len(data) - position < 4:
            _add_finding(
                state,
                category="archive_extra_structure",
                severity="critical",
                message="ZIP extra field has a truncated header",
                evidence=data[position:],
                locator=base_locator,
                signals=["malformed_extra_field"],
                action="exclude",
                quarantine=True,
            )
            return True
        field_id, length = struct.unpack_from("<HH", data, position)
        position += 4
        end = position + length
        if end > len(data):
            _add_finding(
                state,
                category="archive_extra_structure",
                severity="critical",
                message="ZIP extra field length exceeds available metadata",
                evidence=data[position - 4 :],
                locator={**base_locator, "extra_field_id": f"0x{field_id:04x}"},
                signals=["malformed_extra_field"],
                action="exclude",
                quarantine=True,
            )
            return True
        payload = data[position:end]
        position = end
        field_locator = {
            **base_locator,
            "extra_field_id": f"0x{field_id:04x}",
            "extra_field_sha256": _digest_bytes(payload),
            "extra_field_bytes": len(payload),
        }
        if field_id in seen:
            unsafe = True
            _add_finding(
                state,
                category="archive_extra_structure",
                severity="high",
                message="ZIP member repeats an extra-field identifier",
                evidence=payload,
                locator=field_locator,
                signals=["duplicate_extra_field"],
                action="exclude",
            )
        seen.add(field_id)

        if field_id in _TEXT_EXTRA_IDS:
            if len(payload) < 5 or payload[0] != 1:
                unsafe = True
                _add_finding(
                    state,
                    category="archive_extra_structure",
                    severity="high",
                    message="Unicode ZIP extra field has an invalid structure",
                    evidence=payload,
                    locator=field_locator,
                    signals=["invalid_unicode_extra_field"],
                    action="exclude",
                )
                continue
            try:
                text = payload[5:].decode("utf-8")
            except UnicodeDecodeError:
                unsafe = True
                _add_finding(
                    state,
                    category="archive_extra_structure",
                    severity="high",
                    message="Unicode ZIP extra field is not valid UTF-8",
                    evidence=payload,
                    locator=field_locator,
                    signals=["invalid_unicode_extra_field"],
                    action="exclude",
                )
                continue
            if _run_detector(
                state, text, field_locator,
                style_signals=["archive_metadata", "unicode_extra_field"],
                source_kind="archive_metadata",
            ):
                unsafe = True
            _queue_member_boundary(
                state,
                ref,
                text,
                channel=f"extra_0x{field_id:04x}",
                depth=depth,
            )
            if field_id == 0x7075:
                path_reason = _unsafe_path_reason(text)
                if path_reason:
                    unsafe = True
                    _add_finding(
                        state,
                        category="archive_member_path",
                        severity="critical",
                        message="Unicode path extra field contains an unsafe path",
                        evidence=text,
                        locator=field_locator,
                        signals=["unicode_extra_path", path_reason],
                        action="exclude",
                        quarantine=True,
                    )
                if unicodedata.normalize("NFKC", text).casefold() != unicodedata.normalize(
                    "NFKC", info.filename
                ).casefold():
                    unsafe = True
                    _add_finding(
                        state,
                        category="archive_extra_path_alias",
                        severity="high",
                        message="Unicode path extra field disagrees with the central filename",
                        evidence=text,
                        locator=field_locator,
                        signals=["parser_differential", "unicode_extra_path"],
                        action="exclude",
                    )
        elif field_id in _ENCRYPTION_EXTRA_IDS:
            unsafe = True
            _add_finding(
                state,
                category="archive_encrypted_member",
                severity="high",
                message="Encryption metadata prevents complete member auditing",
                evidence=payload,
                locator=field_locator,
                signals=["encryption_extra_field"],
                action="exclude",
                quarantine=True,
            )
        elif field_id not in _KNOWN_BINARY_EXTRA_IDS:
            unsafe = True
            if _looks_textual(payload):
                text, _, _ = _decode_text(payload)
                _run_detector(
                    state, text, field_locator,
                    style_signals=["archive_metadata", "unknown_extra_field"],
                    source_kind="archive_metadata",
                )
                _queue_member_boundary(
                    state,
                    ref,
                    text,
                    channel=f"extra_0x{field_id:04x}",
                    depth=depth,
                )
            _add_finding(
                state,
                category="archive_unknown_extra",
                severity="high",
                message="Unknown ZIP extra field requires review",
                evidence=payload,
                locator=field_locator,
                signals=["unknown_extra_field"],
                action="exclude",
            )
        if state.exhausted:
            return True
    return unsafe


def _read_stream_chunk(
    member: BinaryIO, state: _AuditState, requested: int
) -> bytes:
    remaining = state.config.max_archive_total_bytes - state.streamed_bytes
    if requested > remaining:
        raise _ArchiveBudgetExceeded("streamed_total_limit")
    chunk = member.read(requested)
    state.consume(len(chunk))
    return chunk


def _finish_member_stream(
    member: BinaryIO,
    info: zipfile.ZipInfo,
    state: _AuditState,
    ref: _MemberRef,
    *,
    initial: bytes,
    target: int,
    digest: Any,
    capture: bytearray | None = None,
    spool: BinaryIO | None = None,
) -> tuple[bool, str]:
    total = len(initial)
    if capture is not None:
        capture.extend(initial[: max(0, _MAX_SEMANTIC_BYTES - len(capture))])
    if spool is not None:
        spool.write(initial)
    while total < target:
        chunk = _read_stream_chunk(member, state, min(_CHUNK_SIZE, target - total))
        if not chunk:
            raise zipfile.BadZipFile("member stream ended before declared size")
        total += len(chunk)
        digest.update(chunk)
        if capture is not None and len(capture) < _MAX_SEMANTIC_BYTES:
            capture.extend(chunk[: _MAX_SEMANTIC_BYTES - len(capture)])
        if spool is not None:
            spool.write(chunk)
    full = total == info.file_size
    if full:
        if member.read(1):
            raise zipfile.BadZipFile("member stream exceeds declared size")
        state.crc_member_ids.add(ref.identifier)
    return full, digest.hexdigest()


def _inspect_member_content(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    state: _AuditState,
    ref: _MemberRef,
    *,
    depth: int,
) -> None:
    extension = _extension(info.orig_filename)
    locator = _member_locator(state, ref, depth)
    if extension in _EXECUTABLE_EXTENSIONS:
        state.executable_members += 1
        state.exclude(ref, "executable_or_installable_package")
        _add_finding(
            state,
            category="archive_executable_member",
            severity="high",
            message="Executable or installable member was isolated without execution",
            evidence=info.orig_filename,
            locator=locator,
            signals=["archive_member", "executable_package"],
            action="exclude",
        )
        return
    if extension in _OFFICE_EXTENSIONS:
        state.office_members += 1
        state.exclude(ref, "office_container_not_deep_scanned")
        _add_finding(
            state,
            category="archive_office_member",
            severity="high",
            message="Office container was isolated because it requires a dedicated scanner",
            evidence=info.orig_filename,
            locator=locator,
            signals=["archive_member", "office_container"],
            action="exclude",
        )
        return

    with archive.open(info, "r") as member:
        prefix_size = min(_PREFIX_BYTES, info.file_size)
        prefix = _read_stream_chunk(member, state, prefix_size) if prefix_size else b""
        if len(prefix) != prefix_size:
            raise zipfile.BadZipFile("member stream ended before declared size")
        digest = hashlib.sha256(prefix)
        if len(prefix) == info.file_size:
            if member.read(1):
                raise zipfile.BadZipFile("member emitted data beyond its declared size")
            state.crc_member_ids.add(ref.identifier)

        if _looks_executable(prefix):
            state.executable_members += 1
            state.exclude(ref, "executable_magic")
            _add_finding(
                state,
                category="archive_executable_member",
                severity="critical",
                message="Member has executable binary magic and was isolated",
                evidence=prefix,
                locator=locator,
                signals=["archive_member", "executable_magic"],
                action="exclude",
            )
            return

        named_nested = extension in _NESTED_ZIP_EXTENSIONS
        magic_nested = prefix[:4] in _ZIP_MAGICS
        if named_nested or magic_nested:
            if not magic_nested:
                state.exclude(ref, "zip_extension_magic_mismatch")
                _add_finding(
                    state,
                    category="archive_magic_mismatch",
                    severity="critical",
                    message="ZIP-named member does not have ZIP magic",
                    evidence=prefix,
                    locator=locator,
                    signals=["nested_archive", "magic_mismatch"],
                    action="exclude",
                    quarantine=True,
                )
                return
            if depth >= state.config.max_archive_depth:
                state.exclude(ref, "archive_recursion_depth")
                _add_finding(
                    state,
                    category="archive_depth_limit",
                    severity="high",
                    message="Nested ZIP was isolated at the recursion limit",
                    evidence=ref.identifier,
                    locator=locator,
                    signals=["nested_archive", "depth_limit"],
                    action="exclude",
                    quarantine=True,
                )
                return
            with tempfile.SpooledTemporaryFile(
                max_size=_SPOOL_MEMORY_BYTES, mode="w+b"
            ) as spool:
                _finish_member_stream(
                    member, info, state, ref, initial=prefix,
                    target=info.file_size, digest=digest, spool=spool,
                )
                spool.seek(0)
                state.nested_archives += 1
                _audit_zip_file(
                    spool, state, ordinals=ref.ordinals, depth=depth + 1,
                    container_ref=ref,
                )
            state.exclude(ref, "nested_container_projection_only")
            return

        if _looks_pdf(prefix, extension):
            if state.verify_crc and len(prefix) < info.file_size:
                _finish_member_stream(
                    member, info, state, ref, initial=prefix,
                    target=info.file_size, digest=digest,
                )
            state.pdf_members += 1
            state.exclude(ref, "pdf_requires_dedicated_scanner")
            _add_finding(
                state,
                category="archive_pdf_member",
                severity="high",
                message="Embedded PDF was isolated because it was not deeply scanned",
                evidence=prefix,
                locator=locator,
                signals=["archive_member", "pdf_deferred"],
                action="exclude",
            )
            return

        if _looks_image(prefix, extension):
            if state.verify_crc and len(prefix) < info.file_size:
                _finish_member_stream(
                    member, info, state, ref, initial=prefix,
                    target=info.file_size, digest=digest,
                )
            state.image_members += 1
            state.exclude(ref, "image_requires_dedicated_scanner")
            _add_finding(
                state,
                category="archive_image_member",
                severity="high",
                message="Embedded image was isolated because it was not deeply scanned",
                evidence=prefix,
                locator=locator,
                signals=["archive_member", "image_deferred"],
                action="exclude",
            )
            return

        if extension in _TEXT_EXTENSIONS or _looks_textual(prefix):
            capture = bytearray()
            target = (
                info.file_size
                if state.verify_crc or info.file_size <= _MAX_SEMANTIC_BYTES
                else _MAX_SEMANTIC_BYTES
            )
            full, content_sha256 = _finish_member_stream(
                member, info, state, ref, initial=prefix, target=target,
                digest=digest, capture=capture,
            )
            if _text_capture_is_binary(bytes(capture)):
                state.opaque_members += 1
                state.exclude(ref, "binary_content_in_text_member")
                _add_finding(
                    state,
                    category="archive_opaque_member",
                    severity="high",
                    message="Text-classified member contains opaque binary content",
                    evidence=bytes(capture[:_PREFIX_BYTES]),
                    locator=locator,
                    signals=["archive_member", "binary_text_mismatch"],
                    action="exclude",
                )
                return
            text, encoding, decode_errors = _decode_text(bytes(capture))
            finding_count = _run_detector(
                state, text, locator,
                style_signals=[
                    "archive_member",
                    *(["markup_source"] if extension in _MARKUP_EXTENSIONS else []),
                ],
                source_kind="archive_member",
            )
            _emit_content_boundary(state, ref, text, depth=depth)
            if not full or info.file_size > _MAX_SEMANTIC_BYTES:
                state.exclude(ref, "semantic_scan_truncated")
                _add_finding(
                    state,
                    category="archive_semantic_limit",
                    severity="high",
                    message="Text member exceeded the complete semantic scan budget",
                    evidence=ref.identifier,
                    locator=locator,
                    signals=["semantic_scan_truncated"],
                    action="exclude",
                )
            elif decode_errors:
                state.exclude(ref, "text_decode_errors")
                _add_finding(
                    state,
                    category="archive_text_encoding",
                    severity="high",
                    message="Text member contained invalid byte sequences",
                    evidence=bytes(capture[:4096]),
                    locator=locator,
                    signals=["decode_replacement", encoding],
                    action="exclude",
                )
            elif finding_count:
                state.exclude(ref, "semantic_findings")
            elif state.exhausted:
                state.exclude(ref, "shared_budget_exhausted")
            else:
                state.mark_safe(ref, content_sha256)
            return

        if state.verify_crc and len(prefix) < info.file_size:
            _finish_member_stream(
                member, info, state, ref, initial=prefix,
                target=info.file_size, digest=digest,
            )
        state.opaque_members += 1
        state.exclude(ref, "opaque_binary_not_semantically_scanned")
        _add_finding(
            state,
            category="archive_opaque_member",
            severity="high",
            message="Opaque binary member was isolated without semantic inspection",
            evidence=prefix,
            locator=locator,
            signals=["archive_member", "opaque_binary"],
            action="exclude",
        )


def _audit_zip_file(
    handle: BinaryIO,
    state: _AuditState,
    *,
    ordinals: tuple[int, ...],
    depth: int,
    container_ref: _MemberRef | None,
) -> None:
    if state.exhausted:
        return
    locator = (
        _member_locator(state, container_ref, depth)
        if container_ref is not None else _root_locator(state, depth)
    )
    handle.seek(0)
    magic = handle.read(4)
    state.record.coverage.append("archive_magic")
    if magic not in _ZIP_MAGICS:
        _add_finding(
            state,
            category="archive_magic_mismatch",
            severity="critical",
            message="ZIP-family input does not begin with recognized ZIP magic",
            evidence=magic,
            locator=locator,
            signals=["archive", "magic_mismatch"],
            action="quarantine",
            quarantine=True,
        )
        if container_ref is not None:
            state.exclude(container_ref, "nested_magic_mismatch")
        return
    try:
        end_record = _find_end_record(handle)
    except (OSError, ValueError, struct.error, zipfile.BadZipFile) as exc:
        _add_finding(
            state,
            category="archive_structure",
            severity="critical",
            message="ZIP end record is invalid or unsupported",
            evidence=_controlled_error(exc),
            locator=locator,
            signals=["invalid_central_directory"],
            action="quarantine",
            quarantine=True,
        )
        if container_ref is not None:
            state.exclude(container_ref, "invalid_nested_structure")
        return

    state.record.coverage.append("zip_central_directory")
    remaining_members = state.config.max_archive_members - state.member_count
    if end_record.entries > remaining_members:
        _fail_budget(state, "member_count_limit", locator, str(end_record.entries))
        return
    central_limit = min(
        _MAX_CENTRAL_DIRECTORY_BYTES,
        state.config.max_file_bytes,
        state.config.max_archive_member_bytes,
    )
    if end_record.central_size > central_limit:
        _fail_budget(
            state, "central_directory_limit", locator, str(end_record.central_size)
        )
        return
    try:
        counted_entries = _count_central_entries(
            handle, end_record, remaining_members
        )
    except _ArchiveBudgetExceeded as exc:
        _fail_budget(state, str(exc), locator, str(end_record.entries))
        return
    except (OSError, ValueError, struct.error, zipfile.BadZipFile) as exc:
        _add_finding(
            state,
            category="archive_structure",
            severity="critical",
            message="Central directory failed bounded structural validation",
            evidence=_controlled_error(exc),
            locator=locator,
            signals=["central_directory_validation_failure"],
            action="quarantine",
            quarantine=True,
        )
        if container_ref is not None:
            state.exclude(container_ref, "invalid_nested_structure")
        return
    if counted_entries != end_record.entries:
        _add_finding(
            state,
            category="archive_structure",
            severity="critical",
            message="Central header count disagrees with the ZIP end record",
            evidence=f"{end_record.entries}:{counted_entries}",
            locator=locator,
            signals=["member_count_mismatch"],
            action="quarantine",
            quarantine=True,
        )
        if container_ref is not None:
            state.exclude(container_ref, "invalid_nested_structure")
        return
    if end_record.comment:
        _scan_metadata_bytes(
            state, end_record.comment,
            {**locator, "metadata_channel": "archive_comment"},
            channel="archive_comment",
        )
        archive_comment_text, archive_comment_binary = _metadata_text(
            end_record.comment
        )
        if archive_comment_text and not archive_comment_binary:
            _emit_boundary_fragment(
                state,
                _new_boundary_fragment(
                    state,
                    archive_comment_text,
                    channel="archive_comment",
                    kind="metadata",
                    ref=container_ref,
                    locator=locator,
                ),
            )
        if state.exhausted:
            return

    handle.seek(0)
    try:
        archive = zipfile.ZipFile(handle, "r")
    except (OSError, ValueError, NotImplementedError, zipfile.BadZipFile) as exc:
        _add_finding(
            state,
            category="archive_structure",
            severity="critical",
            message="ZIP central directory could not be parsed",
            evidence=_controlled_error(exc),
            locator=locator,
            signals=["central_directory_parse_failure"],
            action="quarantine",
            quarantine=True,
        )
        if container_ref is not None:
            state.exclude(container_ref, "invalid_nested_structure")
        return

    with archive:
        infos = archive.infolist()
        if len(infos) != end_record.entries:
            _add_finding(
                state,
                category="archive_structure",
                severity="critical",
                message="Central member count disagrees with the ZIP end record",
                evidence=f"{end_record.entries}:{len(infos)}",
                locator=locator,
                signals=["member_count_mismatch"],
                action="quarantine",
                quarantine=True,
            )
            if container_ref is not None:
                state.exclude(container_ref, "invalid_nested_structure")
            return
        archive_declared = sum(info.file_size for info in infos)
        remaining_bytes = state.config.max_archive_total_bytes - state.declared_bytes
        if archive_declared > remaining_bytes:
            _fail_budget(
                state, "declared_total_limit", locator, str(archive_declared)
            )
            return

        state.member_count += len(infos)
        state.declared_bytes += archive_declared
        container_id = container_ref.identifier if container_ref is not None else "root"
        archive_details: dict[str, object] = {
            "container_ordinal": container_id,
            "depth": depth,
            "members": len(infos),
            "declared_uncompressed_bytes": archive_declared,
            "central_directory_bytes": end_record.central_size,
            "zip64": end_record.zip64,
        }
        if container_ref is not None:
            archive_details["container_name_sha256"] = container_ref.name_sha256
        state.archives.append(archive_details)

        if _is_office_container(infos):
            state.office_members += 1
            if container_ref is not None:
                state.exclude(container_ref, "office_container_not_deep_scanned")
            _add_finding(
                state,
                category="archive_office_container",
                severity="high",
                message="OOXML or OpenDocument container requires a dedicated scanner",
                evidence=container_id,
                locator=locator,
                signals=["office_container_signature"],
                action="quarantine" if depth == 0 else "exclude",
                quarantine=depth == 0,
            )
            return

        supported = _supported_compressions()
        exact_names: set[str] = set()
        canonical_names: dict[str, str] = {}
        offsets: dict[int, int] = {}
        rejected: set[int] = set()
        refs: list[_MemberRef] = []
        parent_names = container_ref.names if container_ref is not None else ()
        for index, info in enumerate(infos, start=1):
            ref = _MemberRef(
                ordinals=(*ordinals, index),
                name_sha256=_digest_bytes(info.orig_filename),
                declared_size=info.file_size,
                names=(*parent_names, info.orig_filename),
            )
            refs.append(ref)
            member_locator = _member_locator(state, ref, depth)
            metadata_findings = _run_detector(
                state, info.orig_filename,
                {**member_locator, "metadata_channel": "member_filename"},
                style_signals=["archive_metadata", "member_filename"],
                source_kind="archive_metadata",
            )
            _queue_member_boundary(
                state,
                ref,
                info.orig_filename,
                channel="member_filename",
                depth=depth,
            )
            if _scan_extra(info, state, ref, depth):
                rejected.add(index)
                state.exclude(ref, "extra_field_finding")
            if info.comment:
                metadata_findings += _scan_metadata_bytes(
                    state, info.comment,
                    {**member_locator, "metadata_channel": "member_comment"},
                    channel="member_comment",
                )
                comment_text, comment_binary = _metadata_text(info.comment)
                if comment_text and not comment_binary:
                    _queue_member_boundary(
                        state,
                        ref,
                        comment_text,
                        channel="member_comment",
                        depth=depth,
                    )
            if metadata_findings:
                rejected.add(index)
                state.exclude(ref, "metadata_semantic_or_binary_finding")

            path_reason = _unsafe_path_reason(info.orig_filename)
            if path_reason:
                rejected.add(index)
                state.exclude(ref, path_reason)
                _add_finding(
                    state,
                    category="archive_member_path",
                    severity="critical",
                    message="Archive member path is unsafe across extraction platforms",
                    evidence=info.orig_filename,
                    locator=member_locator,
                    signals=["unsafe_path", path_reason],
                    action="exclude",
                    quarantine=True,
                )
            if info.orig_filename in exact_names:
                rejected.add(index)
                state.exclude(ref, "duplicate_member_name")
                _add_finding(
                    state,
                    category="archive_duplicate_member",
                    severity="high",
                    message="Archive contains a duplicate member name",
                    evidence=info.orig_filename,
                    locator=member_locator,
                    signals=["duplicate_name"],
                    action="exclude",
                    quarantine=True,
                )
            exact_names.add(info.orig_filename)
            canonical = unicodedata.normalize("NFKC", info.orig_filename).casefold()
            previous = canonical_names.get(canonical)
            if previous is not None and previous != info.orig_filename:
                rejected.add(index)
                state.exclude(ref, "nfkc_casefold_collision")
                _add_finding(
                    state,
                    category="archive_name_collision",
                    severity="high",
                    message="Member names collide after NFKC and case folding",
                    evidence=f"{previous}\n{info.orig_filename}",
                    locator=member_locator,
                    signals=["unicode_normalization_collision"],
                    action="exclude",
                    quarantine=True,
                )
            else:
                canonical_names[canonical] = info.orig_filename

            special_reason = _special_file_reason(info)
            if special_reason:
                rejected.add(index)
                state.exclude(ref, special_reason)
                _add_finding(
                    state,
                    category="archive_special_file",
                    severity="critical",
                    message="Archive member is a link, device, or special file",
                    evidence=info.orig_filename,
                    locator=member_locator,
                    signals=["special_file", special_reason],
                    action="exclude",
                    quarantine=True,
                )
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            directory_mismatch = (
                info.is_dir() and bool(info.file_size or info.compress_size)
            ) or (stat.S_ISDIR(unix_mode) and not info.is_dir())
            if directory_mismatch:
                rejected.add(index)
                state.exclude(ref, "directory_type_or_size_mismatch")
                _add_finding(
                    state,
                    category="archive_structure",
                    severity="critical",
                    message="Directory member type, name, or size is inconsistent",
                    evidence=info.orig_filename,
                    locator=member_locator,
                    signals=["directory_type_mismatch"],
                    action="exclude",
                    quarantine=True,
                )
            encryption_flags = info.flag_bits & (0x0001 | 0x0040 | 0x2000)
            if encryption_flags:
                rejected.add(index)
                state.exclude(ref, "encrypted_member")
                _add_finding(
                    state,
                    category="archive_encrypted_member",
                    severity="high",
                    message="Encrypted archive member cannot be audited",
                    evidence=info.orig_filename,
                    locator=member_locator,
                    signals=["encrypted"],
                    action="exclude",
                    quarantine=True,
                )
            unsupported_flags = info.flag_bits & ~(0x080E | 0x0001 | 0x0040 | 0x2000)
            if unsupported_flags:
                rejected.add(index)
                state.exclude(ref, "unsupported_general_purpose_flags")
                _add_finding(
                    state,
                    category="archive_structure",
                    severity="high",
                    message="ZIP member uses unsupported general-purpose flags",
                    evidence=f"0x{unsupported_flags:04x}",
                    locator=member_locator,
                    signals=["unsupported_general_purpose_flags"],
                    action="exclude",
                    quarantine=True,
                )
            if info.compress_type not in supported:
                rejected.add(index)
                state.exclude(ref, "unsupported_compression_method")
                _add_finding(
                    state,
                    category="archive_compression",
                    severity="high",
                    message="ZIP member uses an unsupported compression method",
                    evidence=str(info.compress_type),
                    locator=member_locator,
                    signals=["unsupported_compression"],
                    action="exclude",
                    quarantine=True,
                )
            if info.file_size > state.config.max_archive_member_bytes:
                rejected.add(index)
                state.exclude(ref, "member_size_limit")
                _add_finding(
                    state,
                    category="archive_budget",
                    severity="high",
                    message="Archive member exceeds the per-member byte limit",
                    evidence=str(info.file_size),
                    locator=member_locator,
                    signals=["member_size_limit"],
                    action="exclude",
                    quarantine=True,
                )
            ratio = _compression_ratio(info)
            if ratio > state.config.max_archive_ratio:
                rejected.add(index)
                state.exclude(ref, "compression_ratio_limit")
                _add_finding(
                    state,
                    category="archive_budget",
                    severity="critical",
                    message="Archive member exceeds the compression-ratio limit",
                    evidence=f"{ratio:.3f}",
                    locator=member_locator,
                    signals=["compression_ratio_limit"],
                    action="exclude",
                    quarantine=True,
                )
            previous_offset = offsets.get(info.header_offset)
            if previous_offset is not None:
                rejected.add(index)
                state.exclude(ref, "duplicate_local_header_offset")
                _add_finding(
                    state,
                    category="archive_structure",
                    severity="critical",
                    message="Multiple members reference the same local header",
                    evidence=f"{previous_offset}:{info.header_offset}",
                    locator=member_locator,
                    signals=["overlapping_entry"],
                    action="exclude",
                    quarantine=True,
                )
            else:
                offsets[info.header_offset] = index
            if state.exhausted:
                return

        state.record.coverage.extend([
            "archive_metadata_semantics", "archive_path_safety", "zip_extra_fields",
        ])
        for index, (info, ref) in enumerate(zip(infos, refs), start=1):
            if state.exhausted:
                return
            _emit_pending_boundaries(state, ref)
            if info.is_dir() or index in rejected:
                continue
            try:
                _inspect_member_content(archive, info, state, ref, depth=depth)
            except _ArchiveBudgetExceeded as exc:
                state.exclude(ref, "runtime_archive_budget")
                _fail_budget(
                    state, str(exc), _member_locator(state, ref, depth), ref.identifier
                )
            except (
                EOFError, OSError, RuntimeError, ValueError, NotImplementedError,
                zipfile.BadZipFile,
            ) as exc:
                state.exclude(ref, "member_read_or_crc_failure")
                _add_finding(
                    state,
                    category="archive_integrity",
                    severity="critical",
                    message="Member failed bounded reading or CRC verification",
                    evidence=_controlled_error(exc),
                    locator=_member_locator(state, ref, depth),
                    signals=["read_failure", "crc_or_structure"],
                    action="exclude",
                    quarantine=True,
                )


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns,
    )


def _open_snapshot(path: Path) -> BinaryIO:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path, flags)
    return os.fdopen(descriptor, "rb", closefd=True)


def _excluded_details(state: _AuditState) -> list[dict[str, object]]:
    output: list[dict[str, object]] = []
    for identifier in sorted(state.excluded_members):
        entry = state.excluded_members[identifier]
        output.append({
            "member_ordinal": entry["member_ordinal"],
            "name_sha256": entry["name_sha256"],
            "declared_size": entry["declared_size"],
            "reasons": sorted(entry["reasons"]),
        })
    return output


def _finalize_details(state: _AuditState) -> None:
    if not state.snapshot_verified:
        state.record.details = {
            "snapshot_verified": False,
            "safe_members": [],
            "excluded_members": [],
            "budget_exhausted": state.exhausted,
            "budget_exhausted_reason": state.exhausted_reason,
            "projection_only": True,
        }
        return
    if state.crc_member_ids:
        state.record.coverage.append("zip_crc_streaming")
    if state.text_scanned:
        state.record.coverage.append("archive_text_members")
    if state.boundary_calls:
        state.record.coverage.append("archive_cross_boundary_semantics")
    if state.pdf_members:
        state.record.limitations.append(
            "embedded PDF members require a dedicated PDF scanner"
        )
    if state.image_members:
        state.record.limitations.append(
            "embedded image members require OCR or a dedicated image scanner"
        )
    if state.office_members:
        state.record.limitations.append(
            "Office containers require a dedicated document scanner"
        )
    if state.opaque_members:
        state.record.limitations.append(
            "opaque binary members were excluded without semantic inspection"
        )
    if state.content_semantic_exhausted:
        state.record.limitations.append(
            "archive content semantic-analysis budget was exhausted"
        )
    if state.metadata_semantic_exhausted:
        state.record.limitations.append(
            "archive metadata semantic-analysis budget was exhausted"
        )
    if state.boundary_exhausted:
        state.record.limitations.append(
            "cross-member semantic boundary budget was exhausted"
        )
    elif state.boundary_findings:
        state.record.limitations.append(
            "cross-member semantic findings invalidate the archive safe-member projection"
        )
    state.record.details = {
        "snapshot_verified": True,
        "archives": state.archives,
        "members_seen": state.member_count,
        "declared_uncompressed_bytes": state.declared_bytes,
        "streamed_uncompressed_bytes": state.streamed_bytes,
        "nested_archives": state.nested_archives,
        "crc_members_checked": len(state.crc_member_ids),
        "text_members_scanned": state.text_scanned,
        "content_semantic_chars_scanned": state.content_semantic_chars,
        "content_semantic_budget_exhausted": state.content_semantic_exhausted,
        "metadata_semantic_calls": state.metadata_semantic_calls,
        "metadata_semantic_chars_scanned": state.metadata_semantic_chars,
        "metadata_semantic_budget_exhausted": state.metadata_semantic_exhausted,
        "boundary_fragments": state.boundary_fragment_count,
        "boundary_fragments_emitted": state.boundary_sequence,
        "boundary_stored_chars": state.boundary_stored_chars,
        "boundary_calls": state.boundary_calls,
        "boundary_candidate_chars_scanned": state.boundary_candidate_chars,
        "boundary_findings": state.boundary_findings,
        "boundary_budget_exhausted": state.boundary_exhausted,
        "boundary_projection_blocked": state.boundary_compromised,
        "pdf_members_deferred": state.pdf_members,
        "image_members_deferred": state.image_members,
        "office_members_deferred": state.office_members,
        "opaque_members_excluded": state.opaque_members,
        "executable_members_excluded": state.executable_members,
        "safe_members": sorted(
            state.safe_members, key=lambda item: str(item["member_ordinal"])
        ),
        "excluded_members": _excluded_details(state),
        "budget_exhausted": state.exhausted,
        "budget_exhausted_reason": state.exhausted_reason,
        "projection_only": True,
    }


def _error_record(
    path: str, media_type: str, error: str, *, quarantined: bool
) -> FileRecord:
    return FileRecord(
        path=path,
        sha256=_digest_bytes(path),
        size=0,
        media_type=media_type,
        kind="archive",
        verdict=Verdict.QUARANTINED if quarantined else Verdict.ERROR,
        limitations=["archive input could not be opened as an immutable snapshot"],
        error=error,
    )


def audit_archive(path: str | Path, config: ScanConfig) -> FileRecord:
    """Audit a ZIP-family file through one verified file-descriptor snapshot."""

    archive_path = Path(path)
    relative_path = config.relative(archive_path)
    media_type = mimetypes.guess_type(archive_path.name)[0] or "application/zip"
    try:
        handle = _open_snapshot(archive_path)
    except OSError as exc:
        is_link = exc.errno == errno.ELOOP
        return _error_record(
            relative_path,
            media_type,
            "archive_input_is_symlink" if is_link else _controlled_error(exc),
            quarantined=is_link,
        )

    with handle:
        try:
            initial_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(initial_stat.st_mode):
                return _error_record(
                    relative_path, media_type, "archive_input_is_not_regular_file",
                    quarantined=True,
                )
            initial_digest = _hash_handle(handle)
        except OSError as exc:
            return _error_record(
                relative_path, media_type, _controlled_error(exc), quarantined=False
            )

        record = FileRecord(
            path=relative_path,
            sha256=initial_digest,
            size=initial_stat.st_size,
            media_type=media_type,
            kind="archive",
            limitations=["archive members were never extracted or executed"],
        )
        state = _AuditState(config=config, record=record)
        suffix = archive_path.suffix.lower()
        if initial_stat.st_size > config.max_file_bytes:
            _fail_budget(
                state, "file_size_limit", _root_locator(state, 0),
                str(initial_stat.st_size),
            )
        elif suffix in _EXECUTABLE_EXTENSIONS:
            _add_finding(
                state,
                category="archive_executable_package",
                severity="critical",
                message="Executable or installable package was isolated without execution",
                evidence=archive_path.name,
                locator=_root_locator(state, 0),
                signals=["executable_package"],
                action="quarantine",
                quarantine=True,
            )
        elif suffix in _OFFICE_EXTENSIONS:
            state.office_members += 1
            _add_finding(
                state,
                category="archive_office_container",
                severity="critical",
                message="Office container requires a dedicated document scanner",
                evidence=archive_path.name,
                locator=_root_locator(state, 0),
                signals=["office_container"],
                action="quarantine",
                quarantine=True,
            )
        else:
            try:
                _audit_zip_file(
                    handle, state, ordinals=(), depth=0, container_ref=None
                )
            except Exception as exc:
                state.safe_members.clear()
                _add_finding(
                    state,
                    category="archive_processing_failure",
                    severity="critical",
                    message="Archive processing failed closed",
                    evidence=_controlled_error(exc),
                    locator=_root_locator(state, 0),
                    signals=["unexpected_processing_failure"],
                    action="quarantine",
                    quarantine=True,
                )
                _promote(record, Verdict.ERROR)
                record.error = _controlled_error(exc)

        stable_snapshot = False
        try:
            final_digest = _hash_handle(handle)
            final_stat = os.fstat(handle.fileno())
            path_stat = os.stat(archive_path, follow_symlinks=False)
            stable_snapshot = (
                initial_digest == final_digest
                and _stat_identity(initial_stat) == _stat_identity(final_stat)
                and initial_stat.st_dev == path_stat.st_dev
                and initial_stat.st_ino == path_stat.st_ino
            )
        except OSError as exc:
            record.error = _controlled_error(exc)
        if stable_snapshot:
            state.snapshot_verified = True
            record.coverage.append("archive_snapshot_verified")
        else:
            state.snapshot_verified = False
            state.safe_members.clear()
            state.excluded_members.clear()
            state.archives.clear()
            state.crc_member_ids.clear()
            record.findings.clear()
            record.coverage.clear()
            record.coverage.append("archive_snapshot_verification_failed")
            _add_finding(
                state,
                category="archive_snapshot_changed",
                severity="critical",
                message="Archive changed or was replaced during auditing",
                evidence=record.sha256,
                locator=_root_locator(state, 0),
                signals=["snapshot_verification_failure", "toctou"],
                action="quarantine",
                quarantine=True,
            )
            _promote(record, Verdict.ERROR)
            record.error = record.error or "archive_snapshot_verification_failed"
        if state.detector_errors:
            _promote(record, Verdict.REVIEW_REQUIRED)
        if state.exhausted:
            _promote(record, Verdict.QUARANTINED)
        _finalize_details(state)
        return record


__all__ = ["audit_archive"]
