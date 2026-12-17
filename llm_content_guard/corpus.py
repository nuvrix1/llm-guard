"""Bounded, hash-bound correlation of text across a discovered local corpus.

This checks explicit byte/text windows and relationships, not arbitrary semantic
compositions, external references, archive-member corpora, or binary behavior.
No referenced target is opened: relationships only use already-bound inputs.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import html
from html.parser import HTMLParser
import os
from pathlib import Path
import posixpath
import re
from typing import Iterator
from urllib.parse import unquote, urlsplit

from .detectors import analyze_text
from .models import FileRecord, Finding, ScanConfig, Verdict
from .util import _file_identity, _open_regular_nofollow, _verify_source_binding, evidence_sha256


@dataclass(frozen=True)
class CorpusLimits:
    max_files: int = 4096
    max_bytes: int = 32 * 1024 * 1024
    max_pairs: int = 8192
    max_references: int = 8192
    per_file_bytes: int = 4 * 1024 * 1024
    max_chars: int = 16 * 1024 * 1024
    window_chars: int = 16384
    overlap_chars: int = 1024
    boundary_chars: int = 512
    max_findings: int = 4096

    def __post_init__(self) -> None:
        ceilings = {
            "max_files": 16384, "max_bytes": 128 * 1024 * 1024,
            "max_pairs": 65536, "max_references": 65536,
            "per_file_bytes": 8 * 1024 * 1024, "max_chars": 64 * 1024 * 1024,
            "window_chars": 65536, "overlap_chars": 8192, "boundary_chars": 2048,
            "max_findings": 16384,
        }
        for key, ceiling in ceilings.items():
            if not 1 <= getattr(self, key) <= ceiling:
                raise ValueError(f"corpus limit {key} must be between 1 and {ceiling}")
        if self.overlap_chars >= self.window_chars:
            raise ValueError("corpus overlap must be smaller than window size")

    @classmethod
    def from_config(cls, config: ScanConfig) -> CorpusLimits:
        return cls(**{
            name: getattr(config, "corpus_" + name, getattr(cls(), name))
            for name in ("max_files", "max_bytes", "max_pairs", "max_references")
        })


class _TextProjection(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Comments are a model-visible channel even though browsers hide them.
        self.parts.append(data)


@dataclass
class _Entry:
    index: int
    path: Path
    record: FileRecord
    text: str
    projection: str


class _BudgetLimit(Exception):
    pass


def _read_bound(path: Path, record: FileRecord, maximum: int) -> bytes:
    """Read bounded bytes through the shared no-link, current-name binding."""
    descriptor = _open_regular_nofollow(path)
    try:
        before = os.fstat(descriptor)
        if before.st_size > maximum:
            raise _BudgetLimit("source_bytes")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(descriptor, min(65536, maximum - total + 1)):
            total += len(chunk)
            if total > maximum:
                raise _BudgetLimit("source_bytes")
            chunks.append(chunk)
        after = os.fstat(descriptor)
        data = b"".join(chunks)
        if (_file_identity(before) != _file_identity(after) or len(data) != record.size
                or hashlib.sha256(data).hexdigest() != record.sha256):
            raise ValueError("source identity changed")
        _verify_source_binding(path, descriptor, before)
        return data
    finally:
        os.close(descriptor)


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", "strict")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "strict")
    return data.decode("utf-8-sig", "strict")


def _windows(text: str, limits: CorpusLimits) -> Iterator[tuple[int, str]]:
    step = limits.window_chars - limits.overlap_chars
    for offset in range(0, len(text), step):
        yield offset, text[offset:offset + limits.window_chars]
        if offset + limits.window_chars >= len(text):
            break


def _span(text: str, evidence: str) -> tuple[int, int] | None:
    if not evidence:
        return None
    start = text.find(evidence)
    if start >= 0:
        return start, start + len(evidence)
    # Track offsets through a conservative normalization used for split words.
    chars: list[str] = []
    offsets: list[int] = []
    for index, character in enumerate(text):
        for folded in character.casefold():
            if folded.isalnum():
                chars.append(folded)
                offsets.append(index)
    needle = "".join(character for character in evidence.casefold() if character.isalnum())
    start = "".join(chars).find(needle) if needle else -1
    if start >= 0:
        return offsets[start], offsets[start + len(needle) - 1] + 1
    return None


_REFERENCE = re.compile(
    r'''(?:\]\(\s*(?P<markdown>[^\s)]+)|\b(?:href|src)\s*=\s*["'](?P<html>[^"']+)["']|'''
    r'''\b(?:read|include|open|consult|see|follow)\s+[`"']?(?P<word>[\w./%:+-]{1,256}))''',
    re.IGNORECASE,
)


def _references(entry: _Entry) -> Iterator[str]:
    for match in _REFERENCE.finditer(entry.text):
        yield next(value for value in match.groupdict().values() if value is not None)


def audit_corpus(
    paths: list[Path], records: list[FileRecord], config: ScanConfig,
    limits: CorpusLimits | None = None,
) -> dict:
    limits = limits or CorpusLimits.from_config(config)
    record_map = {record.path: record for record in records}
    eligible = []
    for path in sorted(paths, key=lambda value: config.relative(value)):
        record = record_map.get(config.relative(path))
        if record is not None and record.kind in {"text", "html"}:
            eligible.append((path, record))
    summary = {
        "schema": "bounded_corpus_v1", "eligible_files": len(eligible),
        "scanned_files": 0, "fully_scanned_files": 0, "skipped_files": 0,
        "eligible_bytes": sum(record.size for _, record in eligible),
        "scanned_bytes": 0, "scanned_chars": 0, "single_file_windows": 0,
        "ordered_windows": 0, "projection_chars": 0, "pair_windows": 0, "findings_emitted": 0,
        "directed_pairs_possible": len(eligible) * max(0, len(eligible) - 1),
        "directed_pairs_scanned": 0, "directed_pairs_skipped": 0,
        "references_seen": 0, "references_resolved": 0,
        "references_unresolved": 0, "references_external": 0,
        "references_skipped": 0, "reference_inventory_complete": True,
        "source_manifest_sha256": evidence_sha256("\n".join(
            evidence_sha256(record.path) + ":" + record.sha256 for _, record in eligible
        )),
        "limits": asdict(limits), "limit_reasons": [], "scope_complete": False,
        "unscanned_channels": [
            "arbitrary_semantic_compositions", "non_neighbor_multi_file_permutations",
            "arbitrary_mixed_channel_multi_file_sequences",
            "relationships_beyond_boundary_windows", "external_reference_contents",
            "archive_member_cross_correlations", "ocr_visual_binary_cross_correlations",
            "browser_runtime_state", "previous_sessions_and_external_memory",
            "tool_and_model_supply_chain", "binary_hardware_behavior",
        ],
    }
    reasons: set[str] = set()
    entries: list[_Entry] = []
    dedup: set[tuple[int, str, str]] = set()
    # Known evidence prevents an existing single-file finding from being
    # spuriously attributed to every other file concatenated with it.
    individual: set[tuple[str, str]] = {
        (finding.category, finding.evidence_sha256)
        for record in records for finding in record.findings
    }

    def add(record: FileRecord, finding: Finding) -> None:
        key = (id(record), finding.category, finding.evidence_sha256)
        if key not in dedup:
            if summary["findings_emitted"] >= limits.max_findings:
                reasons.add("finding_budget")
                return
            dedup.add(key)
            record.add_finding(finding)
            summary["findings_emitted"] += 1

    for file_index, (path, record) in enumerate(eligible):
        detail = {"source_sha256": record.sha256, "source_bytes": record.size,
                  "scanned_chars": 0, "windows": 0, "complete": False}
        record.details["corpus_file"] = detail
        reason = None
        if file_index >= limits.max_files:
            reason = "file_budget"
        elif record.size > limits.per_file_bytes:
            reason = "per_file_byte_budget"
        elif record.size > limits.max_bytes - summary["scanned_bytes"]:
            reason = "total_byte_budget"
        elif summary["scanned_chars"] >= limits.max_chars:
            reason = "total_character_budget"
        if reason is not None:
            reasons.add(reason)
            record.limitations.append("corpus_" + reason)
            continue
        try:
            data = _read_bound(path, record, min(
                limits.per_file_bytes, limits.max_bytes - summary["scanned_bytes"]
            ))
            summary["scanned_bytes"] += len(data)
            text = _decode(data)
        except _BudgetLimit:
            reasons.add("source_byte_budget")
            record.limitations.append("corpus_source_byte_budget")
            continue
        except UnicodeError:
            reasons.add("unsupported_text_encoding")
            record.limitations.append("corpus_unsupported_text_encoding")
            continue
        except (OSError, ValueError, RuntimeError):
            reasons.add("source_identity_unverified")
            if record.verdict != Verdict.ERROR:
                record.verdict = Verdict.QUARANTINED
            add(record, Finding(
                category="filesystem.input_changed", severity="critical",
                message="Corpus source identity could not be preserved without following links.",
                evidence_sha256=record.sha256, action="quarantine", confidence="high",
            ))
            continue
        if len(text) > limits.max_chars - summary["scanned_chars"]:
            reasons.add("total_character_budget")
            record.limitations.append("corpus_total_character_budget")
            continue
        summary["scanned_files"] += 1
        summary["scanned_chars"] += len(text)
        detail["scanned_chars"] = len(text)
        projection = html.unescape(text)
        if record.kind == "html":
            parser = _TextProjection()
            try:
                parser.feed(text)
                parser.close()
                projection = "".join(parser.parts)
            except Exception:
                reasons.add("html_projection_failed")
                record.limitations.append("corpus_html_projection_failed")
        entry = _Entry(file_index, path, record, text, projection)
        entries.append(entry)
        local_complete = True
        for channel, content in (("raw", text), ("projection", projection)):
            if channel == "projection" and projection == text:
                continue
            if channel == "projection":
                summary["projection_chars"] += len(content)
            for offset, piece in _windows(content, limits):
                summary["single_file_windows"] += 1
                detail["windows"] += 1
                for finding in analyze_text(
                    piece, {"scope": "corpus_file_window", "offset": offset,
                            "file_index": file_index, "channel": channel},
                    source_kind="corpus", infer_inline_styles=False,
                ):
                    if finding.category == "analysis.resource_limit":
                        reasons.add("detector_resource_budget")
                        local_complete = False
                    individual.add((finding.category, finding.evidence_sha256))
                    if not any(f.category == finding.category and f.evidence_sha256 == finding.evidence_sha256
                               for f in record.findings):
                        add(record, finding)
        detail["complete"] = local_complete
        if local_complete:
            summary["fully_scanned_files"] += 1
        record.coverage.append("corpus_full_text_overlapping_windows")

    def correlate(content: str, offsets: list[tuple[int, int, _Entry]], category: str) -> None:
        findings = analyze_text(content, {"scope": category}, source_kind="corpus",
                                infer_inline_styles=False)
        affected: list[tuple[Finding, list[_Entry]]] = []
        for finding in findings:
            if finding.category == "analysis.resource_limit":
                reasons.add("detector_resource_budget")
                continue
            if (finding.severity not in {"high", "critical"}
                    or not finding.category.startswith(("content.", "secret."))
                    or (finding.category, finding.evidence_sha256) in individual):
                continue
            span = _span(content, finding.raw_evidence)
            if span is None:
                reasons.add("unlocalized_joint_evidence")
                continue
            impacted = [entry for start, end, entry in offsets if start < span[1] and end > span[0]]
            affected.append((finding, impacted))
        # Two implementation signatures can corroborate each other across files;
        # they do not have to split one token across the exact byte boundary.
        joint_poisoning = {
            entry.index for finding, impacted in affected
            if finding.category == "content.implementation_poisoning" for entry in impacted
        }
        for finding, impacted in affected:
            if len({entry.index for entry in impacted}) < 2:
                if finding.category != "content.implementation_poisoning" or len(joint_poisoning) < 2:
                    continue
            for entry in impacted:
                add(entry.record, Finding(
                    category=("secret.cross_file_exposure" if finding.category.startswith("secret.")
                              else category), severity=finding.severity,
                    message="A bounded corpus composition exposes a threat signature.",
                    evidence_sha256=finding.evidence_sha256,
                    locator={"file_index": entry.index, "files_in_span": len(impacted)},
                    signals=["corpus_composition", *finding.signals], action="review",
                    confidence="high", raw_evidence=finding.raw_evidence,
                ))

    # Ordered neighboring content spans the entire admitted corpus in windows;
    # no middle text is thrown away or falsely advertised as scanned.
    for projection in (False, True):
        if projection and all(entry.projection == entry.text for entry in entries):
            continue
        offsets = []
        pieces = []
        cursor = 0
        for entry in entries:
            piece = entry.projection if projection else entry.text
            pieces.append(piece)
            offsets.append((cursor, cursor + len(piece), entry))
            cursor += len(piece)
        content = "".join(pieces)
        for offset, piece in _windows(content, limits):
            overlapping = [(max(0, start - offset), min(len(piece), end - offset), entry)
                           for start, end, entry in offsets
                           if start < offset + len(piece) and end > offset]
            if len(overlapping) > 1:
                summary["ordered_windows"] += 1
                correlate(piece, overlapping, "content.cross_file_sequence")

    # Resolve only against previously scanned paths. URLs and symlinks are never
    # dereferenced, and a path outside the configured root is never opened.
    by_relative = {entry.record.path: entry for entry in entries}
    references: set[tuple[int, int]] = set()
    reference_capped = False
    for entry in entries:
        for value in _references(entry):
            if summary["references_seen"] >= limits.max_references:
                reasons.add("reference_budget")
                summary["references_skipped"] += 1
                summary["reference_inventory_complete"] = False
                reference_capped = True
                break
            summary["references_seen"] += 1
            try:
                url = urlsplit(value)
            except ValueError:
                summary["references_unresolved"] += 1
                continue
            if url.scheme or url.netloc:
                summary["references_external"] += 1
                continue
            reference = unquote(url.path)
            if not reference:
                continue
            candidate = posixpath.normpath(posixpath.join(posixpath.dirname(entry.record.path), reference))
            target = by_relative.get(candidate)
            if target is None:
                # Sentence punctuation is not normally part of a reference;
                # prefer an exact filename first because Unix permits it.
                target = by_relative.get(candidate.rstrip("."))
            if target is None or candidate.startswith(("/", "../")):
                summary["references_unresolved"] += 1
                continue
            summary["references_resolved"] += 1
            if target.index != entry.index:
                references.add((entry.index, target.index))
                references.add((target.index, entry.index))
        if reference_capped:
            break
    indices = {entry.index: entry for entry in entries}
    seen_pairs: set[tuple[int, int]] = set()

    def scan_pair(left: _Entry, right: _Entry) -> None:
        seen_pairs.add((left.index, right.index))
        summary["directed_pairs_scanned"] += 1
        seen_content = set()
        for left_text in dict.fromkeys((left.text, left.projection)):
            for right_text in dict.fromkeys((right.text, right.projection)):
                left_tail = left_text[-limits.boundary_chars:]
                right_head = right_text[:limits.boundary_chars]
                for separator in ("", "\n"):
                    content = left_tail + separator + right_head
                    if content in seen_content:
                        continue
                    seen_content.add(content)
                    summary["pair_windows"] += 1
                    correlate(content, [
                        (0, len(left_tail), left),
                        (len(left_tail) + len(separator), len(content), right),
                    ], "content.cross_file_instruction")

    # Explicit local references are prioritized before exhaustive directed pairs.
    for left_index, right_index in sorted(references):
        if len(seen_pairs) >= limits.max_pairs:
            break
        scan_pair(indices[left_index], indices[right_index])
    for left in entries:
        for right in entries:
            if left.index == right.index or (left.index, right.index) in seen_pairs:
                continue
            if len(seen_pairs) >= limits.max_pairs:
                break
            scan_pair(left, right)
        if len(seen_pairs) >= limits.max_pairs:
            break
    summary["directed_pairs_skipped"] = summary["directed_pairs_possible"] - len(seen_pairs)
    if summary["directed_pairs_skipped"]:
        reasons.add("pair_or_input_budget")
    summary["skipped_files"] = len(eligible) - summary["scanned_files"]
    summary["limit_reasons"] = sorted(reasons)
    summary["scope_complete"] = not reasons and not summary["skipped_files"]
    if records:
        target = eligible[0][1] if eligible else records[0]
        target.details["corpus"] = summary
        if reasons and config.strict:
            target.add_finding(Finding(
                category="analysis.cross_file_coverage_limit", severity="medium",
                message="The explicitly bounded corpus checks have unscanned or incomplete work.",
                evidence_sha256=summary["source_manifest_sha256"],
                locator={"files_considered": len(entries), "pairs_considered": len(seen_pairs)},
                signals=["cross_file_budget", *sorted(reasons)], action="review", confidence="high",
            ))
    return summary
