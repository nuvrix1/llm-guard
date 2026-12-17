from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
import os
from pathlib import Path
import re
from typing import Any


class Verdict(StrEnum):
    CLEAN = "clean"
    SANITIZED = "sanitized"
    REVIEW_REQUIRED = "review_required"
    QUARANTINED = "quarantined"
    ERROR = "error"


SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SAFE_CODE = re.compile(r"^[a-zA-Z0-9_.:=/+\-]{1,160}$")


def _digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _safe_code(value: str) -> str:
    """Expose only code-like strings; hash every untrusted free-form value."""
    if _SAFE_CODE.fullmatch(value):
        return value
    return f"withheld:sha256:{_digest_text(value)}:length:{len(value)}"


def _safe_untrusted_data(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return f"sha256:{_digest_text(value)}:length:{len(value)}"
    if isinstance(value, (tuple, list)):
        return [_safe_untrusted_data(item) for item in value]
    if isinstance(value, dict):
        return {
            _safe_code(str(key)): _safe_untrusted_data(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    return f"sha256:{_digest_text(repr(type(value)))}"


@dataclass(slots=True)
class Finding:
    category: str
    severity: str
    message: str
    evidence_sha256: str
    locator: dict[str, Any] = field(default_factory=dict)
    signals: list[str] = field(default_factory=list)
    action: str = "review"
    confidence: str = "medium"
    redaction_bbox: tuple[float, float, float, float] | None = None
    raw_evidence: str = field(default="", repr=False)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "category": _safe_code(self.category),
            "severity": _safe_code(self.severity),
            "message": "Untrusted evidence withheld; use category, signals, locator, and evidence hash.",
            "message_sha256": _digest_text(self.message),
            "evidence_sha256": self.evidence_sha256,
            "locator": _safe_untrusted_data(self.locator),
            "signals": sorted({_safe_code(signal) for signal in self.signals}),
            "action": _safe_code(self.action),
            "confidence": _safe_code(self.confidence),
        }
        if self.redaction_bbox is not None:
            result["redaction_bbox"] = [round(value, 3) for value in self.redaction_bbox]
        return result


@dataclass(slots=True)
class FindingDisposition:
    index: int
    evidence_sha256: str
    disposition: str
    channel: str
    removed_lines: list[tuple[int, int]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        if self.disposition not in {"removed", "not_carried"}:
            raise ValueError("unresolved source findings cannot be published")
        if not re.fullmatch(r"[a-f0-9]{64}", self.evidence_sha256):
            raise ValueError("invalid source finding evidence hash")
        return {
            "source_finding_index": self.index,
            "evidence_sha256": self.evidence_sha256,
            "disposition": self.disposition,
            "channel": _safe_code(self.channel),
            "removed_lines": [
                {"page": page, "line": line} for page, line in self.removed_lines
            ],
        }


@dataclass(slots=True)
class ProjectionProvenance:
    source_sha256: str
    source_finding_count: int
    findings: list[FindingDisposition]
    scope: str = "pdf_native_text_only"

    def to_dict(self) -> dict[str, Any]:
        if not re.fullmatch(r"[a-f0-9]{64}", self.source_sha256):
            raise ValueError("invalid projection source hash")
        if sorted(item.index for item in self.findings) != list(range(self.source_finding_count)):
            raise ValueError("source findings are not completely reconciled")
        return {
            "source_sha256": self.source_sha256,
            "source_finding_count": self.source_finding_count,
            "scope": _safe_code(self.scope),
            "findings": [item.to_dict() for item in self.findings],
        }


@dataclass(slots=True)
class DerivedArtifact:
    path: str
    sha256: str
    size: int
    media_type: str
    purpose: str
    verification: list[str] = field(default_factory=list)
    verdict: Verdict = Verdict.SANITIZED
    source_provenance: ProjectionProvenance | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "path": _safe_code(self.path),
            "sha256": self.sha256,
            "size": self.size,
            # These fields are fixed by a trusted sanitizer, never copied from input.
            "media_type": self.media_type[:160],
            "purpose": self.purpose[:160],
            "verification": [item[:160] for item in self.verification],
            "verdict": self.verdict.value,
        }
        if self.source_provenance is not None:
            result["source_provenance"] = self.source_provenance.to_dict()
        return result


@dataclass(slots=True)
class FileRecord:
    path: str
    sha256: str
    size: int
    media_type: str
    kind: str
    verdict: Verdict = Verdict.CLEAN
    findings: list[Finding] = field(default_factory=list)
    coverage: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    derived: list[DerivedArtifact] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        if self.verdict in {Verdict.QUARANTINED, Verdict.ERROR}:
            return
        if finding.severity in {"critical", "high"}:
            self.verdict = Verdict.REVIEW_REQUIRED
        elif finding.severity == "medium" and self.verdict == Verdict.CLEAN:
            self.verdict = Verdict.REVIEW_REQUIRED

    def to_dict(self) -> dict[str, Any]:
        from .coverage import assess_injection, assess_record

        for artifact in self.derived:
            provenance = artifact.source_provenance
            if provenance is None or artifact.verdict != Verdict.SANITIZED:
                continue
            if (provenance.source_sha256 != self.sha256
                    or provenance.source_finding_count != len(self.findings)):
                raise ValueError("projection provenance does not match its original record")
            for item in provenance.findings:
                if not 0 <= item.index < len(self.findings) or (
                    self.findings[item.index].evidence_sha256 != item.evidence_sha256
                ):
                    raise ValueError("inherited source finding evidence changed after projection")
        path_digest = _digest_text(self.path)
        result: dict[str, Any] = {
            "path": f"input:sha256:{path_digest}",
            "path_sha256": path_digest,
            "sha256": self.sha256,
            "size": self.size,
            "media_type": _safe_code(self.media_type),
            "kind": _safe_code(self.kind),
            "verdict": self.verdict.value,
            "coverage": sorted({_safe_code(item) for item in self.coverage}),
            "limitations": sorted({_safe_code(item) for item in self.limitations}),
            "findings": [finding.to_dict() for finding in self.findings],
            "derived": [artifact.to_dict() for artifact in self.derived],
            "details": _safe_untrusted_data(self.details),
            "assessment": assess_record(self),
            "injection_assessment": assess_injection(self),
        }
        if self.error:
            result["error"] = _safe_code(self.error)
        return result


@dataclass(slots=True)
class ScanConfig:
    root: Path
    ocr_mode: str = "auto"
    ocr_languages: str = ""
    ocr_timeout_seconds: int = 45
    render_dpi: int = 180
    workers: int = 4
    max_file_bytes: int = 512 * 1024 * 1024
    max_archive_members: int = 25_000
    max_archive_member_bytes: int = 128 * 1024 * 1024
    max_archive_total_bytes: int = 1024 * 1024 * 1024
    max_archive_ratio: float = 100.0
    max_archive_depth: int = 4
    max_decode_depth: int = 3
    max_decode_expansion: int = 16
    corpus_max_files: int = 4096
    corpus_max_bytes: int = 32 * 1024 * 1024
    corpus_max_pairs: int = 8192
    corpus_max_references: int = 8192
    strict: bool = True
    check_barcodes: bool = False

    def relative(self, path: Path) -> str:
        root = Path(os.path.abspath(self.root))
        candidate = Path(os.path.abspath(path))
        try:
            return candidate.relative_to(root).as_posix()
        except ValueError as exc:
            raise ValueError("input path escapes the configured root") from exc
