from __future__ import annotations

import json
import hashlib
import os
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .models import FileRecord, ScanConfig
from .coverage import assessment_summary, corpus_summary, injection_summary, threat_model


NON_GUARANTEES = [
    "No finite detector can prove that arbitrary natural-language content contains no prompt injection.",
    "OCR can miss adversarial, encrypted, steganographic, or novel visual encodings.",
    "A clean verdict means declared checks completed without a known finding; it is not a trust grant.",
    "Only verified derived artifacts may cross the LLM ingestion boundary; originals remain untrusted.",
    "Matching rendered, extracted, and OCR views does not establish complete human/model equivalence.",
    "Static file scans do not inspect live browser storage, agent memory, network/tool responses, or physical hardware behavior.",
    "Runtime fingerprints identify local bytes; they do not attest dependency authenticity or establish an operating-system sandbox.",
    "Credential detection is not a general personal-data or screenshot-privacy detector.",
]


def build_manifest(
    records: Iterable[FileRecord], config: ScanConfig, command: str,
    *, execution_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ordered = sorted(records, key=lambda record: record.path)
    verdicts = Counter(record.verdict.value for record in ordered)
    kinds = Counter(record.kind for record in ordered)
    findings = Counter(
        finding.category for record in ordered for finding in record.findings
    )
    derived_verdicts = Counter(
        artifact.verdict.value for record in ordered for artifact in record.derived
    )
    return {
        "schema": "org.llm-content-guard.manifest.v2",
        "tool": {"name": "llm-content-guard", "version": __version__},
        "runtime": {"python": platform.python_version(), "platform": sys.platform},
        "execution_identity": execution_identity or {
            "recorded": False,
            "stable_during_scan": False,
            "authenticity_attested": False,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "input_root": {
            "sha256": hashlib.sha256(
                config.root.resolve().as_posix().encode("utf-8", "surrogatepass")
            ).hexdigest()
        },
        "policy": {
            "strict": config.strict,
            "check_barcodes": config.check_barcodes,
            "ocr_mode": config.ocr_mode,
            "ocr_languages": config.ocr_languages,
            "render_dpi": config.render_dpi,
            "archive_limits": {
                "depth": config.max_archive_depth,
                "members": config.max_archive_members,
                "member_bytes": config.max_archive_member_bytes,
                "total_bytes": config.max_archive_total_bytes,
                "ratio": config.max_archive_ratio,
            },
            "corpus_limits": {
                "files": config.corpus_max_files,
                "bytes": config.corpus_max_bytes,
                "directed_pairs": config.corpus_max_pairs,
                "references": config.corpus_max_references,
            },
        },
        "threat_model": threat_model(),
        "assessment": assessment_summary(ordered),
        "injection_assessment": injection_summary(ordered),
        "corpus": corpus_summary(ordered),
        "summary": {
            "files": len(ordered),
            "bytes": sum(record.size for record in ordered),
            "verdicts": dict(sorted(verdicts.items())),
            "kinds": dict(sorted(kinds.items())),
            "finding_categories": dict(sorted(findings.items())),
            "derived_artifacts": sum(len(record.derived) for record in ordered),
            "derived_verdicts": dict(sorted(derived_verdicts.items())),
        },
        "non_guarantees": NON_GUARANTEES,
        "records": [record.to_dict() for record in ordered],
    }


def reserve_manifest(path: Path) -> tuple[int, tuple[int, int]]:
    """Reserve a new report path without ever replacing an existing file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    metadata = os.fstat(descriptor)
    return descriptor, (metadata.st_dev, metadata.st_ino)


def write_reserved_manifest(
    path: Path,
    descriptor: int,
    identity: tuple[int, int],
    manifest: dict[str, Any],
) -> None:
    current = path.lstat()
    if (current.st_dev, current.st_ino) != identity:
        raise RuntimeError("reserved manifest path identity changed")
    payload = (
        json.dumps(manifest, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    os.lseek(descriptor, 0, os.SEEK_SET)
    os.ftruncate(descriptor, 0)
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("manifest write made no progress")
        view = view[written:]
    os.fsync(descriptor)


def abandon_reserved_manifest(
    path: Path, descriptor: int, identity: tuple[int, int]
) -> None:
    try:
        os.close(descriptor)
    finally:
        try:
            current = path.lstat()
            if (current.st_dev, current.st_ino) == identity:
                path.unlink()
        except FileNotFoundError:
            pass


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    descriptor, identity = reserve_manifest(path)
    try:
        write_reserved_manifest(path, descriptor, identity, manifest)
    except Exception:
        abandon_reserved_manifest(path, descriptor, identity)
        raise
    else:
        os.close(descriptor)
