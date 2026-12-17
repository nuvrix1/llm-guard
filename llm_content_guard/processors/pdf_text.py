"""Native PDF text projection that retains the original audit's findings.

Never audit extracted text in place of its parent PDF. A clean text scan cannot
resolve source concealment. Every original finding must instead have a mapped
removal or an explicitly excluded channel before any text is published.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import math
import os
from pathlib import Path
import tempfile
from typing import Any

from ..models import (
    DerivedArtifact, FileRecord, Finding, FindingDisposition,
    ProjectionProvenance, ScanConfig, Verdict,
)
from ..util import (
    _open_regular_nofollow, _verify_source_binding, immutable_snapshot,
    sha256_regular_nofollow,
)
from . import text as text_processor
from . import pdf as pdf_processor


# These channels are never read into the native page-text projection. Do not
# broaden this list to unknown findings, optional layers, or view discrepancies.
_EXCLUDED_SOURCES = {
    "pdf_metadata", "pdf_xmp", "pdf_outline", "pdf_link",
    "pdf_annotation", "pdf_form", "pdf_accessibility",
}
_EXCLUDED_CATEGORIES = {
    "pdf_attachment": "attachments",
    "pdf_action_dictionary": "active_objects",
    "pdf_active_content": "active_objects",
    "pdf_active_media": "active_objects",
    "pdf_catalog_open_action": "active_objects",
    "pdf_external_action": "link_actions",
    "pdf_unsafe_link": "link_actions",
    "pdf_incremental_updates": "prior_revision_bytes",
    "pdf_visual_coverage_gap": "image_pixels",
    "visual.barcode_decode_failure": "image_pixels",
    "pdf_outline_unresolved": "outlines",
    "pdf_accessibility_unresolved": "accessibility_objects",
}
_MAX_TEXT_CHARS = 8_000_000
_MAX_NATIVE_LINES = 250_000
_MARKER = "[UNTRUSTED SOURCE PDF TEXT REMOVED]"


def _segments(finding: Finding) -> list[dict[str, Any]]:
    """Validate every supplied segment; never silently drop malformed parts."""
    locator = finding.locator
    if "segments" in locator:
        segments = locator["segments"]
        if not isinstance(segments, list) or not segments or not all(isinstance(s, dict) for s in segments):
            raise ValueError("source finding has invalid segments")
        return segments
    if "redaction_bboxes" in locator:
        boxes = locator["redaction_bboxes"]
        if not isinstance(boxes, list) or not boxes:
            raise ValueError("source finding has invalid boxes")
        return [dict(locator, bbox=box) for box in boxes]
    box = locator.get("bbox", finding.redaction_bbox)
    if box is None:
        raise ValueError("source finding cannot be mapped to native PDF text")
    return [dict(locator, bbox=box)]


def _native_box(segment: dict[str, Any], finding: Finding, document: Any) -> tuple[int, Any]:
    import fitz

    page_number = segment.get("page", finding.locator.get("page"))
    if isinstance(page_number, bool) or not isinstance(page_number, int) or not 1 <= page_number <= len(document):
        raise ValueError("source finding page is outside the original PDF")
    box = segment.get("bbox")
    if not isinstance(box, (list, tuple)) or len(box) != 4:
        raise ValueError("source finding lacks valid geometry")
    if any(isinstance(v, bool) or not isinstance(v, (float, int)) or not math.isfinite(v) for v in box):
        raise ValueError("source finding has nonfinite geometry")
    if box[0] >= box[2] or box[1] >= box[3]:
        raise ValueError("source finding has empty or reversed geometry")
    rectangle = fitz.Rect(box)
    space = segment.get("bbox_space", finding.locator.get("bbox_space", "page"))
    if space == "display":
        rectangle = rectangle * document[page_number - 1].derotation_matrix
    elif space != "page":
        raise ValueError("source finding uses an unknown coordinate space")
    return page_number, rectangle


def _project(document: Any, record: FileRecord) -> tuple[str, ProjectionProvenance, int, list[dict[str, Any]]]:
    import fitz

    lines: dict[int, list[tuple[Any, str]]] = {}
    characters = 0
    line_count = 0
    normalized_glyphs: list[dict[str, Any]] = []
    for page_number, page in enumerate(document, 1):
        values = []
        # TEXTFLAGS_TEXT excludes image bytes; text boxes remain in native,
        # unrotated coordinates even when the page has a rotation.
        raw = page.get_text("dict", flags=fitz.TEXTFLAGS_TEXT, sort=True)
        # Reuse the original-format audit's exact single-glyph trace checks.
        # Unsupported, separately drawn, or hidden selectors stay in the raw
        # text and cannot gain a control-stripping fallback at this boundary.
        pdf_processor._prepare_typographic_spans(raw, pdf_processor._trace_records(page))
        for block in raw.get("blocks", []):
            for line in block.get("lines", []):
                spans = line.get("spans", [])
                value = "".join(span.get("_detector_text", span.get("text", "")) for span in spans)
                if not value.strip():
                    continue
                rectangle = fitz.Rect(line["bbox"])
                if not all(math.isfinite(v) for v in rectangle) or rectangle.is_empty:
                    raise ValueError("native text geometry cannot be reconciled")
                characters += len(value)
                line_count += 1
                if characters > _MAX_TEXT_CHARS or line_count > _MAX_NATIVE_LINES:
                    raise ValueError("native text projection exceeds its resource budget")
                values.append((rectangle, value))
                for span_number, span in enumerate(spans, 1):
                    if not span.get("_typographic_variation_sequence"):
                        continue
                    original = span["text"]
                    normalized = span["_detector_text"]
                    normalized_glyphs.append({
                        "page": page_number, "native_line": len(values), "native_span": span_number,
                        "bbox": list(span["bbox"]), "bbox_space": "page",
                        "source_codepoints": [f"U+{ord(char):04X}" for char in original],
                        "source_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
                        "projected_codepoints": [f"U+{ord(char):04X}" for char in normalized],
                        "projected_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
                        "verification": "visible_single_glyph_tounicode_expansion",
                    })
        lines[page_number] = values
    if not line_count:
        raise ValueError("PDF has no native text to project")

    removed: set[tuple[int, int]] = set()
    dispositions = []
    for index, finding in enumerate(record.findings):
        source = finding.locator.get("source")
        if finding.category.startswith(("analysis.", "integrity.", "filesystem.")):
            raise ValueError("unresolved source analysis or identity finding")
        if source in _EXCLUDED_SOURCES:
            dispositions.append(FindingDisposition(index, finding.evidence_sha256, "not_carried", source))
            continue
        if finding.locator.get("field") in {"filename", "parent_directory"}:
            dispositions.append(FindingDisposition(index, finding.evidence_sha256, "not_carried", "source_path"))
            continue
        excluded = _EXCLUDED_CATEGORIES.get(finding.category)
        if excluded is not None:
            dispositions.append(FindingDisposition(index, finding.evidence_sha256, "not_carried", excluded))
            continue
        if finding.category == "pdf_optional_content":
            raise ValueError("optional PDF layers lack native-text visibility reconciliation")
        if source not in {None, "pdf_text", "ocr", "pdf_view_comparison"}:
            raise ValueError("source finding has an unsupported channel")
        covered = set()
        for segment in _segments(finding):
            page_number, rectangle = _native_box(segment, finding, document)
            hits = {
                (page_number, line_number)
                for line_number, (native_box, _value) in enumerate(lines[page_number], 1)
                if not (native_box & rectangle).is_empty
            }
            if not hits:
                raise ValueError("a source finding segment has no mapped native text")
            covered.update(hits)
        removed.update(covered)
        dispositions.append(FindingDisposition(
            index, finding.evidence_sha256, "removed", "native_text", sorted(covered),
        ))

    provenance = ProjectionProvenance(record.sha256, len(record.findings), dispositions)
    provenance.to_dict()  # Fail before writing if any inherited finding is missing.
    for glyph in normalized_glyphs:
        glyph["disposition"] = (
            "source_line_removed" if (glyph["page"], glyph["native_line"]) in removed else "normalized"
        )
    pieces = []
    for page_number, values in lines.items():
        pieces.append(f"[PDF PAGE {page_number} OF {len(document)}]")
        for line_number, (_box, value) in enumerate(values, 1):
            pieces.append(_MARKER if (page_number, line_number) in removed else value)
        pieces.append("")
    return "\n".join(pieces), provenance, len(removed), normalized_glyphs


def sanitize_pdf_text(
    path: str | Path, out: str | Path, config: ScanConfig,
    record: FileRecord | None = None,
) -> DerivedArtifact:
    """Project the original PDF, preserving and reconciling its audit findings."""
    import fitz
    from ..routing import audit_file

    source, destination = Path(path), Path(out)
    if source.resolve() == destination.resolve():
        raise ValueError("PDF text output must not overwrite the original")
    if not config.strict:
        raise ValueError("source-aware PDF text projection requires strict mode")
    audit = record if record is not None else audit_file(source, config)
    if audit.error or audit.verdict in {Verdict.ERROR, Verdict.QUARANTINED}:
        raise ValueError("blocked source PDF cannot receive a text fallback")
    if audit.kind != "pdf" or audit.path != config.relative(source):
        raise ValueError("source PDF audit does not match this input")
    descriptor = _open_regular_nofollow(source)
    try:
        identity = os.fstat(descriptor)
        if identity.st_size > config.max_file_bytes:
            raise ValueError("source PDF exceeds its resource budget")

        def verify_original() -> None:
            _verify_source_binding(source, descriptor, identity)
            if sha256_regular_nofollow(source) != (audit.sha256, audit.size):
                raise ValueError("source PDF changed after its audit")

        verify_original()
        with immutable_snapshot(source) as (snapshot, sha256, size):
            if (sha256, size) != (audit.sha256, audit.size):
                raise ValueError("source PDF snapshot does not match its audit")
            with fitz.open(snapshot) as document:
                if not document.is_pdf or document.needs_pass or not 0 < len(document) <= 5000:
                    raise ValueError("source PDF cannot be completely projected")
                projected, provenance, removed_count, normalized_glyphs = _project(document, audit)
                pages = len(document)
            with tempfile.TemporaryDirectory(prefix="llm-pdf-text-") as temporary:
                staging = Path(temporary) / "projection.txt"
                candidate = Path(temporary) / "verified.txt"
                staging.write_text(projected, encoding="utf-8")
                stage_config = replace(config, root=staging.parent)
                stage_record = text_processor.audit_text(staging, stage_config)
                artifact = text_processor.sanitize_text(staging, candidate, stage_config, stage_record)
                if artifact.verdict != Verdict.SANITIZED:
                    raise ValueError("derived text failed its independent verification")
                data = candidate.read_bytes()
                if hashlib.sha256(data).hexdigest() != artifact.sha256 or len(data) != artifact.size:
                    raise ValueError("verified text candidate changed before publication")
                encoded = text_processor._atomic_write_text(
                    destination, data.decode("utf-8", errors="strict"),
                    before_publish=verify_original,
                )
        audit.details["pdf_text_projection"] = {
            "source_sha256": audit.sha256,
            "source_finding_count": len(audit.findings),
            "source_findings_accounted": len(provenance.findings),
            "removed_line_count": removed_count,
            "pages": pages,
            "scope": "pdf_native_text_only",
            "typographic_glyph_normalizations": normalized_glyphs,
        }
        audit.coverage.append("pdf_native_text_source_findings_reconciled")
        audit.limitations.append("pdf_native_text_projection_omits_images_and_non_text_surfaces")
        return DerivedArtifact(
            path=destination.name, sha256=hashlib.sha256(encoded).hexdigest(), size=len(encoded),
            media_type="text/plain; charset=utf-8", purpose="source_aware_pdf_text_projection",
            verification=[
                *artifact.verification,
                "original_pdf_identity_rebound_before_publish",
                "original_findings_retained_and_completely_reconciled",
                "native_line_geometry_applied_before_text_sanitization",
                "native_text_only_images_and_other_pdf_surfaces_omitted",
            ],
            source_provenance=provenance,
        )
    finally:
        os.close(descriptor)
