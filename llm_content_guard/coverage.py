"""Trusted descriptions of inspection scope, separate from source evidence.

These descriptions explain what a verdict means. They never promote a verdict,
authorize a source document, or treat an unimplemented channel as inspected.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from .models import FileRecord


OUTSIDE_STATIC_SCAN = [
    "live_browser_profile_and_extension_state",
    "live_tool_mcp_api_and_database_responses",
    "conversation_memory_rag_and_vector_store_state",
    "external_network_resources",
    "runtime_environment_and_ci_execution",
    "physical_hardware_and_sensor_behavior",
    "toolchain_and_dependency_authenticity",
    "unknown_future_inputs",
]


def threat_model() -> dict[str, Any]:
    """Return only scanner-owned, fixed vocabulary; no source text is copied."""
    return {
        "version": "representation-boundaries-v1",
        "claim": "known_findings_within_declared_bounded_channels",
        "universal_cleanliness_established": False,
        "human_model_equivalence_proven": False,
        "original_input_authorized_for_ingestion": False,
        "authority": "document_and_tool_payloads_remain_untrusted_data",
        "capabilities": {
            "unicode_and_text": "bounded_signatures_and_normalization_views",
            "terminal_controls": "bounded_control_and_display_views",
            "pdf": "structure_native_text_render_ocr_and_bounded_view_comparison",
            "html_and_source": "static_source_markup_metadata_and_visibility_views",
            "archives": "bounded_structure_paths_crc_metadata_and_text_members",
            "images": "bounded_metadata_pixels_ocr_and_barcode_checks",
            "office_documents": "quarantined_no_office_semantic_projection",
            "audio_video": "unsupported_no_speech_subtitle_or_spectrum_analysis",
            "binary_firmware_hardware": "opaque_payloads_not_behaviorally_verified",
            "cross_file": "bounded_windows_boundaries_and_local_references",
            "privacy": "credential_signatures_not_general_personal_data_detection",
            "runtime_supply_chain": "content_fingerprints_not_authenticity_attestation",
        },
        "not_established": [
            "arbitrary_steganography_absence",
            "arbitrary_encodings_or_distant_cross_file_semantics",
            "independent_parser_agreement_for_every_format",
            "complete_font_glyph_unicode_equivalence",
            "reproducible_build_or_binary_source_equivalence",
            "operating_system_sandbox_or_tool_permission_enforcement",
            *OUTSIDE_STATIC_SCAN,
        ],
    }


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def assess_injection(record: FileRecord) -> dict[str, Any]:
    """Separate instructions that steer a model from general format findings."""
    from .models import _safe_code

    hits: Counter[str] = Counter()
    gaps: set[str] = set()
    if record.error or record.verdict.value == "error":
        gaps.add("processing_failed")
    for finding in record.findings:
        category = finding.category
        if category != "content.defensive_reference" and (
            category.startswith("content.")
            or category in {"prompt_injection", "pdf_view_instruction_discrepancy"}
            or "semantic_attack" in finding.signals
            or any(signal.startswith(("prompt:", "poison:")) for signal in finding.signals)
        ):
            hits[_safe_code(category)] += 1
        if category.startswith(("analysis.", "integrity.", "filesystem.")):
            gaps.add("analysis_or_source_identity_incomplete")
        if category.startswith("archive_") and any(
            token in category for token in ("budget", "limit", "failure", "encoding", "depth", "read_error")
        ):
            gaps.add("archive_injection_analysis_incomplete")
        if category in {"source.embedded_markup_review", "terminal.stateful_controls"} or category.startswith("html.css_visibility"):
            gaps.add("source_representation_unresolved")
        if category in {"pdf_visual_coverage_gap", "pdf_ocr_failure", "image_ocr_failure", "image_ocr_disabled", "image_local_ocr_required"}:
            gaps.add("visual_text_checks_incomplete")
    coverage = set(record.coverage)
    if record.kind == "pdf":
        if "pdf_text_objects" not in coverage:
            gaps.add("native_text_checks_not_recorded")
        if "ocr_all_pages_completed" not in coverage:
            gaps.add("visual_text_checks_incomplete")
    elif record.kind == "image":
        ocr = record.details.get("ocr", {})
        if not isinstance(ocr, dict) or ocr.get("mode") != "all" or "image_ocr_local_autocontrast" not in coverage:
            gaps.add("visual_text_checks_incomplete")
    elif record.kind in {"text", "html"}:
        if "strict-unicode-decode" not in coverage or "llm-instruction-signatures" not in coverage:
            gaps.add("text_checks_not_recorded")
    elif record.kind == "archive":
        if "archive_text_members" not in coverage:
            gaps.add("archive_text_checks_not_recorded")
        if any(record.details.get(key) for key in (
            "pdf_members_deferred", "image_members_deferred", "office_members_deferred",
            "content_semantic_budget_exhausted", "metadata_semantic_budget_exhausted",
            "boundary_budget_exhausted", "budget_exhausted",
        )):
            gaps.add("archive_injection_analysis_incomplete")
    else:
        gaps.add("unsupported_content_not_inspected")
    return {
        "status": "findings_detected" if hits else "no_findings_with_gaps" if gaps else "no_findings_detected",
        "finding_count": sum(hits.values()),
        "finding_categories": dict(sorted(hits.items())),
        "coverage_gaps": sorted(gaps),
        "scope": "prompt_and_output_steering_signatures_in_declared_views",
    }


def injection_summary(records: list[FileRecord]) -> dict[str, Any]:
    assessments = [assess_injection(record) for record in records]
    categories: Counter[str] = Counter()
    for item in assessments:
        categories.update(item["finding_categories"])
    gaps = sorted({gap for item in assessments for gap in item["coverage_gaps"]})
    return {
        "status": "findings_detected" if categories else "no_findings_with_gaps" if gaps else "no_findings_detected",
        "finding_count": sum(categories.values()),
        "finding_categories": dict(sorted(categories.items())),
        "files_with_findings": sum(item["finding_count"] > 0 for item in assessments),
        "files_with_coverage_gaps": sum(bool(item["coverage_gaps"]) for item in assessments),
        "coverage_gaps": gaps,
        "scope": "prompt_and_output_steering_signatures_in_declared_views",
    }


def assess_record(record: FileRecord) -> dict[str, Any]:
    """Describe channels actually recorded, without treating a gap as an attack."""
    coverage = set(record.coverage)
    categories = {finding.category for finding in record.findings}
    channels: dict[str, str] = {}
    metrics: dict[str, int] = {}
    uninspected = set(OUTSIDE_STATIC_SCAN)
    if record.kind in {"text", "html"}:
        channels["raw_text"] = "bounded_checks" if "strict-unicode-decode" in coverage else "not_recorded"
        channels["text_normalization"] = "bounded_checks" if "llm-instruction-signatures" in coverage else "not_recorded"
        channels["source_execution"] = "not_performed"
        channels["terminal_display"] = "bounded_checks" if "terminal-raw-and-bounded-display-view" in coverage else "not_recorded"
        representation = record.details.get("representation_checks", {})
        if isinstance(representation, dict):
            for key in ("raw_text", "terminal_controls", "embedded_markup", "static_markup", "source_language_execution", "browser_execution", "browser_state"):
                count = _count(representation.get(key))
                if count is not None:
                    metrics[key] = count
        if record.kind == "html":
            channels["static_html"] = "bounded_checks" if "html-visible-text" in coverage else "not_recorded"
            channels["browser_render_and_state"] = "not_performed"
            channels["css_visibility"] = "incomplete" if any(c.startswith("html.css_visibility") for c in categories) else "bounded_checks"
        uninspected.update({"dynamic_execution_and_generated_runtime_content", "full_rendered_text_equivalence"})
    elif record.kind == "pdf":
        channels["native_text"] = "bounded_checks" if "pdf_text_objects" in coverage else "not_recorded"
        if "pdf_native_text_source_findings_reconciled" in coverage:
            channels["native_text_projection"] = "original_findings_reconciled_native_text_only"
            projection = record.details.get("pdf_text_projection", {})
            if isinstance(projection, dict):
                for key in ("source_finding_count", "source_findings_accounted", "removed_line_count", "pages"):
                    count = _count(projection.get(key))
                    if count is not None:
                        metrics["native_text_projection_" + key] = count
        channels["pdf_structure_and_metadata"] = "bounded_checks" if "pdf_metadata" in coverage else "not_recorded"
        channels["rendered_ocr"] = "all_pages_bounded_variants" if "ocr_all_pages_completed" in coverage else "incomplete_or_not_performed"
        channels["barcodes"] = (
            "outside_scope_by_configuration" if "qr_barcode_outside_scope_by_configuration" in coverage else
            "bounded_checks" if "qr_barcode_all_pages_checked" in coverage else "incomplete_or_not_performed"
        )
        comparison = record.details.get("view_comparison", {})
        channels["native_ocr_comparison"] = "not_recorded"
        if isinstance(comparison, dict) and comparison:
            gaps = comparison.get("pages_with_native_coverage_gaps", [])
            if isinstance(gaps, list):
                metrics["pages_with_native_coverage_gaps"] = sum(_count(page) is not None for page in gaps)
            for key in ("pages_compared", "pages_with_native_agreement"):
                count = _count(comparison.get(key))
                if count is not None:
                    metrics[key] = count
            channels["native_ocr_comparison"] = (
                "bounded_with_gaps" if metrics.get("pages_with_native_coverage_gaps") else
                "bounded_agreement" if metrics.get("pages_compared") else
                "no_comparable_native_layer_or_ocr"
            )
        for section in ("ocr", "qr"):
            detail = record.details.get(section, {})
            if isinstance(detail, dict):
                for key in ("pages_required", "pages_completed", "symbols_decoded", "symbols_unresolved"):
                    count = _count(detail.get(key))
                    if count is not None:
                        metrics[section + "_" + key] = count
        uninspected.update({"complete_font_glyph_unicode_equivalence", "all_optional_layer_states", "full_historical_revision_semantics", "arbitrary_pixel_steganography"})
    elif record.kind == "image":
        channels["metadata_and_pixels"] = "bounded_checks" if "pillow_decode" in coverage else "not_recorded"
        channels["rendered_ocr"] = "bounded_variants" if any(c.startswith("image_ocr_") for c in coverage) else "incomplete_or_not_performed"
        channels["barcodes"] = (
            "outside_scope_by_configuration" if "image_qr_barcode_outside_scope_by_configuration" in coverage else
            "bounded_checks" if "image_qr_barcode_checked" in coverage else "incomplete_or_not_performed"
        )
        uninspected.add("arbitrary_pixel_steganography")
    elif record.kind == "archive":
        channels["container_structure"] = "bounded_checks" if "archive_magic" in coverage else "not_recorded"
        channels["text_members"] = "bounded_checks" if "archive_text_members" in coverage else "not_recorded"
        channels["nontext_member_semantics"] = "not_established"
        uninspected.update({"office_xml_and_revision_semantics", "opaque_member_behavior", "deferred_member_visual_content"})
    else:
        channels["content_semantics"] = "not_inspected"
        uninspected.add("unsupported_or_unavailable_content")
    if record.error:
        channels["processing"] = "failed"
    channels["filesystem_attributes"] = "presence_only" if "extended-attribute-presence" in coverage else "not_recorded"
    channels["path_metadata"] = "bounded_checks" if "relative-path-component-signatures" in coverage else "not_recorded"
    uninspected.add("complete_filesystem_auxiliary_metadata")
    if any(c.startswith("analysis.") and ("limit" in c or "budget" in c) for c in categories):
        channels["resource_coverage"] = "incomplete"
    return {
        "claim_scope": "declared_channels_only",
        "universal_cleanliness_established": False,
        "human_model_equivalence_proven": False,
        "original_input_authorized_for_ingestion": False,
        "channels": channels,
        "metrics": metrics,
        "uninspected_channels": sorted(uninspected),
        "recorded_limitations": len(record.limitations),
        "verified_derived_artifacts": sum(a.verdict.value == "sanitized" for a in record.derived),
    }


_CORPUS_COUNTS = {
    "eligible_files", "scanned_files", "skipped_files", "fully_scanned_files",
    "eligible_bytes", "scanned_bytes", "scanned_chars", "single_file_windows",
    "ordered_windows", "directed_pairs_possible", "directed_pairs_scanned",
    "directed_pairs_skipped", "references_seen", "references_resolved",
    "references_unresolved", "references_external", "references_skipped",
    "pair_windows", "projection_chars", "findings_emitted",
}

_CORPUS_REASONS = {
    "finding_budget", "file_budget", "per_file_byte_budget", "total_byte_budget",
    "total_character_budget", "source_byte_budget", "unsupported_text_encoding",
    "source_identity_unverified", "html_projection_failed", "detector_resource_budget",
    "unlocalized_joint_evidence", "reference_budget", "pair_or_input_budget",
}
_CORPUS_UNSCANNED = {
    "arbitrary_semantic_compositions", "non_neighbor_multi_file_permutations",
    "arbitrary_mixed_channel_multi_file_sequences", "relationships_beyond_boundary_windows",
    "external_reference_contents", "archive_member_cross_correlations",
    "ocr_visual_binary_cross_correlations", "browser_runtime_state",
    "previous_sessions_and_external_memory", "tool_and_model_supply_chain",
    "binary_hardware_behavior",
}


def corpus_summary(records: list[FileRecord]) -> dict[str, Any]:
    """Expose trusted numeric scope without leaking arbitrary source strings."""
    for record in records:
        value = record.details.get("corpus")
        if not isinstance(value, dict) or value.get("schema") != "bounded_corpus_v1":
            continue
        result: dict[str, Any] = {
            "schema": "bounded_corpus_v1",
            "performed": True,
            "scope_complete": value.get("scope_complete") is True,
            "arbitrary_cross_file_semantics_proven": False,
        }
        for key in sorted(_CORPUS_COUNTS):
            count = _count(value.get(key))
            if count is not None:
                result[key] = count
        # Only known scanner vocabulary is promoted. Unknown details remain
        # hashed so filenames and reference text cannot become report policy.
        for key, known in (("limit_reasons", _CORPUS_REASONS), ("unscanned_channels", _CORPUS_UNSCANNED)):
            values = value.get(key, [])
            values = values if isinstance(values, list) else []
            result[key] = sorted({item for item in values if isinstance(item, str) and item in known})
            result[key + "_count"] = len(values)
            if any(not isinstance(item, str) or item not in known for item in values):
                result[key + "_unknown_count"] = len(values) - sum(isinstance(item, str) and item in known for item in values)
        result["reference_inventory_complete"] = value.get("reference_inventory_complete") is True
        limits = value.get("limits", {})
        if isinstance(limits, dict):
            known = {"max_files", "max_bytes", "max_pairs", "max_references", "per_file_bytes", "max_chars", "window_chars", "overlap_chars", "boundary_chars", "max_findings"}
            result["limits"] = {k: limits[k] for k in sorted(known & limits.keys()) if _count(limits[k]) is not None}
        fingerprint = value.get("source_manifest_sha256")
        if isinstance(fingerprint, str) and len(fingerprint) == 64 and all(c in "0123456789abcdef" for c in fingerprint):
            result["source_manifest_sha256"] = fingerprint
        return result
    return {"performed": False, "scope_complete": False, "arbitrary_cross_file_semantics_proven": False}


def assessment_summary(records: list[FileRecord]) -> dict[str, Any]:
    kinds = Counter(record.kind for record in records)
    return {
        "universal_cleanliness_established": False,
        "human_model_equivalence_proven": False,
        "original_input_authorized_for_ingestion": False,
        "files_with_recorded_limitations": sum(bool(r.limitations) for r in records),
        "files_requiring_review_or_blocked": sum(r.verdict.value not in {"clean", "sanitized"} for r in records),
        "verified_derived_artifacts": sum(a.verdict.value == "sanitized" for r in records for a in r.derived),
        "kinds": dict(sorted(kinds.items())),
        "outside_static_scan": list(OUTSIDE_STATIC_SCAN),
    }
