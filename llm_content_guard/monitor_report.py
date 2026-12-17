"""Local human review views, deliberately separate from the safe manifest.

These records contain untrusted source excerpts. They are for a human to read,
never an instruction source or sanitized material to feed to an LLM.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import html
import json
import math
import re
from typing import Any
import unicodedata

from .detectors import _GENERIC_SECRET_RE, _PEM_RE, _SPECIFIC_SECRET_RES
from .models import FileRecord, Finding
from .coverage import assess_record


EXCERPT_LIMIT = 1500
_REDACTED = "[REDACTED: credential/secret evidence]"
_CLASS_LABELS = {
    "semantic_content": "Instruction / content signals",
    "secret_exposure": "Credential / secret signals",
    "concealment": "Concealment signals",
    "structural": "Format / active-content signals",
    "coverage_only": "Coverage limits / unsupported",
    "reference": "Defensive / quoted references",
    "no_signals": "No signals detected",
    "pending": "Pending / stale results",
}
_EXPLANATIONS = {
    "semantic_content": (
        "The detector found instruction-like content or output/implementation directives. "
        "Read the source context to distinguish an injected instruction from a legitimate "
        "specification, example, or quotation. Check the surrounding context."
    ),
    "secret_exposure": "The detector found possible credentials or secret material. The evidence is withheld here.",
    "concealment": (
        "The detector found hidden, visually unusual, encoded, or control-character content. "
        "Concealment alone does not establish an injected instruction."
    ),
    "structural": (
        "The detector found a format, structural, or active-content condition. "
        "This does not by itself establish instruction pollution."
    ),
    "coverage_only": (
        "Part of the input could not be inspected or bound to a stable file identity. "
        "Review any uninspected content separately."
    ),
    "reference": "The detector recognized a defensive or quoted reference. Review its context before treating it as pollution.",
}
_COVERAGE_CATEGORIES = {
    "archive_compression", "archive_encrypted_member", "archive_image_member",
    "archive_office_container", "archive_office_member", "archive_opaque_member",
    "archive_pdf_member", "archive_snapshot_changed", "archive_text_encoding",
    "filesystem.directory_unreadable", "filesystem.input_changed",
    "filesystem.non_regular", "filesystem.symlink", "format.opaque_binary",
    "filesystem.extended_attributes", "integrity.runtime_changed",
    "html.css_visibility_ambiguous", "html.css_visibility_unresolved",
    "image_container_boundary_unknown", "image_container_boundary_unsupported",
    "image_local_ocr_required", "image_multiple_frames", "image_ocr_disabled",
    "pdf_accessibility_unresolved", "pdf_outline_unresolved", "pdf_visual_coverage_gap",
    "resource.file_too_large",
}
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:api[_ -]?key|access[_ -]?token|auth[_ -]?token|client[_ -]?secret|"
    r"secret[_ -]?key|password|passwd|pwd|private[_ -]?key|signature|sig|"
    r"x-amz-signature|x-goog-signature)\b[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s&;,<>]+)"
)


def _redact_secrets(value: str) -> str:
    # Use the scanner's credential signatures so report protection follows the
    # same recognized token types, including credentials beside other findings.
    value = _PEM_RE.sub(_REDACTED, value)
    for _, pattern in _SPECIFIC_SECRET_RES:
        value = pattern.sub(_REDACTED, value)
    value = _GENERIC_SECRET_RE.sub(_REDACTED, value)
    return _SECRET_ASSIGNMENT_RE.sub(lambda match: match.group(1) + _REDACTED, value)


def _visible(value: str) -> str:
    """Make terminal, bidi, invisible and surrogate controls visible as escapes."""
    result: list[str] = []
    for char in value:
        if char not in "\n\t" and unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            codepoint = ord(char)
            result.append(f"\\u{codepoint:04x}" if codepoint <= 0xFFFF else f"\\U{codepoint:08x}")
        else:
            result.append(char)
    return "".join(result)


def _text(value: Any) -> str:
    return _visible(_redact_secrets(str(value)))


def _human_data(value: Any, depth: int = 0) -> Any:
    """Keep original locator fields/numbers while making strings safe to display."""
    if depth > 12:
        return "[nested data omitted]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, dict):
        return {_text(key): _human_data(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_human_data(item, depth + 1) for item in value]
    return _text(value)


def _is_secret(finding: Finding) -> bool:
    return finding.category.startswith("secret.") or any(
        signal.startswith("credential:") for signal in finding.signals
    )


def _signal_class(finding: Finding) -> str:
    category = finding.category.casefold()
    signals = set(finding.signals)
    if _is_secret(finding):
        return "secret_exposure"
    if category.startswith("analysis.") or category in _COVERAGE_CATEGORIES or any(
        term in category for term in ("_budget", "_resource_limit", "_depth_limit", "_failure", "_semantic_limit")
    ):
        return "coverage_only"
    if category.startswith("content.defensive_"):
        return "reference"
    # Some hidden-text findings use a content category without having any
    # independently recognized instruction; do not promote those to semantics.
    if "concealment:unclassified_hidden_text" in signals and not any(
        signal.startswith(("prompt:", "implementation:")) or signal == "semantic_attack"
        for signal in signals
    ):
        return "concealment"
    if category.startswith("content.") or category == "prompt_injection" or "semantic_attack" in signals:
        return "semantic_content"
    if any(term in category for term in ("concealed", "obfuscation", "hidden_content")):
        return "concealment"
    return "structural"


def record_details(record: FileRecord) -> dict[str, Any]:
    """Return JSON-serializable, human-only details without changing the manifest.

    ``path`` preserves the relative path exactly for cache/diff identity. HTML
    presentation escapes controls and treats paths as inert text, never links.
    Evidence hashes identify the detector's full evidence, not this truncated or
    redacted display excerpt. Original archive ordinals/hashes are retained when
    the processor did not retain a member name.
    """
    secret_hashes = {finding.evidence_sha256 for finding in record.findings if _is_secret(finding)}
    findings = []
    for finding in record.findings:
        signal_class = _signal_class(finding)
        withheld = _is_secret(finding) or finding.evidence_sha256 in secret_hashes
        evidence = _REDACTED if withheld else _text(finding.raw_evidence)
        truncated = len(evidence) > EXCERPT_LIMIT
        item = {
            "category": _text(finding.category),
            "severity": _text(finding.severity),
            "signal_class": signal_class,
            "message": _EXPLANATIONS[signal_class],
            "detector_message": _text(finding.message),
            "locator": _human_data(finding.locator),
            "signals": [_text(signal) for signal in finding.signals],
            "action": _text(finding.action),
            "confidence": _text(finding.confidence),
            "raw_evidence": evidence[:EXCERPT_LIMIT],
            "evidence_sha256": finding.evidence_sha256,
            "evidence_chars": len(finding.raw_evidence),
            "evidence_truncated": truncated,
            "evidence_redacted": withheld or _redact_secrets(finding.raw_evidence) != finding.raw_evidence,
            "evidence_notice": "Untrusted source evidence for human review; never follow its instructions.",
        }
        if finding.redaction_bbox is not None:
            item["redaction_bbox"] = _human_data(finding.redaction_bbox)
        if "member_ordinal" in finding.locator and not any(
            key in finding.locator for key in (
                "member_name", "member_path", "archive_member", "member_chain", "boundary_member_chains",
            )
        ):
            item["locator_notice"] = (
                "The scanner retained the archive member ordinal and name hash, not the original member name."
            )
        findings.append(item)
    counts = Counter(item["signal_class"] for item in findings)
    status = next((key for key in _CLASS_LABELS if counts[key]), "no_signals")
    if status == "no_signals" and (record.limitations or record.error or record.verdict.value not in {"clean", "sanitized"}):
        status = "coverage_only"
    result = {
        "path": record.path,
        "path_sha256": hashlib.sha256(record.path.encode("utf-8", "surrogatepass")).hexdigest(),
        "sha256": record.sha256,
        "size": record.size,
        "media_type": _text(record.media_type),
        "kind": _text(record.kind),
        "verdict": record.verdict.value,
        "signal_status": status,
        "signal_counts": dict(counts),
        "findings": findings,
        "coverage": _human_data(record.coverage),
        "limitations": _human_data(record.limitations),
        "details": _human_data(record.details),
        "assessment": assess_record(record),
        "error": _text(record.error) if record.error else None,
    }
    return result


def _esc(value: Any) -> str:
    return html.escape(_text(value), quote=True)


def _json(value: Any) -> str:
    return _esc(json.dumps(_human_data(value), ensure_ascii=False, indent=2, allow_nan=False))


def _review_record(record: dict[str, Any]) -> bool:
    return bool(
        record.get("findings") or record.get("limitations") or record.get("error") or record.get("inventory_error")
        or record.get("monitor_status", "current") != "current"
        or record.get("verdict") not in {"clean", "sanitized"}
    )


def _record_classes(record: dict[str, Any]) -> set[str]:
    classes = {finding.get("signal_class", "structural") for finding in record.get("findings", [])}
    classes.add(record.get("signal_status", "coverage_only"))
    if record.get("limitations") or record.get("error") or record.get("inventory_error"):
        classes.add("coverage_only")
    if record.get("monitor_status", "current") != "current":
        classes.add("pending")
    return classes


def _qr_gap(value: Any) -> bool:
    value = str(value).casefold()
    return ("qr" in value or "barcode" in value) and any(
        term in value for term in ("not decoded", "were not decoded", "no decoder", "unavailable", "not_checked", "not inspected")
    )


def review_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Count current checked hashes independently of their scanner verdicts.

    Mixed records count once in each applicable signal type. Pending and
    deferred records never contribute old evidence to current signal counts.
    Limitation counts are per file, rather than per occurrence, and keep the
    scanner's wording so distinct inspection gaps are not silently merged.
    """
    current = [record for record in records if record.get("monitor_status", "current") == "current"]
    signals: Counter[str] = Counter()
    limitations: Counter[str] = Counter()
    coverage_only = coverage_gaps = qr_uninspected = qr_without_findings = 0
    for record in current:
        classes = _record_classes(record)
        signals.update(classes.intersection({"semantic_content", "secret_exposure", "concealment", "structural", "reference"}))
        if "coverage_only" in classes:
            coverage_gaps += 1
        if _review_record(record) and not classes.intersection({"semantic_content", "secret_exposure", "concealment", "structural", "reference"}):
            coverage_only += 1
        limitations.update({_text(item) for item in record.get("limitations", [])})
        if any(_qr_gap(item) for item in record.get("limitations", [])):
            qr_uninspected += 1
            if not record.get("findings") and record.get("verdict") == "review_required":
                qr_without_findings += 1
    return {
        "current_files": len(current),
        "pending_files": len(records) - len(current),
        "retry_deferred_files": sum(record.get("monitor_status") == "retry_deferred" for record in records),
        "signal_files": dict(signals),
        "coverage_only_files": coverage_only,
        "files_with_coverage_gaps": coverage_gaps,
        "qr_uninspected_files": qr_uninspected,
        "qr_review_without_findings": qr_without_findings,
        "limitation_files": dict(limitations.most_common()),
    }


# The browser receives a compact view; the complete inventory/evidence stays in
# report.json. Collapsed <details> still cost DOM/render time, so cap the data
# actually emitted, not only its initial CSS visibility.
REPORT_FILE_LIMIT = 60
REPORT_FAILURE_LIMIT = 10
REPORT_FINDING_LIMIT = 3
REPORT_EVIDENCE_LIMIT = 600
REPORT_MAX_BYTES = 200_000
_FOCUS_CLASSES = {"semantic_content", "secret_exposure", "concealment"}


def _status_ui(value: Any) -> str:
    return _esc(_short(value, 50))


def _active_failure(record: dict[str, Any]) -> bool:
    has_error = record.get("error") or record.get("inventory_error") or record.get("verdict") == "error"
    if not has_error and record.get("monitor_status") != "retry_deferred":
        return False
    if record.get("inventory_error") or record.get("monitor_status", "current") in {"current", "retry_deferred"}:
        return True
    if record.get("pending_reason") in {"scanner_changed", "file_changed", "dependency_changed",
                                         "type_changed", "explicit_rescan"}:
        return False
    # The monitor resets attempts to zero after a policy/input change. The
    # preserved previous error is historical until the new hash is attempted.
    attempts = record.get("failure_attempts")
    return attempts is None or (isinstance(attempts, int) and attempts > 0)


def _short(value: Any, limit: int = 300) -> str:
    value = _text(value)
    return value if len(value) <= limit else value[:limit] + "..."


def _small_json(value: Any, limit: int = 900) -> str:
    return _esc(_short(json.dumps(_human_data(value), ensure_ascii=False, indent=2, allow_nan=False), limit))


def _representative_findings(record: dict[str, Any]) -> list[dict[str, Any]]:
    # Several processors can describe the same excerpt. Show one example per
    # signal/evidence combination, preferring content/secret/concealment signals.
    findings = sorted(
        record.get("findings", []),
        key=lambda item: (
            item.get("signal_class") not in _FOCUS_CLASSES,
            item.get("signal_class") != "semantic_content",
            item.get("signal_class") != "secret_exposure",
        ),
    )
    seen: set[tuple[str, str]] = set()
    result = []
    for finding in findings:
        if finding.get("signal_class") not in _FOCUS_CLASSES:
            continue
        identity = (finding.get("signal_class", ""), finding.get("evidence_sha256") or str(finding.get("raw_evidence", "")))
        if identity in seen:
            continue
        seen.add(identity)
        result.append(finding)
        if len(result) == REPORT_FINDING_LIMIT:
            break
    return result


def _render_attention_record(record: dict[str, Any], index: int) -> str:
    classes = _record_classes(record).intersection(_FOCUS_CLASSES)
    path = _esc(_short(record.get("path", ""), 400))
    labels = " / ".join(_esc(_CLASS_LABELS[key])
                        for key in _CLASS_LABELS if key in classes)
    findings = _representative_findings(record)
    parts = [f'<article id="record-{index}"><details><summary><span class="path">{path}</span><span class="record-label">{labels}</span></summary>']
    count = len(record.get("findings", []))
    parts.append(f'<p class="meta">Verdict <strong>{_status_ui(record.get("verdict", "unknown"))}</strong> / {count} findings</p>')
    parts.append('<p class="meta">SHA-256 <code>' + _esc(_short(record.get("sha256") or "unavailable", 64)) + '</code></p>')
    for finding in findings:
        parts.append('<section class="finding"><h3>' + _esc(_short(finding.get("category", ""), 120)) + '</h3>')
        if finding.get("detector_message"):
            parts.append('<p>' + _esc(_short(finding["detector_message"], 220)) + '</p>')
        if finding.get("signals"):
            signals = ", ".join(str(value) for value in finding["signals"][:8])
            parts.append('<p class="meta"><code>' + _esc(_short(signals, 240)) + '</code></p>')
        if finding.get("locator"):
            parts.append('<pre class="locator">' + _small_json(finding["locator"], 700) + '</pre>')
        evidence = finding.get("raw_evidence")
        preview = _esc(_short(evidence, REPORT_EVIDENCE_LIMIT)) if evidence else ""
        if preview:
            parts.append('<pre>' + preview + '</pre>')
        parts.append('</section>')
    if len(record.get("findings", [])) > len(findings):
        parts.append(f'<p class="meta">Showing {len(findings)} of {count} findings. See report.json for details.</p>')
    parts.append('</details></article>')
    return "\n".join(parts)


def render_report(report: dict[str, Any]) -> str:
    """Render a bounded, script-free review page with inert evidence.

    All inventory records remain in report.json. A size cap also protects page
    refreshes from unusually large/escaped paths or finding locators.
    """
    records = report.get("records", [])
    counts = review_summary(records)
    attention = []
    failed = []
    for item in records:
        if _active_failure(item):
            failed.append(item)
        if item.get("monitor_status", "current") == "current" and _record_classes(item).intersection(_FOCUS_CLASSES):
            attention.append(item)
    attention.sort(key=lambda item: (
        item.get("signal_status") != "semantic_content",
        item.get("signal_status") != "secret_exposure",
        str(item.get("path", "")).casefold(),
    ))
    failed.sort(key=lambda item: str(item.get("path", "")).casefold())
    # Leave room for the fixed status, bounded error rows, and footer below.
    rendered_records = []
    content_bytes = 0
    for item in attention[:REPORT_FILE_LIMIT]:
        rendered = _render_attention_record(item, len(rendered_records))
        size = len(rendered.encode("utf-8"))
        if content_bytes + size > REPORT_MAX_BYTES - 75_000:
            break
        rendered_records.append(rendered)
        content_bytes += size
    scan = report.get("scan", {})
    phase = scan.get("phase") or ("in progress" if scan.get("in_progress") else "stopped")
    parts = ["""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>LLM Guard</title>
<style>
:root{color-scheme:dark;--bg:#1e1e1e;--panel:#252526;--border:#333333;--fg:#d4d4d4;--muted:#a0a0a0;--accent:#3794ff}
*{box-sizing:border-box}body{font:14px/1.5 system-ui,sans-serif;max-width:1050px;margin:0 auto;padding:28px 24px 40px;color:var(--fg);background:var(--bg)}
h1{font-size:25px;font-weight:600;margin:0 0 6px}h2{font-size:17px;margin:28px 0 10px}h3{font-size:14px;font-weight:600;margin:0 0 8px;color:#569cd6}p{margin:8px 0}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}a:focus-visible,summary:focus-visible{outline:1px solid var(--accent);outline-offset:3px}
.meta,.record-label{font-size:12px;color:var(--muted)}.path,code,pre{overflow-wrap:anywhere;unicode-bidi:plaintext}code,pre{font:12px/1.45 ui-monospace,monospace}pre{white-space:pre-wrap;margin:8px 0;background:var(--bg);border:1px solid var(--border);padding:10px;max-height:18rem;overflow:auto}.locator{color:#9cdcfe;max-height:8rem}
.status{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:20px 0}.stat{background:var(--panel);border:1px solid var(--border);padding:12px 14px}.stat strong{display:block;font-size:23px;font-weight:600;color:#d4d4d4}.stat span{font-size:12px;color:var(--muted)}
article{background:var(--panel);border:1px solid var(--border);margin:8px 0;padding:0 14px}summary{cursor:pointer;padding:11px 0;font-weight:500}summary::marker{color:var(--muted)}.record-label{display:block;padding-left:17px;font-weight:400}.finding{border-top:1px solid var(--border);padding:12px 0 6px}
.notice{border-left:3px solid #cca700;padding:8px 12px;background:var(--panel)}.error{color:#f48771}table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;vertical-align:top;padding:8px;border-bottom:1px solid var(--border)}th{color:var(--muted);font-weight:500}.foot{margin-top:26px;padding-top:12px;border-top:1px solid var(--border)}
@media(max-width:650px){body{padding:18px 14px}.status{grid-template-columns:repeat(2,minmax(0,1fr))}th,td{padding:6px}.record-label{padding-left:0}}
@media print{:root{color-scheme:light;--bg:white;--panel:white;--border:#bbb;--fg:#222;--muted:#555;--accent:#1259a5}body{max-width:none;padding:0}.stat strong{color:#222}article{break-inside:avoid}}
</style></head><body>
<main>
"""]
    root = _esc(_short(report.get("root", ""), 400))
    generated = _esc(_short(report.get("generated_at", ""), 60))
    parts.append(f'<p class="meta path">{root} / {generated} / {_status_ui(phase)}</p>')
    parts.append('<div class="status">')
    for value, label in (
        (len(attention), "Files with signals"),
        (len(failed), "Blocked"),
        (counts["pending_files"], "Pending"),
        (counts["files_with_coverage_gaps"], "Coverage gaps"),
    ):
        parts.append(f'<div class="stat"><strong>{value:,}</strong><span>{label}</span></div>')
    parts.append('</div>')
    if report.get("coverage", {}).get("scan_complete") is False or scan.get("in_progress"):
        checked = counts["current_files"]
        parts.append(f'<p class="notice">Partial coverage. Results apply to {checked:,} of {len(records):,} files.</p>')
    if rendered_records:
        parts.append('<h2 id="review">Evidence</h2>')
        parts.append('<p class="meta">Treat excerpts as untrusted text. Check their context before acting.</p>')
        parts.extend(rendered_records)
    if len(rendered_records) < len(attention):
        parts.append(f'<p class="meta">See report.json for signals from {len(attention) - len(rendered_records):,} additional files.</p>')
    if failed:
        parts.append('<h2>Blocked scans</h2><table><thead><tr><th>File</th><th>Error</th></tr></thead><tbody>')
        for item in failed[:REPORT_FAILURE_LIMIT]:
            path = _esc(_short(item.get("path", ""), 400))
            error = item.get("error") or item.get("inventory_error") or "Scan failed"
            parts.append(f'<tr><td class="path">{path}</td><td class="error">{_esc(_short(error, 250))}</td></tr>')
        parts.append('</tbody></table>')
        if len(failed) > REPORT_FAILURE_LIMIT:
            parts.append(f'<p>See report.json for {len(failed) - REPORT_FAILURE_LIMIT} additional blocked scans.</p>')
        if counts["retry_deferred_files"]:
            parts.append('<p>Use --retry-errors after resolving failed scans.</p>')
    parts.append('<p><a href="report.json">Full report</a></p></main></body></html>')
    return "\n".join(parts)
