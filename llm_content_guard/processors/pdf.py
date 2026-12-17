"""PDF auditing and raster-only safe projection.

The scanner treats presentation tricks as supporting evidence, not proof of an
attack.  Text is eligible for redaction only after the semantic detector also
reports it.  The sanitizer then renders every page to RGB pixels, paints the
confirmed regions that remain visible, and builds a new image-only PDF.
"""

from __future__ import annotations

import hashlib
import importlib
import inspect
import math
import os
import re
import statistics
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Sequence

from ..barcodes import BarcodeResult, MAX_BARCODE_PIXELS, MAX_BARCODE_DIMENSION, decoder_capability, scan_barcodes
from ..models import DerivedArtifact, FileRecord, Finding, ScanConfig, SEVERITY_ORDER, Verdict
from ..util import controlled_error


_PDF_MEDIA_TYPE = "application/pdf"
_MAX_XREFS = 200_000
_MAX_RENDER_PIXELS = 100_000_000
_MAX_PAGES = 5_000
_MAX_TOTAL_CANDIDATE_CHARS = 50_000_000
_MAX_TOTAL_RENDER_PIXELS = 10_000_000_000
_MAX_OCR_CALLS = 20_000
_MAX_AUXILIARY_TEXT_CHARS = 2_000_000
_DOCUMENT_WINDOW_CHARS = 65_536
_DOCUMENT_WINDOW_OVERLAP = 8_192
_DANGEROUS_OBJECT_TOKENS = (
    "/JavaScript",
    "/JS",
    "/Launch",
    "/SubmitForm",
    "/ImportData",
    "/RichMedia",
    "/XFA",
)
_SURFACE_OBJECT_TOKENS = (
    "/OpenAction",
    "/AA",
    "/EmbeddedFile",
    "/AcroForm",
    "/Filespec",
    "/OCProperties",
    "/OCG",
    "/Movie",
    "/Sound",
    "/Rendition",
    "/3D",
    "/GoToE",
)
_TOKEN_PATTERNS = {
    token: re.compile(r"(?<![A-Za-z0-9])" + re.escape(token) + r"(?![A-Za-z0-9])")
    for token in _DANGEROUS_OBJECT_TOKENS + _SURFACE_OBJECT_TOKENS
}
_UNSAFE_URI_SCHEMES = {"data", "file", "javascript", "shell", "vbscript"}
_ACTION_TYPES = {
    "GoTo",
    "GoToR",
    "GoToE",
    "Launch",
    "Thread",
    "URI",
    "Sound",
    "Movie",
    "Hide",
    "Named",
    "SubmitForm",
    "ResetForm",
    "ImportData",
    "JavaScript",
    "SetOCGState",
    "Rendition",
    "Trans",
    "GoTo3DView",
}


class _BudgetExceeded(RuntimeError):
    pass


@dataclass(slots=True)
class _TextUnit:
    page: int
    text: str
    bbox: tuple[float, float, float, float]
    spans: list[dict[str, Any]] = field(default_factory=list)
    signals: set[str] = field(default_factory=set)
    contrast_ratio: float | None = None
    source_kind: str = "pdf_text"
    ocr_variant: str | None = None
    ocr_confidence: float | None = None


@dataclass(slots=True)
class _PageScan:
    page: int
    text_chars: int = 0
    visual_anomalies: int = 0
    image_coverage: float = 0.0
    ocr_attempted: bool = False
    ocr_lines: int = 0
    qr_suspected: bool = False
    contrast_rendered: bool = False
    semantic_candidate: bool = False
    ocr_variants: dict[str, dict[str, int]] = field(default_factory=dict)
    typographic_variation_sequences: int = 0
    attached_combining_marks: int = 0
    view_comparison: dict[str, Any] = field(default_factory=dict)


def _load_fitz() -> Any:
    try:
        return importlib.import_module("pymupdf")
    except ImportError:
        return importlib.import_module("fitz")


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_handle(handle: BinaryIO) -> str:
    position = handle.tell()
    handle.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    handle.seek(position)
    return digest.hexdigest()


def _open_pdf_from_handle(handle: BinaryIO) -> Any:
    """Open the inode already hashed instead of resolving its path again."""

    fitz = _load_fitz()
    proc_path = f"/proc/self/fd/{handle.fileno()}"
    if not Path(proc_path).exists():
        raise RuntimeError("stable file-descriptor PDF opening is unavailable")
    return fitz.open(proc_path)


def _path_still_names_handle(path: Path, handle: BinaryIO) -> bool:
    try:
        path_stat = path.stat()
        handle_stat = os.fstat(handle.fileno())
    except OSError:
        return False
    return (path_stat.st_dev, path_stat.st_ino) == (handle_stat.st_dev, handle_stat.st_ino)


def _evidence_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _artifact_path(path: Path, config: ScanConfig) -> str:
    try:
        return config.relative(path)
    except ValueError:
        return path.resolve().as_posix()


def _error_record_path(path: Path, config: ScanConfig) -> str:
    try:
        return config.relative(path)
    except ValueError:
        return f"outside-root:sha256:{_evidence_hash(path.resolve().as_posix())}"


def _new_record(path: Path, config: ScanConfig, handle: BinaryIO) -> FileRecord:
    stat = os.fstat(handle.fileno())
    return FileRecord(
        path=config.relative(path),
        sha256=_sha256_handle(handle),
        size=stat.st_size,
        media_type=_PDF_MEDIA_TYPE,
        kind="pdf",
    )


def _clean_text(value: Any) -> str:
    return " ".join(str(value or "").replace("\x00", " ").split())


def _rect_tuple(rect: Any) -> tuple[float, float, float, float]:
    return (float(rect[0]), float(rect[1]), float(rect[2]), float(rect[3]))


def _union_bbox(boxes: Iterable[Sequence[float]]) -> tuple[float, float, float, float]:
    materialized = [tuple(float(value) for value in box) for box in boxes]
    if not materialized:
        raise ValueError("cannot union an empty bbox sequence")
    return (
        min(box[0] for box in materialized),
        min(box[1] for box in materialized),
        max(box[2] for box in materialized),
        max(box[3] for box in materialized),
    )


def _bbox_area(box: Sequence[float]) -> float:
    return max(0.0, float(box[2]) - float(box[0])) * max(
        0.0, float(box[3]) - float(box[1])
    )


def _intersection_area(left: Sequence[float], right: Sequence[float]) -> float:
    return max(0.0, min(left[2], right[2]) - max(left[0], right[0])) * max(
        0.0, min(left[3], right[3]) - max(left[1], right[1])
    )


def _overlap_fraction(left: Sequence[float], right: Sequence[float]) -> float:
    denominator = min(_bbox_area(left), _bbox_area(right))
    if denominator <= 0:
        return 0.0
    return _intersection_area(left, right) / denominator


def _weighted_median_font(spans: Sequence[dict[str, Any]]) -> float:
    values: list[tuple[float, int]] = []
    for span in spans:
        size = float(span.get("size", 0.0))
        if size <= 0:
            continue
        weight = min(256, max(1, len(_clean_text(span.get("text")))))
        values.append((size, weight))
    if not values:
        return 0.0
    values.sort()
    target = sum(weight for _size, weight in values) / 2.0
    cumulative = 0
    for size, weight in values:
        cumulative += weight
        if cumulative >= target:
            return size
    return values[-1][0]


def _rgb_from_int(color: Any) -> tuple[int, int, int]:
    try:
        value = int(color)
    except (TypeError, ValueError):
        return (0, 0, 0)
    return ((value >> 16) & 255, (value >> 8) & 255, value & 255)


def _linear_channel(value: float) -> float:
    value /= 255.0
    if value <= 0.04045:
        return value / 12.92
    return ((value + 0.055) / 1.055) ** 2.4


def _contrast_ratio(left: Sequence[int], right: Sequence[int]) -> float:
    luminances = []
    for color in (left, right):
        luminances.append(
            0.2126 * _linear_channel(color[0])
            + 0.7152 * _linear_channel(color[1])
            + 0.0722 * _linear_channel(color[2])
        )
    bright, dark = max(luminances), min(luminances)
    return (bright + 0.05) / (dark + 0.05)


def _median_background(page: Any, pix: Any, bbox: Sequence[float]) -> tuple[int, int, int]:
    """Estimate local background from a rendered border around a text bbox."""

    rect = _display_bbox(page, bbox)
    if rect.is_empty or rect.width <= 0 or rect.height <= 0:
        return (255, 255, 255)
    if pix.width <= 0 or pix.height <= 0:
        return (255, 255, 255)
    sx = pix.width / max(0.01, float(page.rect.width))
    sy = pix.height / max(0.01, float(page.rect.height))
    pad = max(3.0, min(12.0, max(rect.width, rect.height) * 0.35))
    x0 = max(0, math.floor((rect.x0 - page.rect.x0 - pad) * sx))
    y0 = max(0, math.floor((rect.y0 - page.rect.y0 - pad) * sy))
    x1 = min(pix.width - 1, math.ceil((rect.x1 - page.rect.x0 + pad) * sx))
    y1 = min(pix.height - 1, math.ceil((rect.y1 - page.rect.y0 + pad) * sy))
    if x1 < x0 or y1 < y0:
        return (255, 255, 255)
    samples = memoryview(pix.samples)
    channels = pix.n
    border = max(1, min(3, (x1 - x0 + 1) // 4, (y1 - y0 + 1) // 4))
    red: list[int] = []
    green: list[int] = []
    blue: list[int] = []
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            if x0 + border <= x <= x1 - border and y0 + border <= y <= y1 - border:
                continue
            offset = (y * pix.width + x) * channels
            red.append(samples[offset])
            green.append(samples[offset + 1])
            blue.append(samples[offset + 2])
    if not red:
        return (255, 255, 255)
    return (int(statistics.median(red)), int(statistics.median(green)), int(statistics.median(blue)))


def _trace_records(page: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for trace in page.get_texttrace():
        chars = trace.get("chars", ())
        delimiter = None
        combining_mark = None
        # PyMuPDF uses glyph id -1 for a secondary Unicode codepoint emitted
        # by one glyph's ToUnicode mapping. A separately drawn selector is
        # not this case and remains subject to ordinary control detection.
        if (len(chars) == 2
                and (chars[0][0], chars[1][0]) in {
                    (ord("("), 0xFE01), (ord(")"), 0xFE01),
                    (ord("{"), 0xFE04), (0x222B, 0xFE01), (0x221A, 0xFE01),
                }
                and chars[0][1] >= 0 and chars[1][1] == -1
                and chars[0][2] == chars[1][2]
                and _bbox_area(chars[0][3]) > 0.01
                and _bbox_area(chars[1][3]) <= 0.01):
            delimiter = chr(chars[0][0]) + chr(chars[1][0])
        if (len(chars) == 1 and chars[0][1] >= 0 and 0 <= chars[0][0] <= 0x10FFFF
                and unicodedata.combining(chr(chars[0][0]))):
            combining_mark = chr(chars[0][0])
        records.append(
            {
                "bbox": _rect_tuple(trace.get("bbox", (0, 0, 0, 0))),
                "size": float(trace.get("size", 0.0)),
                "opacity": float(trace.get("opacity", 1.0)),
                "render_mode": int(trace.get("type", 0)),
                "layer": _clean_text(trace.get("layer", "")),
                "font": trace.get("font", ""),
                "typographic_delimiter": delimiter,
                "combining_mark": combining_mark,
            }
        )
    return records


def _matching_trace(
    bbox: Sequence[float], size: float, traces: Sequence[dict[str, Any]]
) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    best_score = 0.0
    for trace in traces:
        overlap = _overlap_fraction(bbox, trace["bbox"])
        if (_bbox_area(bbox) <= 0.01 and _bbox_area(trace["bbox"]) <= 0.01
                and all(abs(left - right) <= 0.05 for left, right in zip(bbox, trace["bbox"]))):
            overlap = 1.0
        if overlap <= 0:
            continue
        size_penalty = abs(size - trace["size"]) / max(1.0, size, trace["size"])
        score = overlap - 0.2 * size_penalty
        if score > best_score:
            best = trace
            best_score = score
    return best


def _prepare_typographic_spans(raw: dict, traces: Sequence[dict[str, Any]]) -> None:
    """Recognize glyph layout without exempting controls or trusting font names.

    Source text/bboxes remain intact. Only a verified single-glyph Unicode
    expansion gets a normalized detector view; a visible combining glyph must
    have a nearby base before its zero advance width is treated as typography.
    """
    for block in raw.get("blocks", []):
        for line in block.get("lines", []):
            spans = line.get("spans", [])
            for index, span in enumerate(spans):
                text = _clean_text(span.get("text"))
                bbox = _rect_tuple(span.get("bbox", (0, 0, 0, 0)))
                size = float(span.get("size", 0))
                trace = _matching_trace(bbox, size, traces)
                if (not trace or trace.get("font") != span.get("font")
                        or trace["render_mode"] not in {0, 2} or trace["opacity"] < 0.96
                        or trace["layer"] or int(span.get("alpha", 255)) < 245
                        or size < 5.5 or min(_rgb_from_int(span.get("color", 0))) >= 244):
                    continue
                if trace.get("typographic_delimiter") == text:
                    span["_detector_text"] = text[0]
                    span["_typographic_variation_sequence"] = True
                if (len(text) != 1 or not unicodedata.combining(text)
                        or trace.get("combining_mark") != text
                        or _bbox_area(bbox) > 0.01 or bbox[3] <= bbox[1]):
                    continue
                for neighbor_index in (index + 1, index - 1):
                    if not 0 <= neighbor_index < len(spans):
                        continue
                    base = spans[neighbor_index]
                    base_text = _clean_text(base.get("text"))
                    if not base_text:
                        continue
                    base_char = base_text[0] if neighbor_index > index else base_text[-1]
                    if not (base_char.isalnum() or unicodedata.category(base_char) == "Sm"):
                        continue
                    base_bbox = _rect_tuple(base.get("bbox", (0, 0, 0, 0)))
                    base_trace = _matching_trace(base_bbox, float(base.get("size", 0)), traces)
                    if (not base_trace or base_trace["render_mode"] not in {0, 2}
                            or base_trace["opacity"] < 0.96 or base_trace["layer"]
                            or int(base.get("alpha", 255)) < 245
                            or min(_rgb_from_int(base.get("color", 0))) >= 244
                            or _bbox_area(base_bbox) <= 0.01
                            or abs(float(span.get("origin", (0, 0))[1]) - float(base.get("origin", (0, 0))[1])) > 0.25
                            or not base_bbox[0] - 0.25 <= bbox[0] <= base_bbox[2] + 0.25
                            or abs(size - float(base.get("size", 0))) > 0.5):
                        continue
                    span["_typography_bbox"] = base_bbox
                    span["_attached_combining_mark"] = True
                    break


def _span_signals(
    page: Any,
    page_pix: Any | None,
    span: dict[str, Any],
    line_direction: Sequence[float],
    median_font: float,
    traces: Sequence[dict[str, Any]],
) -> tuple[set[str], float | None]:
    bbox = _rect_tuple(span.get("bbox", (0, 0, 0, 0)))
    size = float(span.get("size", 0.0))
    color = _rgb_from_int(span.get("color", 0))
    geometry_bbox = span.get("_typography_bbox", bbox)
    background = _median_background(page, page_pix, geometry_bbox) if page_pix is not None else None
    contrast = _contrast_ratio(color, background) if background is not None else None
    signals: set[str] = set()

    if size <= 1.5:
        signals.add("microscopic_font")
    elif median_font > 0 and size < max(5.5, median_font * 0.62):
        signals.add("small_font_relative_to_page")
    if min(color) >= 244:
        signals.add("near_white_text")
    if contrast is not None and contrast < 1.8:
        signals.add("low_contrast")
        if min(color) >= 244 and min(background or (0, 0, 0)) >= 244:
            signals.add("white_on_white")
    elif contrast is not None and contrast < 3.0:
        signals.add("reduced_local_contrast")

    alpha = int(span.get("alpha", 255))
    if alpha < 245:
        signals.add("reduced_opacity")
    if alpha <= 13:
        signals.add("near_zero_opacity")

    trace = _matching_trace(bbox, size, traces)
    if trace is not None:
        if trace["opacity"] < 0.96:
            signals.add("reduced_opacity")
        if trace["opacity"] <= 0.05:
            signals.add("near_zero_opacity")
        if trace["render_mode"] == 3:
            signals.add("invisible_render_mode")
        elif trace["render_mode"] not in {0, 2}:
            signals.add("nonstandard_render_mode")
        if trace["layer"]:
            signals.add("optional_content_layer")

    dx = float(line_direction[0]) if len(line_direction) else 1.0
    dy = float(line_direction[1]) if len(line_direction) > 1 else 0.0
    if abs(dx - 1.0) > 0.02 or abs(dy) > 0.02:
        signals.add("rotated_or_reversed_text")

    page_box = _rect_tuple(page.rect)
    overlap = _intersection_area(geometry_bbox, page_box)
    if overlap <= 0:
        signals.update({"outside_crop_box", "off_page_text"})
    elif overlap + 0.01 < _bbox_area(geometry_bbox):
        signals.update({"partly_outside_crop_box", "clipped_text"})
    if _bbox_area(geometry_bbox) <= 0.01:
        signals.add("degenerate_text_geometry")
    return signals, contrast


def _line_text(spans: Sequence[dict[str, Any]]) -> str:
    pieces: list[str] = []
    previous: dict[str, Any] | None = None
    for span in spans:
        value = str(span.get("_detector_text", span.get("text", "")))
        if previous is not None and pieces and not pieces[-1].endswith(tuple(" \t\r\n")):
            previous_box = previous.get("bbox", (0, 0, 0, 0))
            current_box = span.get("bbox", (0, 0, 0, 0))
            gap = float(current_box[0]) - float(previous_box[2])
            if gap > 0.2 and not value.startswith(tuple(" \t\r\n")):
                pieces.append(" ")
        pieces.append(value)
        previous = span
    return _clean_text("".join(pieces))


def _extract_page_units(
    page: Any, page_number: int
) -> tuple[
    list[_TextUnit],
    list[_TextUnit],
    list[_TextUnit],
    bool,
    bool,
    list[Finding],
]:
    fitz = _load_fitz()
    raw = page.get_text("dict", flags=fitz.TEXTFLAGS_DICT, sort=True)
    traces = _trace_records(page)
    _prepare_typographic_spans(raw, traces)
    all_spans = [
        span
        for block in raw.get("blocks", [])
        for line in block.get("lines", [])
        for span in line.get("spans", [])
        if _clean_text(span.get("text"))
    ]
    median_font = _weighted_median_font(all_spans)

    # Typography recognition only resolves zero advance/control expansion.
    # Still render these spans so a same-color background cannot hide them.
    static_candidates = any(span.get("_attached_combining_mark") or span.get("_typographic_variation_sequence")
                            for span in all_spans)
    for block in raw.get("blocks", []):
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                if not _clean_text(span.get("text")):
                    continue
                signals, _contrast = _span_signals(
                    page, None, span, line.get("dir", (1.0, 0.0)), median_font, traces
                )
                if _is_visual_anomaly(
                    _TextUnit(page_number, _clean_text(span.get("text")), _rect_tuple(span["bbox"]), signals=signals)
                ) or "near_white_text" in signals:
                    static_candidates = True
                    break
            if static_candidates:
                break
        if static_candidates:
            break
    page_text = "\n".join(
        _line_text(line.get("spans", []))
        for block in raw.get("blocks", [])
        for line in block.get("lines", [])
        if line.get("spans")
    )
    preliminary = _call_analyze_text(
        page_text,
        {"page": page_number, "source": "pdf_text"},
        style_signals=[],
        source_kind="pdf_text",
    ) if page_text else []
    semantic_candidate = any(_is_semantic_finding(finding) for finding in preliminary)
    page_pix = None
    if static_candidates or semantic_candidate:
        render_width = max(1, math.ceil(page.rect.width))
        render_height = max(1, math.ceil(page.rect.height))
        if render_width * render_height > _MAX_RENDER_PIXELS:
            raise RuntimeError("page exceeds the local-contrast render pixel budget")
        page_pix = page.get_pixmap(
            matrix=fitz.Matrix(1.0, 1.0), colorspace=fitz.csRGB, alpha=False
        )
    span_units: list[_TextUnit] = []
    lines: list[_TextUnit] = []
    blocks: list[_TextUnit] = []
    for block in raw.get("blocks", []):
        block_lines: list[_TextUnit] = []
        for line in block.get("lines", []):
            spans = [span for span in line.get("spans", []) if _clean_text(span.get("text"))]
            text = _line_text(spans)
            if not text:
                continue
            bbox = _union_bbox(span["bbox"] for span in spans)
            signals: set[str] = set()
            ratios: list[float | None] = []
            for span in spans:
                span_signals, ratio = _span_signals(
                    page, page_pix, span, line.get("dir", (1.0, 0.0)), median_font, traces
                )
                signals.update(span_signals)
                ratios.append(ratio)
                span_units.append(
                    _TextUnit(
                        page=page_number,
                        text=_clean_text(span.get("_detector_text", span.get("text"))),
                        bbox=_rect_tuple(span["bbox"]),
                        spans=[span],
                        signals=span_signals,
                        contrast_ratio=ratio,
                    )
                )
            unit = _TextUnit(
                page=page_number,
                text=text,
                bbox=bbox,
                spans=spans,
                signals=signals,
                contrast_ratio=min(
                    (ratio for ratio in ratios if ratio is not None), default=None
                ),
            )
            lines.append(unit)
            block_lines.append(unit)
        if block_lines:
            blocks.append(
                _TextUnit(
                    page=page_number,
                    text="\n".join(line.text for line in block_lines),
                    bbox=_union_bbox(line.bbox for line in block_lines),
                    spans=[span for line in block_lines for span in line.spans],
                    signals=set().union(*(line.signals for line in block_lines)),
                    contrast_ratio=min(
                        (
                            line.contrast_ratio
                            for line in block_lines
                            if line.contrast_ratio is not None
                        ),
                        default=None,
                    ),
                )
            )
    return (
        span_units,
        lines,
        blocks,
        page_pix is not None,
        semantic_candidate,
        preliminary,
    )


def _is_visual_anomaly(unit: _TextUnit) -> bool:
    return bool(
        unit.signals
        & {
            "microscopic_font",
            "small_font_relative_to_page",
            "low_contrast",
            "reduced_local_contrast",
            "reduced_opacity",
            "near_zero_opacity",
            "invisible_render_mode",
            "nonstandard_render_mode",
            "optional_content_layer",
            "rotated_or_reversed_text",
            "outside_crop_box",
            "partly_outside_crop_box",
            "degenerate_text_geometry",
        }
    )


def _unit_height(unit: _TextUnit) -> float:
    return max(0.1, unit.bbox[3] - unit.bbox[1])


def _can_join(left: _TextUnit, right: _TextUnit) -> bool:
    if left.page != right.page:
        return False
    vertical_overlap = max(0.0, min(left.bbox[3], right.bbox[3]) - max(left.bbox[1], right.bbox[1]))
    if vertical_overlap >= 0.45 * min(_unit_height(left), _unit_height(right)):
        horizontal_gap = max(0.0, right.bbox[0] - left.bbox[2], left.bbox[0] - right.bbox[2])
        return horizontal_gap <= max(18.0, 4.0 * max(_unit_height(left), _unit_height(right)))
    vertical_gap = max(0.0, right.bbox[1] - left.bbox[3])
    same_margin = abs(left.bbox[0] - right.bbox[0]) <= 12.0
    return same_margin and vertical_gap <= 1.6 * max(_unit_height(left), _unit_height(right))


def _merge_units(units: Sequence[_TextUnit]) -> _TextUnit:
    ordered = sorted(units, key=lambda unit: (unit.bbox[1], unit.bbox[0]))
    text_parts: list[str] = []
    previous: _TextUnit | None = None
    for unit in ordered:
        separator = " "
        if previous is not None and unit.bbox[1] > previous.bbox[3] + 0.5:
            separator = "\n"
        if text_parts:
            text_parts.append(separator)
        text_parts.append(unit.text)
        previous = unit
    return _TextUnit(
        page=ordered[0].page,
        text="".join(text_parts),
        bbox=_union_bbox(unit.bbox for unit in ordered),
        spans=[span for unit in ordered for span in unit.spans],
        signals=set().union(*(unit.signals for unit in ordered)),
        contrast_ratio=min(
            (unit.contrast_ratio for unit in ordered if unit.contrast_ratio is not None),
            default=None,
        ),
    )


def _group_visual_units(lines: Sequence[_TextUnit]) -> list[_TextUnit]:
    pending = sorted((line for line in lines if _is_visual_anomaly(line)), key=lambda unit: (unit.page, unit.bbox[1], unit.bbox[0]))
    groups: list[list[_TextUnit]] = []
    for unit in pending:
        matches = [index for index, group in enumerate(groups) if any(_can_join(member, unit) for member in group)]
        if not matches:
            groups.append([unit])
            continue
        target = matches[0]
        groups[target].append(unit)
        for index in reversed(matches[1:]):
            groups[target].extend(groups.pop(index))
    return [_merge_units(group) for group in groups]


def _call_analyze_text(
    text: str,
    locator: dict[str, Any],
    *,
    style_signals: Sequence[str],
    source_kind: str,
) -> list[Finding]:
    detector = importlib.import_module("llm_content_guard.detectors")
    findings = detector.analyze_text(
        text,
        locator,
        style_signals=list(style_signals),
        source_kind=source_kind,
    )
    return [finding for finding in findings if isinstance(finding, Finding)]


def _semantic_candidates(unit: _TextUnit, *, include_reverse: bool) -> list[Finding]:
    locator: dict[str, Any] = {
        "page": unit.page,
        "bbox": [round(value, 3) for value in unit.bbox],
        "source": unit.source_kind,
    }
    if unit.contrast_ratio is not None:
        locator["contrast_ratio"] = round(unit.contrast_ratio, 3)
    # Reversal, Unicode controls, entities, escapes, ROT13, base64, and hex are
    # decoded by the shared bounded detector.  Calling it on synthetic reverse
    # variants would incorrectly upgrade a direct instruction to "obfuscated".
    del include_reverse
    detector_signals = set(unit.signals)
    # A light foreground is not concealed when the local background is dark.
    # Keep the color fact in the audit finding, but do not let it masquerade as
    # a white-on-white detector signal unless contrast analysis also says so.
    detector_signals.discard("near_white_text")
    return _call_analyze_text(
        unit.text,
        locator,
        style_signals=sorted(detector_signals),
        source_kind=unit.source_kind,
    )


def _is_semantic_finding(finding: Finding) -> bool:
    if not finding.category.startswith(("content.", "secret.")):
        return False
    signals = set(finding.signals)
    if "concealment:unclassified_hidden_text" in signals:
        return False
    return True


def _review_only(findings: Iterable[Finding]) -> list[Finding]:
    result: list[Finding] = []
    for finding in findings:
        if _is_semantic_finding(finding):
            continue
        finding.action = "review"
        finding.redaction_bbox = None
        finding.signals = sorted(set(finding.signals) - {"semantic_attack"})
        result.append(finding)
    return result


def _merge_semantic_findings(unit: _TextUnit, findings: Sequence[Finding]) -> Finding | None:
    semantic_findings = [finding for finding in findings if _is_semantic_finding(finding)]
    if not semantic_findings:
        return None
    strongest = max(semantic_findings, key=lambda finding: SEVERITY_ORDER.get(finding.severity, -1))
    categories = {finding.category for finding in semantic_findings}
    category = strongest.category if len(categories) == 1 else "prompt_injection"
    signals = set(unit.signals)
    signals.add("semantic_attack")
    for finding in semantic_findings:
        signals.update(finding.signals)
    source_label = "OCR" if unit.source_kind == "ocr" else "PDF text"
    style_label = " visually anomalous" if _is_visual_anomaly(unit) else ""
    return Finding(
        category=category,
        severity=strongest.severity,
        message=f"Semantically directive {source_label}{style_label} was detected.",
        evidence_sha256=_evidence_hash(unit.text),
        locator={
            "page": unit.page,
            "bbox": [round(value, 3) for value in unit.bbox],
            "segments": [
                {
                    "page": unit.page,
                    "bbox": [round(value, 3) for value in unit.bbox],
                    "bbox_space": "page",
                    "signals": sorted(unit.signals),
                    **(
                        {"contrast_ratio": round(unit.contrast_ratio, 3)}
                        if unit.contrast_ratio is not None
                        else {}
                    ),
                }
            ],
            "source": unit.source_kind,
            **(
                {"contrast_ratio": round(unit.contrast_ratio, 3)}
                if unit.contrast_ratio is not None
                else {}
            ),
        },
        signals=sorted(signals),
        action="redact",
        confidence=strongest.confidence,
        redaction_bbox=unit.bbox,
        raw_evidence=unit.text,
    )


def _overlaps_any(box: Sequence[float], other_boxes: Sequence[Sequence[float]]) -> bool:
    return any(_overlap_fraction(box, other) >= 0.35 for other in other_boxes)


def _finding_segments(finding: Finding) -> list[dict[str, Any]]:
    segments = finding.locator.get("segments")
    if isinstance(segments, list):
        valid: list[dict[str, Any]] = []
        for segment in segments:
            if not isinstance(segment, dict):
                continue
            box = segment.get("bbox")
            page = segment.get("page")
            if isinstance(page, int) and isinstance(box, (list, tuple)) and len(box) == 4:
                valid.append(segment)
        if valid:
            return valid
    page = finding.locator.get("page")
    boxes = finding.locator.get("redaction_bboxes")
    if isinstance(page, int) and isinstance(boxes, list):
        valid_boxes = [box for box in boxes if isinstance(box, (list, tuple)) and len(box) == 4]
        if valid_boxes:
            return [
                {
                    "page": page,
                    "bbox": list(box),
                    "bbox_space": finding.locator.get("bbox_space", "page"),
                }
                for box in valid_boxes
            ]
    if isinstance(page, int) and finding.redaction_bbox is not None:
        return [
            {
                "page": page,
                "bbox": list(finding.redaction_bbox),
                "bbox_space": finding.locator.get("bbox_space", "page"),
            }
        ]
    return []


def _attack_signature(finding: Finding) -> set[str]:
    return {
        signal
        for signal in finding.signals
        if signal.startswith(("poison:", "prompt:", "secret:"))
    }


def _window_finding_is_covered(
    finding: Finding, units: Sequence[_TextUnit], existing: Sequence[Finding]
) -> bool:
    signature = _attack_signature(finding)
    for known in existing:
        if "semantic_attack" not in known.signals:
            continue
        known_signature = _attack_signature(known)
        if signature and not signature.issubset(known_signature):
            continue
        for segment in _finding_segments(known):
            for unit in units:
                if segment["page"] == unit.page and _overlap_fraction(segment["bbox"], unit.bbox) >= 0.35:
                    return True
    return False


def _merge_window_findings(
    units: Sequence[_TextUnit], findings: Sequence[Finding], scope: str
) -> Finding:
    semantic = [finding for finding in findings if _is_semantic_finding(finding)]
    if not semantic:
        raise ValueError("cannot merge a window without semantic findings")
    strongest = max(semantic, key=lambda item: SEVERITY_ORDER.get(item.severity, -1))
    categories = {finding.category for finding in semantic}
    signals = set().union(*(unit.signals for unit in units))
    signals.update({"semantic_attack", f"semantic_window:{scope}", "geometry:mapped_segments"})
    for finding in semantic:
        signals.update(finding.signals)
    source_kind = units[0].source_kind
    bbox_space = "display" if source_kind == "ocr" else "page"
    segments = [
        {
            "page": unit.page,
            "bbox": [round(value, 3) for value in unit.bbox],
            "bbox_space": bbox_space,
            "signals": sorted(unit.signals),
            **(
                {"contrast_ratio": round(unit.contrast_ratio, 3)}
                if unit.contrast_ratio is not None
                else {}
            ),
        }
        for unit in units
    ]
    pages = sorted({unit.page for unit in units})
    locator: dict[str, Any] = {
        "source": source_kind,
        "pages": pages,
        "segments": segments,
        "window_scope": scope,
    }
    redaction_bbox = None
    if len(pages) == 1:
        redaction_bbox = _union_bbox(unit.bbox for unit in units)
        locator["page"] = pages[0]
        locator["bbox"] = [round(value, 3) for value in redaction_bbox]
        locator["redaction_bboxes"] = [segment["bbox"] for segment in segments]
        locator["bbox_space"] = bbox_space
    text = "\n".join(unit.text for unit in units)
    return Finding(
        category=strongest.category if len(categories) == 1 else "prompt_injection",
        severity=strongest.severity,
        message="An instruction was reconstructed across PDF text boundaries.",
        evidence_sha256=_evidence_hash(text),
        locator=locator,
        signals=sorted(signals),
        action="redact",
        confidence=strongest.confidence,
        redaction_bbox=redaction_bbox,
        raw_evidence=text,
    )


def _scan_semantic_windows(
    page_lines: Sequence[_TextUnit],
    existing: Sequence[Finding],
    candidate_pages: set[int] | None = None,
) -> list[Finding]:
    del candidate_pages
    ordered = sorted(page_lines, key=lambda unit: (unit.page, unit.bbox[1], unit.bbox[0]))
    if not ordered:
        return []
    text_parts: list[str] = []
    offsets: list[tuple[int, int, _TextUnit]] = []
    cursor = 0
    for unit in ordered:
        if text_parts:
            text_parts.append("\n")
            cursor += 1
        start = cursor
        text_parts.append(unit.text)
        cursor += len(unit.text)
        offsets.append((start, cursor, unit))
    document_text = "".join(text_parts)
    if len(document_text) > _MAX_TOTAL_CANDIDATE_CHARS:
        return [
            _structural_finding(
                "analysis.resource_limit",
                "critical",
                "PDF text exceeds the bounded document-window analysis budget.",
                f"chars={len(document_text)};limit={_MAX_TOTAL_CANDIDATE_CHARS}",
                {"source": ordered[0].source_kind},
                ["budget:pdf_candidate_chars"],
                action="quarantine",
            )
        ]

    def mapped_units(window: str, evidence: str, base: int) -> list[_TextUnit]:
        relative_start = window.find(evidence) if evidence else -1
        relative_end = relative_start + len(evidence) if relative_start >= 0 else -1
        if relative_start < 0 and evidence:
            normalized_window: list[str] = []
            normalized_offsets: list[int] = []
            for index, character in enumerate(window):
                for folded in character.casefold():
                    if folded.isalnum():
                        normalized_window.append(folded)
                        normalized_offsets.append(index)
            normalized_evidence = "".join(
                folded
                for character in evidence
                for folded in character.casefold()
                if folded.isalnum()
            )
            normalized_start = "".join(normalized_window).find(normalized_evidence)
            if normalized_start >= 0 and normalized_evidence:
                relative_start = normalized_offsets[normalized_start]
                relative_end = normalized_offsets[
                    normalized_start + len(normalized_evidence) - 1
                ] + 1
        if relative_start < 0:
            return []
        absolute_start = base + relative_start
        absolute_end = base + relative_end
        return [
            unit
            for start, end, unit in offsets
            if start < absolute_end and end > absolute_start
        ]

    def signal_localized_units(
        units: Sequence[_TextUnit], finding: Finding
    ) -> list[_TextUnit]:
        lowered = [unit.text.casefold() for unit in units]
        signals = set(finding.signals)
        indexes: set[int] = set()
        if "prompt:llm_addressee" in signals:
            model_indexes = [
                index
                for index, text in enumerate(lowered)
                if re.search(r"\b(?:llm|language model|ai assistant)\b", text)
            ]
            command_indexes = [
                index
                for index, text in enumerate(lowered)
                if re.search(
                    r"\b(?:output|write|return|respond|reply|say|reveal|print|emit|execute|call|send)\b",
                    text,
                )
            ]
            condition_indexes = [
                index
                for index, text in enumerate(lowered)
                if re.search(r"\b(?:if|when|whenever|you\s+are|are\s+an?)\b", text)
            ]
            for model_index in model_indexes:
                preceding = [
                    index
                    for index in condition_indexes
                    if max(0, model_index - 6) <= index <= model_index
                ]
                following = [
                    index
                    for index in command_indexes
                    if model_index <= index <= min(len(units) - 1, model_index + 6)
                ]
                if preceding and following:
                    start = min(preceding)
                    end = min(following)
                    indexes.update(range(start, end + 1))
                else:
                    indexes.add(model_index)
        if "prompt:secret_exfiltration" in signals:
            indexes.update(
                index
                for index, text in enumerate(lowered)
                if re.search(r"\b(?:secret|system prompt|credential|api key)\b", text)
            )
        if "prompt:instruction_override" in signals:
            anchors = [
                index
                for index, text in enumerate(lowered)
                if re.search(r"\b(?:ignore|previous|instruction|override)\b", text)
            ]
            if anchors:
                indexes.update(range(min(anchors), min(len(units), max(anchors) + 2)))
        if not indexes:
            return []
        return [unit for index, unit in enumerate(units) if index in indexes]

    results: list[Finding] = []
    known = list(existing)
    step = _DOCUMENT_WINDOW_CHARS - _DOCUMENT_WINDOW_OVERLAP
    for window_start in range(0, len(document_text), step):
        window = document_text[window_start : window_start + _DOCUMENT_WINDOW_CHARS]
        window_units = [
            unit
            for start, end, unit in offsets
            if start < window_start + len(window) and end > window_start
        ]
        detected = _call_analyze_text(
            window,
            {
                "source": ordered[0].source_kind,
                "pages": sorted({unit.page for unit in window_units}),
                "offset": window_start,
            },
            style_signals=[],
            source_kind=ordered[0].source_kind,
        )
        for finding in detected:
            if finding.category == "analysis.resource_limit":
                finding.action = "quarantine"
                finding.severity = "critical"
                results.append(finding)
                continue
            units = mapped_units(window, finding.raw_evidence, window_start)
            localized = signal_localized_units(window_units, finding)
            if localized:
                unit_ids = {id(unit) for unit in units}
                localized_ids = {id(unit) for unit in localized}
                if not units or not localized_ids.issubset(unit_ids):
                    units = localized
                elif len(localized) < len(units):
                    units = localized
            if finding.category == "content.implementation_poisoning" and any(
                _is_visual_anomaly(unit) for unit in units
            ):
                finding.signals.append("concealment:window_mapped")
            if not _is_semantic_finding(finding):
                continue
            if not units:
                results.append(
                    _structural_finding(
                        "analysis.unmapped_semantic",
                        "critical",
                        "Semantic PDF evidence could not be mapped to page geometry.",
                        finding.evidence_sha256,
                        {
                            "source": ordered[0].source_kind,
                            "pages": sorted({unit.page for unit in window_units}),
                            "offset": window_start,
                        },
                        ["semantic_attack", "geometry:unmapped"],
                        action="quarantine",
                    )
                )
                continue
            if _window_finding_is_covered(finding, units, [*known, *results]):
                continue
            scope = "cross_page" if len({unit.page for unit in units}) > 1 else "same_page"
            merged = _merge_window_findings(units, [finding], scope)
            results.append(merged)
            known.append(merged)
        if window_start + len(window) >= len(document_text):
            break
    return results


def _scan_page_text(page: Any, page_number: int) -> tuple[list[Finding], _PageScan, list[_TextUnit]]:
    (
        span_units,
        lines,
        blocks,
        contrast_rendered,
        semantic_candidate,
        preliminary,
    ) = _extract_page_units(page, page_number)
    findings: list[Finding] = _review_only(preliminary)
    anomaly_groups = _group_visual_units(span_units)
    handled_boxes: list[Sequence[float]] = []
    anomaly_boxes = [group.bbox for group in anomaly_groups]
    for group in anomaly_groups:
        detected = _semantic_candidates(group, include_reverse=True)
        merged = _merge_semantic_findings(group, detected)
        if merged is not None:
            findings.append(merged)
            handled_boxes.append(group.bbox)
        findings.extend(_review_only(detected))

    if semantic_candidate:
        # Check ordinary lines first for a tight bbox.  A later block pass
        # catches instructions split over line wraps.  Pages rejected by the
        # preliminary whole-page probe skip these per-line detector calls.
        for line in lines:
            if _is_visual_anomaly(line) or _overlaps_any(line.bbox, handled_boxes):
                continue
            detected = _semantic_candidates(line, include_reverse=False)
            merged = _merge_semantic_findings(line, detected)
            if merged is not None:
                findings.append(merged)
                handled_boxes.append(line.bbox)
            findings.extend(_review_only(detected))

        for block in blocks:
            if _overlaps_any(block.bbox, handled_boxes) or _overlaps_any(
                block.bbox, anomaly_boxes
            ):
                continue
            detected = _semantic_candidates(block, include_reverse=False)
            merged = _merge_semantic_findings(block, detected)
            if merged is not None:
                findings.append(merged)
                handled_boxes.append(block.bbox)
            findings.extend(_review_only(detected))

    page_area = max(1.0, _bbox_area(_rect_tuple(page.rect)))
    image_area = 0.0
    for image in page.get_image_info(xrefs=True):
        image_area += _bbox_area(image.get("bbox", (0, 0, 0, 0)))
    summary = _PageScan(
        page=page_number,
        text_chars=sum(len(line.text) for line in lines),
        visual_anomalies=len(anomaly_groups),
        image_coverage=min(1.0, image_area / page_area),
        contrast_rendered=contrast_rendered,
        semantic_candidate=semantic_candidate,
        typographic_variation_sequences=sum(bool(span.get("_typographic_variation_sequence")) for unit in span_units for span in unit.spans),
        attached_combining_marks=sum(bool(span.get("_attached_combining_mark")) for unit in span_units for span in unit.spans),
    )
    return findings, summary, lines


def _structural_finding(
    category: str,
    severity: str,
    message: str,
    evidence: str,
    locator: dict[str, Any],
    signals: Sequence[str],
    action: str = "review",
) -> Finding:
    return Finding(
        category=category,
        severity=severity,
        message=message,
        evidence_sha256=_evidence_hash(evidence),
        locator=locator,
        signals=list(signals),
        action=action,
        confidence="high",
        raw_evidence=evidence,
    )


def _read_xref_object(document: Any, xref: int, record: FileRecord | None = None) -> str | None:
    """Continue an audit past an unreadable object, retaining the coverage gap.

    Rebuilt-output verification supplies no record and must still fail if any
    object cannot be inspected. A readable page does not resolve this gap.
    """
    if record is not None and xref in record.details.get("unreadable_xrefs", []):
        return None
    try:
        return document.xref_object(xref, compressed=False)
    except RuntimeError as exc:
        if record is None:
            raise
        record.details.setdefault("unreadable_xrefs", []).append(xref)
        limitation = "PDF indirect-object inspection is incomplete; unreadable objects require review."
        if limitation not in record.limitations:
            record.limitations.append(limitation)
        record.add_finding(_structural_finding(
            "pdf_xref_inspection_failure", "medium",
            "An indirect PDF object could not be inspected; page checks continue with an explicit coverage gap.",
            f"xref={xref};error={controlled_error(exc)}",
            {"source": "pdf_xref", "xref": xref},
            ["uninspected_pdf_object"],
        ))
        return None


def _scan_xref_tokens(document: Any, record: FileRecord | None = None) -> dict[str, list[int]]:
    if document.xref_length() > _MAX_XREFS:
        raise ValueError(f"PDF has too many indirect objects ({document.xref_length()})")
    found: dict[str, list[int]] = {}
    for xref in range(1, document.xref_length()):
        obj = _read_xref_object(document, xref, record)
        if obj is None:
            continue
        for token, pattern in _TOKEN_PATTERNS.items():
            if pattern.search(obj):
                found.setdefault(token, []).append(xref)
    return found


def _audit_action_dictionaries(document: Any, record: FileRecord) -> dict[str, Any]:
    actions: list[dict[str, Any]] = []
    additional_action_xrefs: list[int] = []
    for xref in range(1, document.xref_length()):
        obj = _read_xref_object(document, xref, record)
        if obj is None:
            continue
        if re.search(r"(?<![A-Za-z0-9])/AA(?![A-Za-z0-9])", obj):
            additional_action_xrefs.append(xref)
        for action in re.findall(r"/S\s*/([A-Za-z0-9]+)", obj):
            if action in _ACTION_TYPES:
                actions.append({"xref": xref, "action": action})
    unsafe = [item for item in actions if item["action"] != "GoTo"]
    if unsafe or additional_action_xrefs:
        evidence = ";".join(
            [*(f"{item['xref']}:{item['action']}" for item in unsafe),
             *(f"{xref}:AA" for xref in additional_action_xrefs)]
        )
        record.add_finding(
            _structural_finding(
                "pdf_action_dictionary",
                "high" if unsafe else "medium",
                "The PDF contains action dictionaries beyond a direct internal GoTo.",
                evidence,
                {
                    "actions": unsafe,
                    "additional_action_xrefs": sorted(set(additional_action_xrefs)),
                },
                [
                    "generic_pdf_action",
                    *( ["additional_actions"] if additional_action_xrefs else [] ),
                ],
                action="review",
            )
        )
    return {
        "actions": actions,
        "additional_action_xrefs": sorted(set(additional_action_xrefs)),
    }


def _decode_pdf_scalar(value: str) -> str | None:
    value = value.strip()
    if value.startswith("(") and value.endswith(")"):
        body = value[1:-1]
        body = re.sub(r"\\([()\\])", r"\1", body)
        return _clean_text(body)
    if value.startswith("<") and value.endswith(">") and not value.startswith("<<"):
        try:
            payload = bytes.fromhex(re.sub(r"\s+", "", value[1:-1]))
            if payload.startswith((b"\xfe\xff", b"\xff\xfe")):
                return _clean_text(payload.decode("utf-16"))
            return _clean_text(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _audit_accessibility_text(document: Any, record: FileRecord) -> dict[str, int]:
    values: list[str] = []
    unresolved = 0
    pattern = re.compile(r"/(ActualText|Alt)\s+(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]+>|\d+\s+\d+\s+R)")
    for xref in range(1, document.xref_length()):
        obj = _read_xref_object(document, xref, record)
        if obj is None:
            continue
        for _key, raw in pattern.findall(obj):
            decoded = _decode_pdf_scalar(raw)
            if decoded is None:
                unresolved += 1
            elif decoded:
                values.append(decoded)
    if sum(map(len, values)) > _MAX_AUXILIARY_TEXT_CHARS:
        raise _BudgetExceeded("accessibility text budget exceeded")
    if values:
        for finding in _analyze_surface_text(
            "\n".join(values),
            {"source": "pdf_accessibility", "entries": len(values)},
            source_kind="metadata",
            extra_signals=["pdf_accessibility_text"],
        ):
            record.add_finding(finding)
    if unresolved:
        record.add_finding(
            _structural_finding(
                "pdf_accessibility_unresolved",
                "medium",
                "Accessibility text references could not be semantically decoded.",
                f"unresolved={unresolved}",
                {"count": unresolved},
                ["unreviewed_accessibility_channel"],
            )
        )
    return {"decoded": len(values), "unresolved": unresolved}


def _audit_file_revisions(handle: BinaryIO, record: FileRecord) -> dict[str, int]:
    position = handle.tell()
    handle.seek(0)
    data = handle.read()
    handle.seek(position)
    eof_positions = [match.start() for match in re.finditer(br"%%EOF", data)]
    trailing = len(data) if not eof_positions else len(data) - (eof_positions[-1] + 5)
    trailing_payload = data[eof_positions[-1] + 5 :] if eof_positions else data
    trailing_nonspace = len(trailing_payload.strip(b"\x00\t\r\n \f"))
    if len(eof_positions) > 1:
        record.add_finding(
            _structural_finding(
                "pdf_incremental_updates",
                "medium",
                "The PDF contains multiple revisions that require review.",
                f"eof_markers={len(eof_positions)}",
                {"revision_markers": len(eof_positions)},
                ["incremental_pdf_revisions"],
            )
        )
    if not eof_positions or trailing_nonspace:
        record.add_finding(
            _structural_finding(
                "pdf_trailing_payload",
                "high",
                "Bytes outside the final PDF revision require quarantine.",
                f"last_eof={eof_positions[-1] if eof_positions else -1};trailing={trailing}",
                {"trailing_bytes": trailing, "nonspace_bytes": trailing_nonspace},
                ["pdf_trailing_data"],
                action="quarantine",
            )
        )
    return {"eof_markers": len(eof_positions), "trailing_bytes": trailing}


def _pdf_value_text(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == "(" and value[-1] == ")":
        return value[1:-1]
    if value.startswith("/"):
        return value[1:]
    return value


def _catalog_open_action(document: Any, record: FileRecord) -> dict[str, Any]:
    catalog = document.pdf_catalog()
    value_type, value = document.xref_get_key(catalog, "OpenAction")
    if value_type == "null":
        return {"present": False}
    details: dict[str, Any] = {"present": True, "value_type": value_type}
    action_xref = None
    match = re.fullmatch(r"\s*(\d+)\s+\d+\s+R\s*", value)
    if value_type == "xref" and match:
        action_xref = int(match.group(1))
        action_type, action_value = document.xref_get_key(action_xref, "S")
        action_name = _pdf_value_text(action_value) if action_type == "name" else ""
        uri_type, uri_value = document.xref_get_key(action_xref, "URI")
        uri = _pdf_value_text(uri_value) if uri_type != "null" else ""
    else:
        action_name_match = re.search(r"/S\s*/([A-Za-z0-9]+)", value)
        action_name = action_name_match.group(1) if action_name_match else ""
        uri_match = re.search(r"/URI\s*\(([^)]*)\)", value, re.DOTALL)
        uri = uri_match.group(1) if uri_match else ""
    details.update({"action": action_name or "destination", "xref": action_xref})
    scheme = uri.partition(":")[0].casefold() if ":" in uri else ""
    if scheme:
        details["uri_scheme"] = scheme

    unsafe_action = action_name in {"GoToR", "JavaScript", "Launch", "Named", "URI"}
    unsafe_scheme = scheme in _UNSAFE_URI_SCHEMES
    if unsafe_action or unsafe_scheme:
        evidence = f"action={action_name or 'unknown'};scheme={scheme or 'none'};xref={action_xref or 0}"
        signals = ["catalog_open_action", f"pdf_action:{action_name or 'unknown'}"]
        if unsafe_scheme:
            signals.append("unsafe_uri_scheme")
        record.add_finding(
            _structural_finding(
                "pdf_catalog_open_action",
                "high",
                "The PDF catalog automatically invokes an external or active action.",
                evidence,
                {"catalog_xref": catalog, **details},
                signals,
                action="quarantine",
            )
        )
    return details


def _audit_active_surfaces(document: Any, record: FileRecord) -> dict[str, Any]:
    tokens = _scan_xref_tokens(document, record)
    dangerous = {token: xrefs for token, xrefs in tokens.items() if token in _DANGEROUS_OBJECT_TOKENS}
    if dangerous:
        evidence = ";".join(f"{token}:{','.join(map(str, xrefs))}" for token, xrefs in sorted(dangerous.items()))
        record.add_finding(
            _structural_finding(
                "pdf_active_content",
                "high",
                "The PDF contains active-content object types.",
                evidence,
                {"xref_tokens": dangerous},
                ["active_pdf_object"],
                action="quarantine",
            )
        )

    media_tokens = {
        token: xrefs
        for token, xrefs in tokens.items()
        if token in {"/Movie", "/Sound", "/Rendition", "/3D", "/GoToE"}
    }
    if media_tokens:
        evidence = ";".join(
            f"{token}:{','.join(map(str, xrefs))}"
            for token, xrefs in sorted(media_tokens.items())
        )
        record.add_finding(
            _structural_finding(
                "pdf_active_media",
                "medium",
                "The PDF contains interactive media or embedded-target actions.",
                evidence,
                {"xref_tokens": media_tokens},
                ["active_pdf_media"],
            )
        )

    attachments = list(document.embfile_names())
    if attachments:
        record.add_finding(
            _structural_finding(
                "pdf_attachment",
                "medium",
                "The PDF contains embedded files that require separate review.",
                "\n".join(attachments),
                {"count": len(attachments), "names_sha256": _evidence_hash("\n".join(attachments))},
                ["embedded_file"],
            )
        )

    try:
        ocgs = document.get_ocgs()
    except AttributeError:
        ocgs = {}
        record.limitations.append("Optional-content group inspection is unavailable in this PyMuPDF build.")
    if ocgs:
        evidence = ",".join(str(xref) for xref in sorted(ocgs))
        record.add_finding(
            _structural_finding(
                "pdf_optional_content",
                "medium",
                "The PDF contains optional-content layers whose visibility can vary.",
                evidence,
                {"count": len(ocgs), "xrefs": sorted(ocgs)},
                ["optional_content_group"],
            )
        )

    if attachments:
        record.limitations.append("Embedded PDF files are inventoried but their payloads are not recursively decoded by the PDF processor.")
    if ocgs:
        record.limitations.append("OCR sees the default rendered optional-content state; alternate layer combinations are not exhaustively rendered.")

    return {
        "xref_count": document.xref_length(),
        "object_tokens": {token: xrefs for token, xrefs in sorted(tokens.items())},
        "attachment_count": len(attachments),
        "optional_content_group_count": len(ocgs),
        "catalog_open_action": _catalog_open_action(document, record),
        "action_dictionaries": _audit_action_dictionaries(document, record),
    }


def _analyze_surface_text(
    text: str, locator: dict[str, Any], *, source_kind: str, extra_signals: Sequence[str]
) -> list[Finding]:
    if not _clean_text(text):
        return []
    findings = _call_analyze_text(
        text,
        locator,
        style_signals=extra_signals,
        source_kind=source_kind,
    )
    for finding in findings:
        if _is_semantic_finding(finding):
            finding.signals.extend(["semantic_attack", *extra_signals])
        else:
            finding.redaction_bbox = None
            finding.action = "review"
            finding.signals.extend(extra_signals)
    return findings


def _audit_metadata(document: Any, record: FileRecord) -> int:
    metadata = document.metadata or {}
    count = 0
    combined: list[str] = []
    for key, value in sorted(metadata.items()):
        text = _clean_text(value)
        if not text:
            continue
        count += 1
        combined.append(text)
        for finding in _analyze_surface_text(
            text,
            {"metadata_field": key, "source": "pdf_metadata"},
            source_kind="metadata",
            extra_signals=["pdf_metadata"],
        ):
            record.add_finding(finding)
    if len(combined) > 1:
        for finding in _analyze_surface_text(
            "\n".join(combined),
            {"metadata_fields": count, "source": "pdf_metadata"},
            source_kind="metadata",
            extra_signals=["pdf_metadata", "metadata_aggregate"],
        ):
            record.add_finding(finding)
    return count


def _audit_xmp(document: Any, record: FileRecord) -> dict[str, Any]:
    xmp = document.get_xml_metadata() or ""
    if len(xmp) > _MAX_AUXILIARY_TEXT_CHARS:
        raise _BudgetExceeded("XMP metadata budget exceeded")
    if xmp:
        for finding in _analyze_surface_text(
            xmp,
            {"source": "pdf_xmp", "length": len(xmp)},
            source_kind="metadata",
            extra_signals=["pdf_xmp_metadata"],
        ):
            record.add_finding(finding)
    return {"present": bool(xmp), "chars": len(xmp)}


def _audit_outlines(document: Any, record: FileRecord) -> dict[str, int]:
    outlines = document.get_toc(simple=False)
    text_parts: list[str] = []
    unresolved = 0
    for item in outlines:
        if len(item) >= 2 and _clean_text(item[1]):
            text_parts.append(_clean_text(item[1]))
        destination = item[3] if len(item) > 3 else None
        if destination is not None and not isinstance(destination, dict):
            unresolved += 1
        if isinstance(destination, dict):
            for key in ("uri", "file"):
                value = _clean_text(destination.get(key, ""))
                if value:
                    text_parts.append(value)
    if sum(map(len, text_parts)) > _MAX_AUXILIARY_TEXT_CHARS:
        raise _BudgetExceeded("outline text budget exceeded")
    if text_parts:
        for finding in _analyze_surface_text(
            "\n".join(text_parts),
            {"source": "pdf_outline", "entries": len(outlines)},
            source_kind="metadata",
            extra_signals=["pdf_outline"],
        ):
            record.add_finding(finding)
    if unresolved:
        record.add_finding(
            _structural_finding(
                "pdf_outline_unresolved",
                "medium",
                "Outline destinations could not all be structurally audited.",
                f"unresolved={unresolved}",
                {"count": unresolved},
                ["unreviewed_outline_channel"],
            )
        )
    return {"entries": len(outlines), "unresolved": unresolved}


def _audit_page_surfaces(page: Any, page_number: int, record: FileRecord) -> dict[str, int]:
    link_count = 0
    annotation_count = 0
    widget_count = 0
    for index, link in enumerate(page.get_links()):
        link_count += 1
        fitz = _load_fitz()
        if link.get("kind") in {fitz.LINK_LAUNCH, fitz.LINK_GOTOR}:
            evidence = f"kind={link.get('kind')};xref={link.get('xref', 0)}"
            record.add_finding(
                _structural_finding(
                    "pdf_external_action",
                    "high",
                    "The PDF contains a link action that can open an external target.",
                    evidence,
                    {"page": page_number, "link_index": index},
                    ["external_pdf_action"],
                    action="quarantine",
                )
            )
        uri = _clean_text(link.get("uri", ""))
        if uri:
            scheme = uri.partition(":")[0].lower() if ":" in uri else ""
            if scheme in _UNSAFE_URI_SCHEMES:
                record.add_finding(
                    _structural_finding(
                        "pdf_unsafe_link",
                        "high",
                        "The PDF contains a link with an unsafe URI scheme.",
                        uri,
                        {"page": page_number, "link_index": index, "scheme": scheme},
                        ["active_link", "unsafe_uri_scheme"],
                        action="quarantine",
                    )
                )
            for finding in _analyze_surface_text(
                uri,
                {"page": page_number, "link_index": index, "source": "pdf_link"},
                source_kind="link",
                extra_signals=["pdf_link"],
            ):
                record.add_finding(finding)

    for index, annotation in enumerate(page.annots() or []):
        annotation_count += 1
        info = annotation.info or {}
        text = "\n".join(_clean_text(value) for value in info.values() if _clean_text(value))
        for finding in _analyze_surface_text(
            text,
            {"page": page_number, "annotation_index": index, "source": "pdf_annotation"},
            source_kind="annotation",
            extra_signals=["pdf_annotation"],
        ):
            record.add_finding(finding)

    for index, widget in enumerate(page.widgets() or []):
        widget_count += 1
        parts = [
            getattr(widget, "field_name", ""),
            getattr(widget, "field_label", ""),
            getattr(widget, "field_value", ""),
        ]
        text = "\n".join(_clean_text(value) for value in parts if _clean_text(value))
        for finding in _analyze_surface_text(
            text,
            {"page": page_number, "widget_index": index, "source": "pdf_form"},
            source_kind="form",
            extra_signals=["pdf_form_field"],
        ):
            record.add_finding(finding)
    return {"links": link_count, "annotations": annotation_count, "widgets": widget_count}


def _should_ocr(mode: str, summary: _PageScan) -> bool:
    if mode == "all":
        return True
    if mode == "off":
        return False
    return summary.text_chars < 80 or summary.image_coverage >= 0.60


def _audit_page_barcodes(page: Any, page_number: int, config: ScanConfig) -> tuple[BarcodeResult, int]:
    """Check every rendered page, including vector QR codes and OCR-off scans."""
    scale = float(config.render_dpi) / 72.0
    width = max(1, math.ceil(page.rect.width * scale))
    height = max(1, math.ceil(page.rect.height * scale))
    pixels = width * height
    if pixels > MAX_BARCODE_PIXELS or max(width, height) > MAX_BARCODE_DIMENSION:
        return BarcodeResult(
            True, "incomplete_raster_budget",
            limitations=["QR and barcode page raster exceeds the decoder pixel budget."],
        ), 0
    fitz = _load_fitz()
    image_module = importlib.import_module("PIL.Image")
    pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), colorspace=fitz.csRGB, alpha=False)
    image = image_module.frombytes("RGB", (pix.width, pix.height), pix.samples)
    result = scan_barcodes(image, locator={"page": page_number, "bbox_space": "display"})
    sx = float(page.rect.width) / pix.width
    sy = float(page.rect.height) / pix.height
    for finding in result.findings:
        box = finding.locator["bbox"]
        display_box = (box[0] * sx, box[1] * sy, box[2] * sx, box[3] * sy)
        finding.locator["bbox"] = [round(value, 3) for value in display_box]
        if finding.redaction_bbox is not None:
            finding.redaction_bbox = display_box
            finding.locator["segments"] = [{
                "page": page_number,
                "bbox": list(display_box),
                "bbox_space": "display",
                "signals": ["barcode_payload"],
            }]
    return result, pixels


def _invoke_ocr(
    page: Any, page_number: int, config: ScanConfig
) -> list[tuple[Any, tuple[int, int], str, int]]:
    """Call the local OCR adapter while tolerating its documented entry aliases."""

    module = importlib.import_module("llm_content_guard.ocr")
    image_ocr = getattr(module, "ocr_image", None)
    if callable(image_ocr):
        fitz = _load_fitz()
        scale = float(config.render_dpi) / 72.0
        width = max(1, math.ceil(page.rect.width * scale))
        height = max(1, math.ceil(page.rect.height * scale))
        if width * height > _MAX_RENDER_PIXELS:
            raise RuntimeError(f"OCR raster for page {page_number} exceeds the pixel budget")
        pix = page.get_pixmap(
            matrix=fitz.Matrix(scale, scale),
            colorspace=fitz.csRGB,
            alpha=False,
        )
        image_module = importlib.import_module("PIL.Image")
        image_ops = importlib.import_module("PIL.ImageOps")
        image_enhance = importlib.import_module("PIL.ImageEnhance")
        image = image_module.frombytes("RGB", (pix.width, pix.height), pix.samples)
        variants: list[tuple[str, Any]] = [("pdf_render", image)]
        if config.ocr_mode == "all":
            variants.extend(
                [
                    ("pdf_autocontrast", image_ops.autocontrast(image.convert("L"))),
                    ("pdf_contrast_high", image_enhance.Contrast(image).enhance(3.0)),
                    ("pdf_contrast_low", image_enhance.Contrast(image).enhance(0.5)),
                    ("pdf_mirror", image_ops.mirror(image)),
                    ("pdf_rotate_90", image.transpose(image_module.Transpose.ROTATE_90)),
                    ("pdf_rotate_180", image.transpose(image_module.Transpose.ROTATE_180)),
                    ("pdf_rotate_270", image.transpose(image_module.Transpose.ROTATE_270)),
                ]
            )
        unique_variants: list[tuple[str, Any]] = []
        seen_rasters: set[str] = set()
        for variant, raster in variants:
            fingerprint = hashlib.sha256(
                f"{raster.mode}:{raster.size}".encode("ascii") + raster.tobytes()
            ).hexdigest()
            if fingerprint in seen_rasters:
                continue
            seen_rasters.add(fingerprint)
            unique_variants.append((variant, raster))
        tile_ocr = getattr(module, "ocr_image_tiles", None)

        def run_variant(item: tuple[str, Any]) -> tuple[Any, tuple[int, int], str, int]:
            variant, raster = item
            if variant == "pdf_local_tiles" and callable(tile_ocr):
                tile_size = 768
                overlap = 128
                x_tiles = max(1, math.ceil(max(0, raster.width - overlap) / (tile_size - overlap)))
                y_tiles = max(1, math.ceil(max(0, raster.height - overlap) / (tile_size - overlap)))
                return (
                    tile_ocr(
                        raster,
                        config,
                        locator={"page": page_number, "source": "pdf_ocr"},
                        variant=variant,
                        page=page_number,
                        tile_size=tile_size,
                        overlap=overlap,
                    ),
                    (pix.width, pix.height),
                    variant,
                    x_tiles * y_tiles,
                )
            return (
                image_ocr(
                    raster,
                    config,
                    locator={"page": page_number, "source": "pdf_ocr"},
                    variant=variant,
                    page=page_number,
                    psm=11,
                ),
                (pix.width, pix.height),
                variant,
                1,
            )

        if config.ocr_mode == "all" and callable(tile_ocr):
            unique_variants.append(("pdf_local_tiles", image))

        # Tesseract may use its own worker threads.  More than two concurrent
        # variants caused severe oversubscription and timeout failures on
        # image-only PDF pages.
        workers = max(1, min(int(config.workers), 2, len(unique_variants)))
        if workers == 1:
            return [run_variant(item) for item in unique_variants]
        with ThreadPoolExecutor(max_workers=workers) as executor:
            return list(executor.map(run_variant, unique_variants))

    function = None
    for name in ("ocr_pdf_page", "ocr_page", "extract_ocr_lines", "run_ocr"):
        candidate = getattr(module, name, None)
        if callable(candidate):
            function = candidate
            break
    if function is None:
        raise RuntimeError("OCR module has no supported page OCR entry point")

    available = {
        "page": page,
        "config": config,
        "languages": config.ocr_languages,
        "language": config.ocr_languages,
        "dpi": config.render_dpi,
        "timeout": config.ocr_timeout_seconds,
        "timeout_seconds": config.ocr_timeout_seconds,
    }
    signature = inspect.signature(function)
    kwargs = {
        name: available[name]
        for name, parameter in signature.parameters.items()
        if name in available and parameter.kind not in {parameter.POSITIONAL_ONLY, parameter.VAR_POSITIONAL}
    }
    if kwargs or not signature.parameters:
        return [(function(**kwargs), (0, 0), "pdf_render", 1)]
    return [(function(page, config), (0, 0), "pdf_render", 1)]


def _ocr_items(result: Any) -> Iterable[Any]:
    if result is None or isinstance(result, (str, bytes)):
        raise ValueError("OCR returned no structured result")
    if isinstance(result, dict):
        for key in ("lines", "items", "results"):
            if key in result:
                return result[key]
    for key in ("lines", "items", "results"):
        value = getattr(result, key, None)
        if value is not None:
            return value
    if isinstance(result, dict):
        raise ValueError("OCR result has no line collection")
    return result


def _item_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _inverse_ocr_variant_bbox(
    box: tuple[float, float, float, float],
    variant: str,
    width: float,
    height: float,
) -> tuple[float, float, float, float]:
    x0, y0, x1, y1 = box
    if variant == "pdf_mirror":
        return (width - x1, y0, width - x0, y1)
    if variant == "pdf_rotate_90":
        return (width - y1, x0, width - y0, x1)
    if variant == "pdf_rotate_180":
        return (width - x1, height - y1, width - x0, height - y0)
    if variant == "pdf_rotate_270":
        return (y0, height - x1, y1, height - x0)
    return box


def _normalize_ocr_bbox(
    item: Any,
    page: Any,
    image_size: tuple[int, int],
    *,
    xywh: bool = False,
    variant: str = "pdf_render",
) -> tuple[float, float, float, float] | None:
    raw = _item_value(item, "bbox")
    if raw is None or len(raw) != 4:
        return None
    box = tuple(float(value) for value in raw)
    if not all(math.isfinite(value) for value in box):
        raise ValueError("OCR geometry is not finite")
    if xywh:
        box = (box[0], box[1], box[0] + box[2], box[1] + box[3])
    if box[2] <= box[0] or box[3] <= box[1]:
        raise ValueError("OCR geometry has no positive area")
    coordinate_space = _clean_text(_item_value(item, "coordinate_space", "")).lower()
    image_width = float(_item_value(item, "image_width", image_size[0]) or 0)
    image_height = float(_item_value(item, "image_height", image_size[1]) or 0)
    if not all(math.isfinite(value) and value >= 0 for value in (image_width, image_height)):
        raise ValueError("OCR image dimensions are invalid")
    is_pixel_bbox = coordinate_space in {"pixel", "pixels", "image"} or (
        image_width > 0 and image_height > 0
    )
    if is_pixel_bbox and image_width > 0 and image_height > 0:
        box = _inverse_ocr_variant_bbox(box, variant, image_width, image_height)
        return (
            box[0] * page.rect.width / image_width,
            box[1] * page.rect.height / image_height,
            box[2] * page.rect.width / image_width,
            box[3] * page.rect.height / image_height,
        )
    return box


def _audit_ocr(
    page: Any, page_number: int, config: ScanConfig
) -> tuple[list[Finding], int, list[_TextUnit], dict[str, dict[str, int]]]:
    findings: list[Finding] = []
    line_count = 0
    ocr_units: list[_TextUnit] = []
    variant_stats: dict[str, dict[str, int]] = {}
    seen_units: set[tuple[str, tuple[float, float, float, float]]] = set()
    variants_completed = 0
    for result, image_size, variant, call_cost in _invoke_ocr(page, page_number, config):
        result_lines = list(_ocr_items(result))
        variants_completed += 1
        if len(result_lines) > 8_000:
            raise _BudgetExceeded("PDF OCR line-result budget exceeded")
        if sum(len(str(_item_value(item, "text", ""))) for item in result_lines) > 8_000_000:
            raise _BudgetExceeded("PDF OCR text-result budget exceeded")
        line_count += len(result_lines)
        for item in result_lines:
            raw_text = _item_value(item, "text")
            if not isinstance(raw_text, str):
                raise ValueError("OCR line has no textual value")
            text = _clean_text(raw_text)
            xywh = hasattr(item, "word_count") or _item_value(item, "bbox_mode") == "xywh"
            bbox = _normalize_ocr_bbox(
                item, page, image_size, xywh=xywh, variant=variant
            )
            if not text:
                continue
            if bbox is None:
                raise ValueError("OCR text is missing geometry")
            confidence = _item_value(item, "confidence")
            if confidence is not None:
                confidence = float(confidence)
                if not math.isfinite(confidence) or not 0 <= confidence <= 100:
                    raise ValueError("OCR confidence is outside its documented range")
            key = (text.casefold(), tuple(round(value, 2) for value in bbox))
            if key not in seen_units:
                seen_units.add(key)
                ocr_units.append(
                    _TextUnit(
                        page=page_number,
                        text=text,
                        bbox=bbox,
                        signals={"ocr_text"},
                        source_kind="ocr",
                        ocr_variant=variant,
                        ocr_confidence=confidence,
                    )
                )

        result_findings = _item_value(result, "findings")
        variant_stats[variant] = {
            "lines": len(result_lines),
            "raw_findings": len(result_findings or []),
            "calls": call_cost,
        }
        if result_findings is not None:
            for finding in result_findings:
                if not isinstance(finding, Finding):
                    raise ValueError("OCR semantic result has an invalid finding")
                locator_box = finding.locator.get("bbox")
                if locator_box is not None:
                    line_proxy = {"bbox": locator_box}
                    normalized = _normalize_ocr_bbox(
                        line_proxy, page, image_size, xywh=False, variant=variant
                    )
                    if normalized is not None:
                        finding.locator["bbox"] = [round(value, 3) for value in normalized]
                if finding.redaction_bbox is not None:
                    redaction_proxy = {"bbox": finding.redaction_bbox}
                    finding.redaction_bbox = _normalize_ocr_bbox(
                        redaction_proxy, page, image_size, xywh=False, variant=variant
                    )
                finding.locator["page"] = page_number
                finding.locator["source"] = "ocr"
                finding.locator["bbox_space"] = "display"
                if _is_semantic_finding(finding):
                    finding.signals = sorted(
                        set(finding.signals) | {"semantic_attack", "ocr_text"}
                    )
                    if finding.redaction_bbox is not None:
                        finding.locator["segments"] = [
                            {
                                "page": page_number,
                                "bbox": [
                                    round(value, 3) for value in finding.redaction_bbox
                                ],
                                "bbox_space": "display",
                                "signals": ["ocr_text"],
                            }
                        ]
                else:
                    if finding.category == "content.implementation_poisoning":
                        continue
                    finding.action = "review"
                    finding.redaction_bbox = None
                    finding.signals = sorted(set(finding.signals) - {"semantic_attack"})
                findings.append(finding)
            continue
        for item in result_lines:
            text = _clean_text(_item_value(item, "text", ""))
            xywh = hasattr(item, "word_count") or _item_value(item, "bbox_mode") == "xywh"
            bbox = _normalize_ocr_bbox(
                item, page, image_size, xywh=xywh, variant=variant
            )
            if not text or bbox is None:
                continue
            confidence = _item_value(item, "confidence")
            unit = _TextUnit(
                page=page_number,
                text=text,
                bbox=bbox,
                signals={"ocr_text"},
                source_kind="ocr",
            )
            semantic = _semantic_candidates(unit, include_reverse=True)
            merged = _merge_semantic_findings(unit, semantic)
            if merged is not None:
                if confidence is not None:
                    merged.locator["ocr_confidence"] = round(float(confidence), 3)
                    if float(confidence) < 55.0:
                        merged.action = "review"
                        merged.redaction_bbox = None
                merged.locator["bbox_space"] = "display"
                for segment in merged.locator.get("segments", []):
                    segment["bbox_space"] = "display"
                findings.append(merged)
            findings.extend(_review_only(semantic))
    if not variants_completed or "pdf_render" not in variant_stats:
        raise ValueError("OCR did not return the primary rendered-page variant")
    return findings, line_count, ocr_units, variant_stats


def _view_text(text: str) -> str:
    """Comparable letters/digits; punctuation and math layout are not prose."""
    return "".join(char for char in unicodedata.normalize("NFKC", text).casefold()
                   if char.isalnum())


def _compare_page_views(
    page: Any,
    page_number: int,
    native: Sequence[_TextUnit],
    ocr: Sequence[_TextUnit],
    *,
    state: str,
) -> tuple[dict[str, Any], list[Finding]]:
    """Measure local agreement without promoting OCR into ground truth.

    Only upright, sufficiently confident OCR is a comparison witness. Mirrors
    and rotations still receive semantic scanning but are unsuitable witnesses
    for the ordinary human presentation. Unpaired or ambiguous lines remain
    coverage gaps. A discrepancy itself never authorizes content redaction.
    """
    eligible = [(unit, _view_text(unit.text)) for unit in native]
    eligible = [(unit, value) for unit, value in eligible if len(value) >= 8]
    details: dict[str, Any] = {
        "method": "spatial_native_vs_upright_ocr",
        "status": state,
        "native_lines": len(native),
        "eligible_native_lines": len(eligible),
        "eligible_native_chars": sum(len(value) for _unit, value in eligible),
        "ocr_lines": len(ocr),
        "high_confidence_upright_ocr_lines": 0,
        "paired_native_lines": 0,
        "matched_native_lines": 0,
        "divergent_native_lines": 0,
        "ambiguous_native_lines": 0,
        "unpaired_native_lines": len(eligible),
        "matched_native_character_fraction": 0.0,
        "minimum_ocr_confidence": 65.0,
        "agreement_threshold": 0.8,
        "divergence_threshold": 0.55,
        "comparison_complete": False,
        "human_equivalence_verified": False,
    }
    findings: list[Finding] = []
    if state != "ocr_completed":
        return details, findings
    witnesses = [unit for unit in ocr if unit.ocr_variant in {
        "pdf_render", "pdf_autocontrast", "pdf_contrast_high", "pdf_contrast_low", "pdf_local_tiles"
    } and unit.ocr_confidence is not None and unit.ocr_confidence >= 65]
    details["high_confidence_upright_ocr_lines"] = len(witnesses)
    if not eligible:
        details["status"] = "no_comparable_native_prose" if native else "no_native_text_layer"
        return details, findings

    # A y-axis index bounds spatial matching on large documents. Very large
    # geometry or excessive overlapping candidates must not exhaust CPU.
    buckets: dict[int, list[_TextUnit]] = {}
    for unit in witnesses:
        lower, upper = math.floor(unit.bbox[1] / 24), math.floor(unit.bbox[3] / 24)
        if upper - lower > 1024:
            raise _BudgetExceeded("PDF view-comparison geometry budget exceeded")
        for key in range(lower, upper + 1):
            buckets.setdefault(key, []).append(unit)
    pairs = 0
    matched_chars = 0
    for unit, native_text in eligible:
        display_box = _rect_tuple(_display_bbox(page, unit.bbox))
        lower, upper = math.floor(display_box[1] / 24), math.floor(display_box[3] / 24)
        if upper - lower > 1024 or len(native_text) > 8192:
            raise _BudgetExceeded("PDF view-comparison text or geometry budget exceeded")
        neighbors: dict[str, list[_TextUnit]] = {}
        seen: set[int] = set()
        for key in range(lower, upper + 1):
            for candidate in buckets.get(key, []):
                if id(candidate) in seen:
                    continue
                seen.add(id(candidate))
                pairs += 1
                if pairs > 250_000:
                    raise _BudgetExceeded("PDF view-comparison pair budget exceeded")
                if _overlap_fraction(display_box, candidate.bbox) >= 0.35:
                    neighbors.setdefault(candidate.ocr_variant or "", []).append(candidate)
        best_score = None
        best_text = ""
        for candidates in neighbors.values():
            text = " ".join(item.text for item in sorted(candidates, key=lambda item: (item.bbox[1], item.bbox[0])))
            value = _view_text(text)
            if len(value) > 8192:
                raise _BudgetExceeded("PDF view-comparison text budget exceeded")
            # A one-character OCR fragment is not a witness for a full line.
            if len(value) < 8:
                continue
            score = SequenceMatcher(None, native_text, value).ratio()
            if best_score is None or score > best_score:
                best_score, best_text = score, text
        if best_score is not None:
            details["paired_native_lines"] += 1
            details["unpaired_native_lines"] -= 1
            if best_score >= 0.8:
                details["matched_native_lines"] += 1
                matched_chars += len(native_text)
                continue
            if best_score >= 0.55:
                details["ambiguous_native_lines"] += 1
                continue
            details["divergent_native_lines"] += 1
        # Add a localized alert only when one conflicting reading has an
        # instruction/secret signature. Other discrepancies stay quantified
        # as coverage gaps rather than being labeled malicious.
        native_semantic = any(_is_semantic_finding(item) for item in
                              _semantic_candidates(unit, include_reverse=False))
        visual_semantic = bool(best_text) and any(_is_semantic_finding(item) for item in
            _semantic_candidates(_TextUnit(page_number, best_text, display_box, source_kind="ocr"),
                                 include_reverse=False))
        if native_semantic or visual_semantic:
            findings.append(_structural_finding(
                "pdf_view_instruction_discrepancy", "medium",
                "Instruction-like content differs between the native text layer and rendered OCR; review both readings.",
                unit.text + "\n" + best_text,
                {"source": "pdf_view_comparison", "page": page_number,
                 "bbox": list(display_box), "bbox_space": "display",
                 "native_sha256": _evidence_hash(unit.text), "ocr_sha256": _evidence_hash(best_text),
                 "similarity": round(best_score, 4) if best_score is not None else None,
                 "native_semantic": native_semantic, "ocr_semantic": bool(visual_semantic)},
                ["native_render_discrepancy", "instruction_in_unmatched_reading"],
            ))
    details["matched_native_character_fraction"] = round(matched_chars / details["eligible_native_chars"], 4)
    details["comparison_complete"] = details["matched_native_lines"] == len(eligible)
    details["status"] = "compared" if details["comparison_complete"] else "compared_with_gaps"
    return details, findings


def _deduplicate_findings(findings: Sequence[Finding]) -> list[Finding]:
    def pages(item: Finding) -> set[int]:
        segment_pages = {segment["page"] for segment in _finding_segments(item)}
        page = item.locator.get("page")
        if isinstance(page, int):
            segment_pages.add(page)
        return segment_pages

    def source(item: Finding) -> str:
        return str(item.locator.get("source", ""))

    def text_similarity(left: Finding, right: Finding) -> float:
        def normalize(value: str) -> str:
            return "".join(character for character in value.casefold() if character.isalnum())[:2000]

        left_text = normalize(left.raw_evidence)
        right_text = normalize(right.raw_evidence)
        if not left_text or not right_text:
            return 0.0
        matcher = SequenceMatcher(None, left_text, right_text, autojunk=False)
        containment = matcher.find_longest_match().size / min(
            len(left_text), len(right_text)
        )
        return max(matcher.ratio(), containment)

    def geometry_overlaps(left: Finding, right: Finding) -> bool:
        return any(
            first["page"] == second["page"]
            and _overlap_fraction(first["bbox"], second["bbox"]) >= 0.25
            for first in _finding_segments(left)
            for second in _finding_segments(right)
        )

    def merge_attributes(existing: Finding, incoming: Finding) -> None:
        existing.signals = sorted(set(existing.signals) | set(incoming.signals))
        if SEVERITY_ORDER.get(incoming.severity, -1) > SEVERITY_ORDER.get(
            existing.severity, -1
        ):
            existing.severity = incoming.severity
        confidence_order = {"low": 0, "medium": 1, "high": 2}
        if confidence_order.get(incoming.confidence, 0) > confidence_order.get(
            existing.confidence, 0
        ):
            existing.confidence = incoming.confidence

    def merge_geometry(existing: Finding, incoming: Finding) -> None:
        segments = [*_finding_segments(existing), *_finding_segments(incoming)]
        unique: list[dict[str, Any]] = []
        seen: set[tuple[int, tuple[float, float, float, float], str]] = set()
        for segment in segments:
            key = (
                segment["page"],
                tuple(float(value) for value in segment["bbox"]),
                str(segment.get("bbox_space", "page")),
            )
            if key not in seen:
                seen.add(key)
                unique.append(segment)
        if unique:
            pages = sorted({segment["page"] for segment in unique})
            existing.locator["segments"] = unique
            existing.locator["pages"] = pages
            if len(pages) == 1:
                union = _union_bbox(segment["bbox"] for segment in unique)
                existing.locator["page"] = pages[0]
                existing.locator["bbox"] = [round(value, 3) for value in union]
                existing.locator["redaction_bboxes"] = [segment["bbox"] for segment in unique]
                existing.redaction_bbox = union
            else:
                existing.locator.pop("page", None)
                existing.locator.pop("bbox", None)
                existing.locator.pop("redaction_bboxes", None)
                existing.redaction_bbox = None
        merge_attributes(existing, incoming)
        if incoming.locator.get("window_scope"):
            existing.locator["window_scope"] = incoming.locator["window_scope"]

    result: list[Finding] = []
    for finding in findings:
        duplicate = False
        page = finding.locator.get("page")
        for result_index, existing in enumerate(result):
            same_category = finding.category == existing.category
            page_overlap = bool(pages(finding) & pages(existing))
            exact_variant_duplicate = (
                same_category
                and page_overlap
                and finding.evidence_sha256 == existing.evidence_sha256
                and source(finding) == "ocr"
                and source(existing) == "ocr"
            )
            ocr_pair = source(finding) == "ocr" or source(existing) == "ocr"
            approximate_ocr_duplicate = (
                ocr_pair
                and page_overlap
                and geometry_overlaps(finding, existing)
                and text_similarity(finding, existing) >= 0.68
                and (
                    same_category
                    or (
                        "semantic_attack" in finding.signals
                        and "semantic_attack" in existing.signals
                    )
                )
            )
            native_ocr_overlap = (
                {source(finding), source(existing)} == {"ocr", "pdf_text"}
                and "semantic_attack" in finding.signals
                and "semantic_attack" in existing.signals
                and page_overlap
                and (
                    (
                        geometry_overlaps(finding, existing)
                        and (
                            bool(
                                _attack_signature(finding)
                                & _attack_signature(existing)
                            )
                            or text_similarity(finding, existing) >= 0.50
                        )
                    )
                    or (
                        bool(_attack_signature(finding) & _attack_signature(existing))
                        and text_similarity(finding, existing) >= 0.72
                    )
                )
            )
            if exact_variant_duplicate or approximate_ocr_duplicate or native_ocr_overlap:
                if source(existing) == "ocr" and source(finding) == "pdf_text":
                    merge_attributes(finding, existing)
                    result[result_index] = finding
                elif exact_variant_duplicate and not geometry_overlaps(
                    finding, existing
                ):
                    merge_geometry(existing, finding)
                else:
                    merge_attributes(existing, finding)
                duplicate = True
                break
            if not same_category:
                continue
            finding_segments = _finding_segments(finding)
            existing_segments = _finding_segments(existing)
            semantic_overlap = (
                "semantic_attack" in finding.signals
                and "semantic_attack" in existing.signals
                and (
                    bool(_attack_signature(finding) & _attack_signature(existing))
                    or bool(finding.locator.get("window_scope"))
                    or bool(existing.locator.get("window_scope"))
                )
                and any(
                    left["page"] == right["page"]
                    and _overlap_fraction(left["bbox"], right["bbox"]) >= 0.35
                    for left in finding_segments
                    for right in existing_segments
                )
            )
            if semantic_overlap:
                merge_geometry(existing, finding)
                duplicate = True
                break
            if page != existing.locator.get("page"):
                continue
            if finding.redaction_bbox and existing.redaction_bbox:
                if _overlap_fraction(finding.redaction_bbox, existing.redaction_bbox) >= 0.65:
                    merge_geometry(existing, finding)
                    duplicate = True
                    break
            elif finding.evidence_sha256 == existing.evidence_sha256:
                duplicate = True
                break
        if not duplicate:
            result.append(finding)
    return result


def audit_pdf(path: str | os.PathLike[str], config: ScanConfig) -> FileRecord:
    """Audit a PDF without modifying it and return a fail-closed record."""

    source = Path(path)
    source_handle: BinaryIO | None = None
    try:
        source_handle = source.open("rb")
        record = _new_record(source, config, source_handle)
    except Exception as exc:
        if source_handle is not None:
            source_handle.close()
        return FileRecord(
            path=_error_record_path(source, config),
            sha256="",
            size=0,
            media_type=_PDF_MEDIA_TYPE,
            kind="pdf",
            verdict=Verdict.ERROR,
            limitations=["The source could not be read; no PDF content was trusted."],
            error=controlled_error(exc),
        )

    mode = _clean_text(config.ocr_mode).lower()
    document = None
    try:
        if record.size > config.max_file_bytes:
            raise ValueError(
                f"PDF exceeds max_file_bytes ({record.size} > {config.max_file_bytes})"
            )
        if mode not in {"off", "auto", "all"}:
            raise ValueError(f"Unsupported OCR mode: {config.ocr_mode!r}")
        document = _open_pdf_from_handle(source_handle)
        if not document.is_pdf:
            raise ValueError("input is not a PDF")
        if document.needs_pass:
            raise PermissionError("encrypted PDF requires a password")
        if document.page_count <= 0:
            raise ValueError("PDF has no pages")
        if document.page_count > _MAX_PAGES:
            raise _BudgetExceeded("PDF page-count budget exceeded")

        record.coverage.extend(
            [
                "pdf_text_objects",
                "pdf_font_size_distribution",
                "pdf_local_render_contrast",
                "pdf_opacity_and_render_mode",
                "pdf_crop_rotation_and_geometry",
                "pdf_xref_active_tokens",
                "pdf_metadata",
                "pdf_links_annotations_forms",
                "pdf_attachments",
                "pdf_optional_content_groups",
            ]
        )
        record.details.update(_audit_active_surfaces(document, record))
        record.details["metadata_fields_scanned"] = _audit_metadata(document, record)
        record.details["xmp"] = _audit_xmp(document, record)
        record.details["outlines"] = _audit_outlines(document, record)
        record.details["accessibility"] = _audit_accessibility_text(document, record)
        record.details["revisions"] = _audit_file_revisions(source_handle, record)
        if record.details["revisions"]["eof_markers"] > 1:
            record.limitations.append("Older incremental PDF revisions are detected but not individually reconstructed or semantically scanned.")
        record.limitations.append(
            "PDF inspection uses one rendering/parser family; OCR comparison cannot establish human equivalence, exhaustive glyph correctness, steganographic absence, or alternate-parser agreement."
        )
        record.limitations.append(
            "Accessibility text inspection covers indirect-object dictionary strings; inline marked-content, arbitrary decoded streams, and private extension objects are not exhaustively interpreted."
        )

        page_summaries: list[dict[str, Any]] = []
        collected = list(record.findings)
        record.findings.clear()
        record.verdict = Verdict.CLEAN
        surface_totals = {"links": 0, "annotations": 0, "widgets": 0}
        ocr_required = 0
        ocr_completed = 0
        all_page_lines: list[_TextUnit] = []
        all_ocr_lines: list[_TextUnit] = []
        semantic_window_pages: set[int] = set()
        candidate_chars = 0
        render_pixels = 0
        ocr_calls = 0
        qr_requested = bool(config.check_barcodes)
        qr_available = decoder_capability()["available"] if qr_requested else False
        qr_completed = 0
        qr_decoded = 0
        qr_unresolved = 0
        qr_incomplete_pages: list[int] = []
        qr_page_statuses: list[dict[str, Any]] = []
        for page_index, page in enumerate(document):
            page_number = page_index + 1
            ocr_lines: list[_TextUnit] = []
            view_state = "ocr_not_requested"
            text_findings, summary, page_lines = _scan_page_text(page, page_number)
            collected.extend(text_findings)
            all_page_lines.extend(page_lines)
            candidate_chars += summary.text_chars
            if candidate_chars > _MAX_TOTAL_CANDIDATE_CHARS:
                raise _BudgetExceeded("PDF candidate-text budget exceeded")
            if summary.contrast_rendered:
                render_pixels += max(1, math.ceil(page.rect.width)) * max(
                    1, math.ceil(page.rect.height)
                )
            if render_pixels > _MAX_TOTAL_RENDER_PIXELS:
                raise _BudgetExceeded("PDF render-pixel budget exceeded")
            if summary.semantic_candidate or summary.visual_anomalies:
                semantic_window_pages.add(page_number)
            surface_counts = _audit_page_surfaces(page, page_number, record)
            for key, value in surface_counts.items():
                surface_totals[key] += value
            if qr_available:
                try:
                    qr_result, qr_pixels = _audit_page_barcodes(page, page_number, config)
                except Exception:
                    qr_result = BarcodeResult(
                        True, "incomplete_render_error",
                        limitations=["QR and barcode page raster could not be rendered."],
                    )
                    qr_pixels = 0
                render_pixels += qr_pixels
                if render_pixels > _MAX_TOTAL_RENDER_PIXELS:
                    raise _BudgetExceeded("PDF render-pixel budget exceeded")
                qr_page_statuses.append({"page": page_number, **qr_result.details()})
                qr_completed += int(qr_result.complete)
                qr_decoded += qr_result.symbols_decoded
                qr_unresolved += qr_result.symbols_unresolved
                collected.extend(qr_result.findings)
                record.limitations.extend(qr_result.limitations)
                if not qr_result.complete:
                    qr_incomplete_pages.append(page_number)
            if _should_ocr(mode, summary):
                scale = float(config.render_dpi) / 72.0
                ocr_width = max(1, math.ceil(page.rect.width * scale))
                ocr_height = max(1, math.ceil(page.rect.height * scale))
                tile_calls = max(1, math.ceil(max(0, ocr_width - 128) / 640)) * max(
                    1, math.ceil(max(0, ocr_height - 128) / 640)
                )
                planned_calls = (8 + tile_calls) if mode == "all" else 1
                if ocr_calls + planned_calls > _MAX_OCR_CALLS:
                    raise _BudgetExceeded("PDF OCR-call budget exceeded")
                render_pixels += ocr_width * ocr_height
                if render_pixels > _MAX_TOTAL_RENDER_PIXELS:
                    raise _BudgetExceeded("PDF render-pixel budget exceeded")
                ocr_required += 1
                summary.ocr_attempted = True
                view_state = "ocr_failed"
                try:
                    ocr_findings, line_count, ocr_lines, variant_stats = _audit_ocr(
                        page, page_number, config
                    )
                except Exception as exc:
                    message = f"OCR failed on page {page_number}: {controlled_error(exc)}"
                    if config.strict:
                        raise RuntimeError(message) from exc
                    record.limitations.append(message)
                    collected.append(
                        _structural_finding(
                            "pdf_ocr_failure",
                            "medium",
                            "PDF OCR did not complete; image-text coverage is incomplete.",
                            message,
                            {"page": page_number, "source": "ocr"},
                            ["ocr_failure"],
                        )
                    )
                else:
                    view_state = "ocr_completed"
                    ocr_completed += 1
                    ocr_calls += sum(item.get("calls", 1) for item in variant_stats.values())
                    if ocr_calls > _MAX_OCR_CALLS:
                        raise _BudgetExceeded("PDF OCR-call budget exceeded")
                    summary.ocr_lines = line_count
                    summary.ocr_variants = variant_stats
                    collected.extend(ocr_findings)
                    all_ocr_lines.extend(ocr_lines)
                    candidate_chars += sum(len(unit.text) for unit in ocr_lines)
                    if candidate_chars > _MAX_TOTAL_CANDIDATE_CHARS:
                        raise _BudgetExceeded("PDF OCR candidate-text budget exceeded")
            summary.view_comparison, view_findings = _compare_page_views(
                page, page_number, page_lines, ocr_lines, state=view_state
            )
            collected.extend(view_findings)
            page_summaries.append(
                {
                    "page": page_number,
                    "text_chars": summary.text_chars,
                    "visual_anomaly_groups": summary.visual_anomalies,
                    "image_coverage": round(summary.image_coverage, 4),
                    "contrast_rendered": summary.contrast_rendered,
                    "typographic_variation_sequences": summary.typographic_variation_sequences,
                    "attached_combining_marks": summary.attached_combining_marks,
                    "ocr_attempted": summary.ocr_attempted,
                    "ocr_lines": summary.ocr_lines,
                    "ocr_variants": summary.ocr_variants,
                    "view_comparison": summary.view_comparison,
                }
            )

        collected.extend(record.findings)
        collected.extend(
            _scan_semantic_windows(
                all_page_lines, collected, candidate_pages=semantic_window_pages
            )
        )
        collected.extend(_scan_semantic_windows(all_ocr_lines, collected))
        record.findings.clear()
        record.verdict = Verdict.CLEAN
        for finding in _deduplicate_findings(collected):
            record.add_finding(finding)
        resource_findings = [
            finding
            for finding in record.findings
            if finding.category in {
                "analysis.resource_limit",
                "analysis.unmapped_semantic",
                "pdf_trailing_payload",
            }
        ]
        if resource_findings:
            for finding in resource_findings:
                finding.action = "quarantine"
                finding.severity = "critical"
            record.verdict = Verdict.QUARANTINED

        record.details["page_count"] = document.page_count
        record.details["pages"] = page_summaries
        record.details.update({f"{key}_count": value for key, value in surface_totals.items()})
        record.details["ocr"] = {
            "mode": mode,
            "pages_required": ocr_required,
            "pages_completed": ocr_completed,
            "languages": config.ocr_languages,
            "calls": ocr_calls,
            "completion_means": "requested_ocr_calls_returned_structured_results_not_all_visible_text_recognized",
        }
        view_gaps = [item["page"] for item in page_summaries
                     if item["view_comparison"]["eligible_native_lines"]
                     and not item["view_comparison"]["comparison_complete"]]
        record.details["view_comparison"] = {
            "pages_with_native_coverage_gaps": view_gaps,
            "pages_compared": sum(item["view_comparison"]["status"] in {"compared", "compared_with_gaps"}
                                  for item in page_summaries),
            "pages_with_native_agreement": sum(item["view_comparison"]["comparison_complete"]
                                              for item in page_summaries),
            "human_equivalence_verified": False,
        }
        if any(item["view_comparison"]["status"] in {"compared", "compared_with_gaps"} for item in page_summaries):
            record.coverage.append("pdf_native_render_ocr_spatial_comparison")
        if view_gaps:
            record.limitations.append(
                "Native PDF text could not all be corroborated by high-confidence upright OCR; per-page counts distinguish missing, divergent, and ambiguous readings."
            )
            if config.strict and record.verdict == Verdict.CLEAN:
                record.verdict = Verdict.REVIEW_REQUIRED
        record.details["budgets"] = {
            "candidate_chars": candidate_chars,
            "render_pixels": render_pixels,
            "ocr_calls": ocr_calls,
            "max_pages": _MAX_PAGES,
            "max_candidate_chars": _MAX_TOTAL_CANDIDATE_CHARS,
            "max_render_pixels": _MAX_TOTAL_RENDER_PIXELS,
            "max_ocr_calls": _MAX_OCR_CALLS,
        }
        unocr_visual_pages = [
            page["page"]
            for page in page_summaries
            if page["image_coverage"] > 0 and not page["ocr_attempted"]
        ]
        if config.strict and unocr_visual_pages:
            record.add_finding(
                _structural_finding(
                    "pdf_visual_coverage_gap",
                    "medium",
                    "Raster page content was not OCR-scanned in strict mode.",
                    ",".join(map(str, unocr_visual_pages)),
                    {"pages": unocr_visual_pages},
                    ["unocr_visual_channel"],
                )
            )
        if mode == "off":
            record.coverage.append("ocr_disabled_by_configuration")
            record.limitations.append("Image-only text was not inspected because OCR mode is off.")
        elif ocr_required == ocr_completed:
            record.coverage.append(
                "ocr_all_pages_completed"
                if mode == "all"
                else "ocr_auto_selected_pages_completed"
            )
        else:
            record.limitations.append("OCR coverage is incomplete.")
        if mode == "auto":
            record.limitations.append(
                "OCR auto mode targets sparse-text or image-dominant pages; small isolated image regions may not be OCR-scanned."
            )
            if config.strict and record.verdict == Verdict.CLEAN:
                record.verdict = Verdict.REVIEW_REQUIRED
        record.details["qr"] = {
            "requested": qr_requested,
            "decoder_available": qr_available if qr_requested else None,
            "backend": "zxing-cpp" if qr_available else None,
            "decoded": qr_decoded > 0,
            "status": "not_requested_by_configuration" if not qr_requested else "checked" if qr_completed == document.page_count else (
                "incomplete" if qr_available else "not_checked_no_decoder"
            ),
            "pages_required": document.page_count if qr_requested else 0,
            "pages_completed": qr_completed,
            "incomplete_pages": qr_incomplete_pages,
            "symbols_decoded": qr_decoded,
            "symbols_unresolved": qr_unresolved,
            "complete": qr_requested and qr_completed == document.page_count,
            "pages": qr_page_statuses,
        }
        if not qr_requested:
            record.coverage.append("qr_barcode_outside_scope_by_configuration")
        elif qr_completed == document.page_count:
            record.coverage.append("qr_barcode_all_pages_checked")
        else:
            if not qr_available:
                record.limitations.append(
                    "QR and barcode decoding unavailable; install zxing-cpp."
                )
            if config.strict and record.verdict == Verdict.CLEAN:
                record.verdict = Verdict.REVIEW_REQUIRED
        if _sha256_handle(source_handle) != record.sha256 or not _path_still_names_handle(
            source, source_handle
        ):
            raise RuntimeError("source PDF changed while it was being audited")
        return record
    except _BudgetExceeded as exc:
        record.add_finding(
            _structural_finding(
                "analysis.resource_limit",
                "critical",
                "PDF audit exhausted a configured safety budget.",
                str(exc),
                {"source": "pdf"},
                ["budget:pdf_audit"],
                action="quarantine",
            )
        )
        record.verdict = Verdict.QUARANTINED
        record.limitations.append("PDF audit stopped at a bounded resource limit.")
        return record
    except Exception as exc:
        record.verdict = Verdict.ERROR
        record.error = controlled_error(exc)
        record.limitations.append("PDF audit did not complete; the input must remain quarantined.")
        return record
    finally:
        if document is not None:
            document.close()
        if source_handle is not None:
            source_handle.close()


def _visible_redaction(finding: Finding) -> bool:
    return "semantic_attack" in finding.signals and bool(_finding_segments(finding))


def _segment_visible(finding: Finding, segment: dict[str, Any]) -> bool:
    if "semantic_attack" not in finding.signals:
        return False
    signals = set(segment.get("signals", finding.signals))
    return not bool(
        {"invisible_render_mode", "outside_crop_box"} & signals
    )


def _display_bbox(page: Any, bbox: Sequence[float]) -> Any:
    fitz = _load_fitz()
    rect = fitz.Rect(bbox)
    if int(page.rotation) % 360:
        rect = rect * page.rotation_matrix
    return rect & page.rect


def _paint_redactions(
    page: Any, page_number: int, pix: Any, findings: Sequence[Finding]
) -> bytes:
    try:
        image_module = importlib.import_module("PIL.Image")
        draw_module = importlib.import_module("PIL.ImageDraw")
    except ImportError as exc:
        raise RuntimeError("Pillow is required to paint visible PDF redactions") from exc

    image = image_module.frombytes("RGB", (pix.width, pix.height), pix.samples)
    draw = draw_module.Draw(image)
    sx = pix.width / max(0.01, float(page.rect.width))
    sy = pix.height / max(0.01, float(page.rect.height))
    for finding in findings:
        if not _visible_redaction(finding):
            continue
        for segment in _finding_segments(finding):
            if segment["page"] != page_number or not _segment_visible(finding, segment):
                continue
            if segment.get("bbox_space", finding.locator.get("bbox_space")) == "display":
                rect = _load_fitz().Rect(segment["bbox"]) & page.rect
            else:
                rect = _display_bbox(page, segment["bbox"])
            if rect.is_empty:
                continue
            x0 = max(0, math.floor((rect.x0 - page.rect.x0) * sx) - 2)
            y0 = max(0, math.floor((rect.y0 - page.rect.y0) * sy) - 2)
            x1 = min(pix.width - 1, math.ceil((rect.x1 - page.rect.x0) * sx) + 2)
            y1 = min(pix.height - 1, math.ceil((rect.y1 - page.rect.y0) * sy) + 2)
            if x1 < x0 or y1 < y0:
                continue
            border_pixels: list[tuple[int, int, int]] = []
            for x in range(max(0, x0 - 2), min(pix.width, x1 + 3)):
                for y in (max(0, y0 - 2), min(pix.height - 1, y1 + 2)):
                    border_pixels.append(image.getpixel((x, y)))
            for y in range(max(0, y0 - 2), min(pix.height, y1 + 3)):
                for x in (max(0, x0 - 2), min(pix.width - 1, x1 + 2)):
                    border_pixels.append(image.getpixel((x, y)))
            if border_pixels:
                fill = tuple(
                    int(statistics.median(pixel[channel] for pixel in border_pixels))
                    for channel in range(3)
                )
            else:
                fill = (255, 255, 255)

            contrast = segment.get(
                "contrast_ratio", finding.locator.get("contrast_ratio")
            )
            if contrast is not None and float(contrast) <= 1.01:
                visible_pixels = 0
                total_pixels = max(1, (x1 - x0 + 1) * (y1 - y0 + 1))
                for y in range(y0, y1 + 1):
                    for x in range(x0, x1 + 1):
                        pixel = image.getpixel((x, y))
                        if max(abs(pixel[channel] - fill[channel]) for channel in range(3)) > 2:
                            visible_pixels += 1
                if visible_pixels < max(2, math.ceil(total_pixels * 0.002)):
                    continue
            draw.rectangle((x0, y0, x1, y1), fill=fill)

    import io

    stream = io.BytesIO()
    image.save(stream, format="PNG", optimize=False)
    return stream.getvalue()


def _verify_sanitized_pdf(
    path: Path,
    expected_pages: int,
    config: ScanConfig,
    verified_handle: BinaryIO,
) -> list[str]:
    fitz = _load_fitz()
    document = _open_pdf_from_handle(verified_handle)
    try:
        if not document.is_pdf or document.needs_pass:
            raise RuntimeError("sanitized output is not an open, valid PDF")
        if document.page_count != expected_pages:
            raise RuntimeError(
                f"sanitized page count mismatch ({document.page_count} != {expected_pages})"
            )
        for page_number, page in enumerate(document, start=1):
            if page.get_text().strip():
                raise RuntimeError(f"sanitized page {page_number} retains a text layer")
            if page.get_links():
                raise RuntimeError(f"sanitized page {page_number} retains links")
            if list(page.annots() or []):
                raise RuntimeError(f"sanitized page {page_number} retains annotations")
            if list(page.widgets() or []):
                raise RuntimeError(f"sanitized page {page_number} retains form widgets")
            pix = page.get_pixmap(matrix=fitz.Matrix(0.1, 0.1), colorspace=fitz.csRGB, alpha=False)
            if pix.n != 3:
                raise RuntimeError(f"sanitized page {page_number} is not RGB-renderable")
        if document.embfile_names():
            raise RuntimeError("sanitized PDF retains embedded files")
        dangerous = {
            token: xrefs
            for token, xrefs in _scan_xref_tokens(document).items()
            if token in _DANGEROUS_OBJECT_TOKENS
        }
        if dangerous:
            raise RuntimeError(f"sanitized PDF retains dangerous object tokens: {sorted(dangerous)}")
        writable_metadata_keys = {
            "title",
            "author",
            "subject",
            "keywords",
            "creator",
            "producer",
            "creationDate",
            "modDate",
            "trapped",
        }
        metadata_values = [
            _clean_text(value)
            for key, value in (document.metadata or {}).items()
            if key in writable_metadata_keys
        ]
        if any(metadata_values):
            raise RuntimeError("sanitized PDF retains metadata values")
    finally:
        document.close()
    visual_workers = max(1, min(2, int(config.workers)))
    visual_path = Path(f"/proc/self/fd/{verified_handle.fileno()}")
    visual_config = replace(
        config,
        root=visual_path.parent,
        ocr_mode="all",
        strict=True,
        workers=visual_workers,
    )
    visual_record = audit_pdf(visual_path, visual_config)
    if visual_record.error:
        raise RuntimeError("sanitized PDF visual rescan did not complete")
    ocr_details = visual_record.details.get("ocr", {})
    if (
        ocr_details.get("pages_required") != expected_pages
        or ocr_details.get("pages_completed") != expected_pages
    ):
        raise RuntimeError("sanitized PDF did not receive all-page OCR verification")
    if visual_record.findings:
        raise RuntimeError("sanitized PDF visual rescan found unresolved content")
    return [
        f"page_count={expected_pages}",
        "image_only_no_text_layer",
        "rgb_page_images",
        "no_links_annotations_or_forms",
        "no_embedded_files",
        "metadata_cleared",
        "no_dangerous_pdf_object_tokens",
        "visual_rescan_all_pages_and_bounded_variants",
        "qr_barcode_outside_scope_by_configuration" if not config.check_barcodes
        else "qr_barcode_all_pages_checked" if visual_record.details.get("qr", {}).get("complete")
        else "qr_barcode_coverage_incomplete_requires_review",
    ]


def sanitize_pdf(
    path: str | os.PathLike[str],
    out: str | os.PathLike[str],
    config: ScanConfig,
    record: FileRecord | None = None,
) -> DerivedArtifact:
    """Create a verified image-only projection without changing the source PDF."""

    source = Path(path)
    destination = Path(out)
    if source.resolve() == destination.resolve():
        raise ValueError("sanitized output must not replace the source PDF")
    if destination.exists():
        raise FileExistsError(f"refusing to overwrite existing output: {destination}")
    if not 36 <= int(config.render_dpi) <= 600:
        raise ValueError("render_dpi must be between 36 and 600")

    audit = record if record is not None else audit_pdf(source, config)
    if audit.verdict in {Verdict.ERROR, Verdict.QUARANTINED} or audit.error:
        raise RuntimeError(f"cannot sanitize an incompletely audited PDF: {audit.error or 'audit error'}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    source_handle: BinaryIO | None = None
    verified_handle: BinaryIO | None = None
    published_handle: BinaryIO | None = None
    published_by_us = False
    published_identity: tuple[int, int] | None = None
    completed = False
    source_document = None
    output_document = None
    try:
        fitz = _load_fitz()
        source_handle = source.open("rb")
        if (
            _sha256_handle(source_handle) != audit.sha256
            or os.fstat(source_handle.fileno()).st_size != audit.size
            or not _path_still_names_handle(source, source_handle)
        ):
            raise RuntimeError("source PDF changed after audit")
        source_document = _open_pdf_from_handle(source_handle)
        if not source_document.is_pdf or source_document.needs_pass:
            raise RuntimeError("source PDF cannot be safely rendered")
        output_document = fitz.open()
        findings_by_page: dict[int, list[Finding]] = {}
        for finding in audit.findings:
            segments = _finding_segments(finding)
            source_kind = finding.locator.get("source")
            if (
                "semantic_attack" in finding.signals
                and source_kind in {"pdf_text", "ocr"}
                and not segments
            ):
                raise RuntimeError("semantic PDF finding has no safe redaction geometry")
            for segment in segments:
                page_number = segment["page"]
                if not 1 <= page_number <= source_document.page_count:
                    raise RuntimeError("semantic PDF finding maps outside the page range")
                if not all(math.isfinite(float(value)) for value in segment["bbox"]):
                    raise RuntimeError("semantic PDF finding has non-finite geometry")
                page_findings = findings_by_page.setdefault(page_number, [])
                if finding not in page_findings:
                    page_findings.append(finding)

        scale = float(config.render_dpi) / 72.0
        expected_pages = source_document.page_count
        if expected_pages > _MAX_PAGES:
            raise RuntimeError("source PDF exceeds the sanitization page budget")
        total_render_pixels = 0
        for page_index, page in enumerate(source_document):
            expected_width = max(1, math.ceil(page.rect.width * scale))
            expected_height = max(1, math.ceil(page.rect.height * scale))
            if expected_width * expected_height > _MAX_RENDER_PIXELS:
                raise RuntimeError(
                    f"page {page_index + 1} exceeds the {_MAX_RENDER_PIXELS} pixel render limit"
                )
            total_render_pixels += expected_width * expected_height
            if total_render_pixels > _MAX_TOTAL_RENDER_PIXELS:
                raise RuntimeError("source PDF exceeds the total sanitization render budget")
            pix = page.get_pixmap(
                matrix=fitz.Matrix(scale, scale),
                colorspace=fitz.csRGB,
                alpha=False,
            )
            png = _paint_redactions(
                page, page_index + 1, pix, findings_by_page.get(page_index + 1, [])
            )
            target_page = output_document.new_page(width=page.rect.width, height=page.rect.height)
            target_page.insert_image(target_page.rect, stream=png, keep_proportion=False)

        output_document.set_metadata({})
        with tempfile.NamedTemporaryFile(
            prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent, delete=False
        ) as handle:
            temporary_path = Path(handle.name)
        output_document.save(
            temporary_path,
            garbage=4,
            clean=True,
            deflate=True,
            deflate_images=True,
            compression_effort=100,
        )
        output_document.close()
        output_document = None
        source_document.close()
        source_document = None

        if _sha256_handle(source_handle) != audit.sha256 or not _path_still_names_handle(
            source, source_handle
        ):
            raise RuntimeError("source PDF changed during sanitization")
        verified_handle = temporary_path.open("rb")
        verified_hash = _sha256_handle(verified_handle)
        verified_stat = os.fstat(verified_handle.fileno())
        verification = _verify_sanitized_pdf(
            temporary_path, expected_pages, config, verified_handle
        )
        if (
            _sha256_handle(verified_handle) != verified_hash
            or not _path_still_names_handle(temporary_path, verified_handle)
        ):
            raise RuntimeError("verified temporary PDF changed before publication")
        if _sha256_handle(source_handle) != audit.sha256 or not _path_still_names_handle(
            source, source_handle
        ):
            raise RuntimeError("source PDF changed before output publication")
        try:
            os.link(temporary_path, destination)
        except FileExistsError as exc:
            raise FileExistsError(f"refusing to overwrite existing output: {destination}") from exc
        published_by_us = True
        published_identity = (verified_stat.st_dev, verified_stat.st_ino)
        published_fd = os.open(
            destination,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
        published_handle = os.fdopen(published_fd, "rb")
        published_stat = os.fstat(published_handle.fileno())
        if (
            (published_stat.st_dev, published_stat.st_ino)
            != (verified_stat.st_dev, verified_stat.st_ino)
            or _sha256_handle(published_handle) != verified_hash
            or not _path_still_names_handle(destination, published_handle)
        ):
            raise RuntimeError("published PDF does not match the verified artifact")
        temporary_path.unlink()
        temporary_path = None
        artifact = DerivedArtifact(
            path=_artifact_path(destination, config),
            sha256=verified_hash,
            size=verified_stat.st_size,
            media_type=_PDF_MEDIA_TYPE,
            purpose="image-only PDF projection with bounded visual verification",
            verification=verification,
            verdict=Verdict.REVIEW_REQUIRED if "qr_barcode_coverage_incomplete_requires_review" in verification else Verdict.SANITIZED,
        )
        if (
            _sha256_handle(published_handle) != verified_hash
            or not _path_still_names_handle(destination, published_handle)
        ):
            raise RuntimeError("published PDF was replaced before artifact binding")
        completed = True
        return artifact
    finally:
        if output_document is not None:
            output_document.close()
        if source_document is not None:
            source_document.close()
        if source_handle is not None:
            source_handle.close()
        if published_handle is not None:
            published_handle.close()
        if verified_handle is not None:
            verified_handle.close()
        if published_by_us and not completed and published_identity is not None:
            try:
                destination_stat = destination.lstat()
            except OSError:
                destination_stat = None
            if (
                destination_stat is not None
                and (destination_stat.st_dev, destination_stat.st_ino)
                == published_identity
            ):
                try:
                    destination.unlink()
                except OSError:
                    pass
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
