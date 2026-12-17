"""Bounded Tesseract OCR with line-level prompt-injection analysis.

The public :func:`ocr_image` entry point accepts an already decoded Pillow
image, invokes Tesseract directly (never through a shell), parses TSV output,
and calls :func:`llm_content_guard.detectors.analyze_text` for individual
lines, adjacent-line and adjacent-block windows, and the complete OCR text.
Aggregate matches are mapped back to every participating line.  Each resulting
finding carries an absolute ``bbox`` in ``[x0, y0, x1, y1]`` form, the OCR
confidence, and the image variant.  This makes the module useful to both image
and rendered-document processors without coupling it to either one.
"""

from __future__ import annotations

import csv
import io
import math
import os
import re
import signal
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from PIL import Image, ImageOps

from .detectors import analyze_text
from .models import Finding, ScanConfig


MAX_OCR_PIXELS = 16_000_000
MAX_OCR_DIMENSION = 12_000
MAX_OCR_SOURCE_PIXELS = 24_000_000
MAX_OCR_SOURCE_DIMENSION = 16_000
MAX_OCR_INPUT_BYTES = 96 * 1024 * 1024
MAX_TSV_BYTES = 32 * 1024 * 1024
MAX_STDERR_BYTES = 256 * 1024
MAX_TSV_ROWS = 250_000
MAX_OCR_WORDS = 100_000
MAX_OCR_LINES = 2_000
MAX_OCR_TEXT_CHARS = 4_000_000
MAX_OCR_ANALYSIS_WINDOWS = 5_000
LOCAL_OCR_TILE_SIZE = 768
LOCAL_OCR_TILE_OVERLAP = 128
MAX_LOCAL_OCR_TILES = 64
MAX_LOCAL_OCR_PIXELS = 40_000_000
MAX_LOCAL_RAW_LINES = 8_000
MAX_LOCAL_RAW_TEXT_CHARS = 8_000_000


class OCRError(RuntimeError):
    """Raised when OCR cannot be run safely or Tesseract fails."""


@dataclass(slots=True, frozen=True)
class OCRLine:
    """One line reconstructed from Tesseract's word-level TSV output."""

    text: str
    bbox: tuple[int, int, int, int]
    confidence: float
    word_count: int
    variant: str
    page: int | None = None
    tesseract_page: int = 1
    block: int = 0
    paragraph: int = 0
    line_number: int = 0
    raster_scale: float = 1.0
    tile_index: int | None = None

    def locator(self) -> dict[str, Any]:
        x, y, width, height = self.bbox
        result: dict[str, Any] = {
            "bbox": [x, y, x + width, y + height],
            "ocr_confidence": round(self.confidence, 2),
            "variant": self.variant,
            "ocr_block": self.block,
            "ocr_paragraph": self.paragraph,
            "ocr_line": self.line_number,
            "ocr_raster_scale": round(self.raster_scale, 6),
        }
        if self.tile_index is not None:
            result["tile_index"] = self.tile_index
        if self.page is not None:
            result["page"] = self.page
        return result


@dataclass(slots=True)
class OCRResult:
    """OCR text, line geometry, and semantic findings for one image variant."""

    variant: str
    lines: list[OCRLine] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(line.text for line in self.lines)


def _encode_for_tesseract(image: Image.Image) -> bytes:
    """Encode pixels only, deliberately excluding source metadata."""

    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=False)
    payload = buffer.getvalue()
    if len(payload) > MAX_OCR_INPUT_BYTES:
        raise OCRError(
            f"OCR raster encoding exceeds {MAX_OCR_INPUT_BYTES} byte budget"
        )
    return payload


def _parse_int(row: dict[str, str], key: str) -> int:
    try:
        return int(row.get(key, ""))
    except (TypeError, ValueError) as exc:
        raise OCRError(f"invalid Tesseract TSV integer field: {key}") from exc


def _parse_tsv(tsv: str, *, variant: str, page: int | None) -> list[OCRLine]:
    # Tesseract emits literal word text, not CSV-quoted cells. Treating an
    # opening quote as a CSV delimiter can swallow following word rows and
    # inject their coordinates/confidence columns into the model's text.
    reader = csv.DictReader(io.StringIO(tsv), delimiter="\t", quoting=csv.QUOTE_NONE)
    required = {
        "level",
        "page_num",
        "block_num",
        "par_num",
        "line_num",
        "word_num",
        "left",
        "top",
        "width",
        "height",
        "conf",
        "text",
    }
    if (reader.fieldnames is None or len(reader.fieldnames) != len(required)
            or set(reader.fieldnames) != required):
        raise OCRError("Tesseract TSV output has missing, duplicate, or unsupported columns")

    # Dict preserves first-seen order, which is Tesseract's reading order.
    grouped: dict[
        tuple[int, int, int, int], list[tuple[str, float, int, int, int, int]]
    ] = {}
    accepted_words = 0
    raw_text_chars = 0
    for row_index, row in enumerate(reader, start=1):
        if row_index > MAX_TSV_ROWS:
            raise OCRError(f"Tesseract TSV exceeds {MAX_TSV_ROWS} row budget")
        if None in row or any(value is None for value in row.values()):
            raise OCRError("Tesseract TSV row has missing or extra columns")
        text = row["text"].strip()
        try:
            confidence = float(row["conf"])
        except (TypeError, ValueError) as exc:
            raise OCRError("invalid Tesseract TSV confidence") from exc
        if not math.isfinite(confidence) or not -1 <= confidence <= 100:
            raise OCRError("Tesseract TSV confidence is outside its documented range")
        level = _parse_int(row, "level")
        word_number = _parse_int(row, "word_num")
        left = _parse_int(row, "left")
        top = _parse_int(row, "top")
        width = _parse_int(row, "width")
        height = _parse_int(row, "height")
        key = (
            _parse_int(row, "page_num"),
            _parse_int(row, "block_num"),
            _parse_int(row, "par_num"),
            _parse_int(row, "line_num"),
        )
        if (level not in range(1, 6) or key[0] < 1
                or min(*key[1:], word_number, left, top, width, height) < 0):
            raise OCRError("Tesseract TSV row has invalid level, index, or geometry")
        # Valid page/block/paragraph/line rows and empty word rows carry no
        # text. Validate their structure before intentionally skipping them.
        if not text:
            continue
        if level != 5 or confidence < 0 or min(*key, word_number, width, height) <= 0:
            raise OCRError("Tesseract TSV text has invalid word metadata")
        accepted_words += 1
        raw_text_chars += len(text)
        if accepted_words > MAX_OCR_WORDS or raw_text_chars > MAX_OCR_TEXT_CHARS:
            raise OCRError("Tesseract words exceed OCR analysis budget")
        grouped.setdefault(key, []).append(
            (text, confidence, left, top, width, height)
        )

    lines: list[OCRLine] = []
    text_chars = 0
    for key, words in grouped.items():
        x0 = min(word[2] for word in words)
        y0 = min(word[3] for word in words)
        x1 = max(word[2] + word[4] for word in words)
        y1 = max(word[3] + word[5] for word in words)
        line_text = " ".join(word[0] for word in words)
        text_chars += len(line_text)
        if len(lines) >= MAX_OCR_LINES or text_chars > MAX_OCR_TEXT_CHARS:
            raise OCRError("Tesseract text exceeds line or character analysis budget")
        lines.append(
            OCRLine(
                text=line_text,
                bbox=(x0, y0, x1 - x0, y1 - y0),
                confidence=sum(word[1] for word in words) / len(words),
                word_count=len(words),
                variant=variant,
                page=page,
                tesseract_page=key[0],
                block=key[1],
                paragraph=key[2],
                line_number=key[3],
            )
        )
    return lines


def _semantic_finding(finding: Finding) -> bool:
    return finding.category.startswith(("content.", "secret."))


def _line_offsets(lines: list[OCRLine]) -> tuple[str, list[tuple[int, int]]]:
    parts: list[str] = []
    offsets: list[tuple[int, int]] = []
    cursor = 0
    for line in lines:
        if parts:
            parts.append("\n")
            cursor += 1
        start = cursor
        parts.append(line.text)
        cursor += len(line.text)
        offsets.append((start, cursor))
    return "".join(parts), offsets


def _matching_lines(
    lines: list[OCRLine], joined: str, offsets: list[tuple[int, int]], evidence: str
) -> list[OCRLine]:
    if not evidence:
        return lines
    start = joined.find(evidence)
    if start < 0:
        # Decoded, normalized, or reversed evidence cannot be localized more
        # narrowly.  Redacting all participants is the fail-closed mapping.
        return lines
    end = start + len(evidence)
    matched = [
        line
        for line, (line_start, line_end) in zip(lines, offsets, strict=True)
        if line_start < end and start < line_end
    ]
    return matched or lines


def _union_line_bbox(lines: list[OCRLine]) -> list[int]:
    return [
        min(line.bbox[0] for line in lines),
        min(line.bbox[1] for line in lines),
        max(line.bbox[0] + line.bbox[2] for line in lines),
        max(line.bbox[1] + line.bbox[3] for line in lines),
    ]


def _findings_for_group(
    lines: list[OCRLine],
    base_locator: dict[str, Any],
    *,
    aggregation: str,
    semantic_only: bool,
) -> list[Finding]:
    if not lines:
        return []
    joined, offsets = _line_offsets(lines)
    group_locator = dict(base_locator)
    group_locator.update(
        {
            "variant": lines[0].variant,
            "aggregation": aggregation,
            "aggregate_line_count": len(lines),
        }
    )
    if lines[0].page is not None:
        group_locator["page"] = lines[0].page
    detected = analyze_text(
        joined,
        group_locator,
        style_signals=["ocr_visible_text"],
        source_kind="ocr",
    )
    findings: list[Finding] = []
    for detected_finding in detected:
        semantic = _semantic_finding(detected_finding)
        if semantic_only and not semantic:
            continue
        if not semantic:
            findings.append(
                replace(
                    detected_finding,
                    locator=group_locator,
                    signals=list(detected_finding.signals),
                    redaction_bbox=None,
                )
            )
            continue
        targets = _matching_lines(
            lines, joined, offsets, detected_finding.raw_evidence
        )
        aggregate_bbox = _union_line_bbox(targets)
        aggregate_tile_count = len(
            {line.tile_index for line in targets if line.tile_index is not None}
        )
        for line in targets:
            locator = dict(base_locator)
            locator.update(line.locator())
            locator["aggregation"] = aggregation
            locator["aggregate_line_count"] = len(lines)
            locator["aggregate_bbox"] = aggregate_bbox
            if aggregate_tile_count:
                locator["aggregate_tile_count"] = aggregate_tile_count
            finding = replace(
                detected_finding,
                locator=locator,
                signals=list(detected_finding.signals),
                redaction_bbox=None,
            )
            if semantic:
                finding.signals = sorted(
                    set(finding.signals).union({"semantic_attack"})
                )
            if (
                semantic
                and line.confidence >= 55.0
                and (
                    finding.confidence == "high"
                    or finding.severity in {"high", "critical"}
                )
            ):
                x, y, width, height = line.bbox
                finding.redaction_bbox = (x, y, x + width, y + height)
            findings.append(finding)
    return findings


def _deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    unique: dict[tuple[Any, ...], Finding] = {}
    for finding in findings:
        key = (
            finding.category,
            finding.evidence_sha256,
            tuple(finding.locator.get("bbox", ())),
            finding.locator.get("variant"),
        )
        current = unique.get(key)
        if current is None:
            unique[key] = finding
            continue
        current.signals = sorted(set(current.signals).union(finding.signals))
        if current.redaction_bbox is None and finding.redaction_bbox is not None:
            current.redaction_bbox = finding.redaction_bbox
            current.locator = finding.locator
    return list(unique.values())


def _run_tesseract(
    command: list[str], payload: bytes, timeout: int
) -> tuple[bytes, bytes, int, bool]:
    """Run Tesseract with bounded concurrent drains for both output streams."""

    stdout_buffer = bytearray()
    stderr_buffer = bytearray()
    stdout_overflow = threading.Event()
    stderr_truncated = threading.Event()

    with tempfile.TemporaryFile() as input_file:
        input_file.write(payload)
        input_file.seek(0)
        process = subprocess.Popen(
            command,
            stdin=input_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
        )
        if process.stdout is None or process.stderr is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise OCRError("could not create bounded Tesseract output streams")

        def drain_stdout() -> None:
            for block in iter(lambda: process.stdout.read(64 * 1024), b""):
                remaining = MAX_TSV_BYTES - len(stdout_buffer)
                if remaining > 0:
                    stdout_buffer.extend(block[:remaining])
                if len(block) > remaining:
                    stdout_overflow.set()
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        def drain_stderr() -> None:
            for block in iter(lambda: process.stderr.read(16 * 1024), b""):
                stderr_buffer.extend(block)
                if len(stderr_buffer) > MAX_STDERR_BYTES:
                    stderr_truncated.set()
                    del stderr_buffer[:-MAX_STDERR_BYTES]

        stdout_thread = threading.Thread(target=drain_stdout, daemon=True)
        stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
        stdout_thread.start()
        stderr_thread.start()
        timed_out = False
        try:
            return_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return_code = process.wait()
        stdout_thread.join()
        stderr_thread.join()
        process.stdout.close()
        process.stderr.close()

    if timed_out:
        raise OCRError(f"tesseract exceeded {timeout} second timeout")
    if stdout_overflow.is_set():
        raise OCRError(f"Tesseract TSV exceeds {MAX_TSV_BYTES} byte budget")
    return bytes(stdout_buffer), bytes(stderr_buffer), return_code, stderr_truncated.is_set()


def _bounded_ocr_raster(image: Image.Image) -> tuple[Image.Image, float]:
    width, height = image.size
    if width > MAX_OCR_SOURCE_DIMENSION or height > MAX_OCR_SOURCE_DIMENSION:
        raise OCRError(
            f"OCR source dimensions {width}x{height} exceed "
            f"{MAX_OCR_SOURCE_DIMENSION} pixel side budget"
        )
    if width * height > MAX_OCR_SOURCE_PIXELS:
        raise OCRError(
            f"OCR source has {width * height} pixels; budget is "
            f"{MAX_OCR_SOURCE_PIXELS}"
        )
    scale = min(
        1.0,
        MAX_OCR_DIMENSION / width,
        MAX_OCR_DIMENSION / height,
        (MAX_OCR_PIXELS / (width * height)) ** 0.5,
    )
    if scale >= 1.0:
        return image, 1.0
    resized = image.resize(
        (max(1, int(width * scale)), max(1, int(height * scale))),
        Image.Resampling.LANCZOS,
    )
    return resized, scale


def _restore_line_geometry(lines: list[OCRLine], scale: float) -> list[OCRLine]:
    if scale == 1.0:
        return lines
    restored: list[OCRLine] = []
    for line in lines:
        x, y, width, height = line.bbox
        restored.append(
            replace(
                line,
                bbox=(
                    int(round(x / scale)),
                    int(round(y / scale)),
                    max(1, int(round(width / scale))),
                    max(1, int(round(height / scale))),
                ),
                raster_scale=scale,
            )
        )
    return restored


def _offset_line_geometry(
    lines: list[OCRLine], offset: tuple[int, int]
) -> list[OCRLine]:
    offset_x, offset_y = offset
    if offset_x == 0 and offset_y == 0:
        return lines
    return [
        replace(
            line,
            bbox=(
                line.bbox[0] + offset_x,
                line.bbox[1] + offset_y,
                line.bbox[2],
                line.bbox[3],
            ),
        )
        for line in lines
    ]


def _tile_positions(length: int, tile_size: int, overlap: int) -> list[int]:
    if length <= tile_size:
        return [0]
    step = tile_size - overlap
    positions = list(range(0, length - tile_size + 1, step))
    last = length - tile_size
    if positions[-1] != last:
        positions.append(last)
    return positions


def _normalized_line_text(text: str) -> str:
    return " ".join(text.casefold().split())


def _bbox_overlap_fraction(left: OCRLine, right: OCRLine) -> float:
    left_x1 = left.bbox[0] + left.bbox[2]
    left_y1 = left.bbox[1] + left.bbox[3]
    right_x1 = right.bbox[0] + right.bbox[2]
    right_y1 = right.bbox[1] + right.bbox[3]
    intersection = max(
        0, min(left_x1, right_x1) - max(left.bbox[0], right.bbox[0])
    ) * max(0, min(left_y1, right_y1) - max(left.bbox[1], right.bbox[1]))
    smaller = min(
        left.bbox[2] * left.bbox[3],
        right.bbox[2] * right.bbox[3],
    )
    return intersection / smaller if smaller > 0 else 0.0


def _reading_order(lines: list[OCRLine]) -> list[OCRLine]:
    """Sort global OCR lines into spatial row-major reading order."""

    vertically_sorted = sorted(
        lines,
        key=lambda line: (
            line.bbox[1] + line.bbox[3] / 2,
            line.bbox[0],
        ),
    )
    bands: list[list[OCRLine]] = []
    band_centers: list[float] = []
    band_heights: list[float] = []
    for line in vertically_sorted:
        center = line.bbox[1] + line.bbox[3] / 2
        if bands and abs(center - band_centers[-1]) <= max(
            line.bbox[3], band_heights[-1]
        ) * 0.6:
            bands[-1].append(line)
            count = len(bands[-1])
            band_centers[-1] += (center - band_centers[-1]) / count
            band_heights[-1] = max(band_heights[-1], line.bbox[3])
        else:
            bands.append([line])
            band_centers.append(center)
            band_heights.append(float(line.bbox[3]))
    return [
        line
        for band in bands
        for line in sorted(band, key=lambda item: (item.bbox[0], item.bbox[1]))
    ]


def _deduplicate_and_sort_lines(lines: list[OCRLine]) -> list[OCRLine]:
    """Remove overlap-tile duplicates in original-image coordinates."""

    ordered = _reading_order(lines)
    kept: list[OCRLine] = []
    by_text: dict[str, list[int]] = {}
    for line in ordered:
        normalized = _normalized_line_text(line.text)
        duplicate_index: int | None = None
        for candidate_index in by_text.get(normalized, []):
            if _bbox_overlap_fraction(line, kept[candidate_index]) >= 0.60:
                duplicate_index = candidate_index
                break
        if duplicate_index is None:
            by_text.setdefault(normalized, []).append(len(kept))
            kept.append(line)
        elif line.confidence > kept[duplicate_index].confidence:
            kept[duplicate_index] = line
    return _reading_order(kept)


def _analysis_window_count(lines: list[OCRLine]) -> int:
    if not lines:
        return 0
    block_count = 1
    previous = (lines[0].tesseract_page, lines[0].block)
    for line in lines[1:]:
        current = (line.tesseract_page, line.block)
        if current != previous:
            block_count += 1
            previous = current
    return (
        len(lines)
        + max(0, len(lines) - 1)
        + max(0, block_count - 1)
        + int(len(lines) > 1)
    )


def _validate_aggregate_budget(lines: list[OCRLine]) -> None:
    if len(lines) > MAX_OCR_LINES:
        raise OCRError("OCR aggregate exceeds line analysis budget")
    text_chars = sum(len(line.text) for line in lines)
    if text_chars > MAX_OCR_TEXT_CHARS:
        raise OCRError("OCR aggregate exceeds character analysis budget")
    windows = _analysis_window_count(lines)
    if windows > MAX_OCR_ANALYSIS_WINDOWS:
        raise OCRError(
            f"OCR aggregate needs {windows} analysis windows; budget is "
            f"{MAX_OCR_ANALYSIS_WINDOWS}"
        )


def _findings_for_lines(
    lines: Iterable[OCRLine], base_locator: dict[str, Any]
) -> list[Finding]:
    materialized = list(lines)
    _validate_aggregate_budget(materialized)
    findings: list[Finding] = []
    for line in materialized:
        findings.extend(
            _findings_for_group(
                [line],
                base_locator,
                aggregation="line",
                semantic_only=False,
            )
        )

    # A payload split exactly at a line boundary evades line-only regexes.
    for index in range(len(materialized) - 1):
        findings.extend(
            _findings_for_group(
                materialized[index : index + 2],
                base_locator,
                aggregation="adjacent_lines",
                semantic_only=True,
            )
        )

    ordered_blocks: list[list[OCRLine]] = []
    for line in materialized:
        block_key = (line.tesseract_page, line.block)
        if not ordered_blocks or (
            ordered_blocks[-1][0].tesseract_page,
            ordered_blocks[-1][0].block,
        ) != block_key:
            ordered_blocks.append([])
        ordered_blocks[-1].append(line)
    for index in range(len(ordered_blocks) - 1):
        findings.extend(
            _findings_for_group(
                ordered_blocks[index] + ordered_blocks[index + 1],
                base_locator,
                aggregation="adjacent_blocks",
                semantic_only=True,
            )
        )

    if len(materialized) > 1:
        findings.extend(
            _findings_for_group(
                materialized,
                base_locator,
                aggregation="full_text",
                semantic_only=False,
            )
        )
    return _deduplicate_findings(findings)


def ocr_image(
    image: Image.Image,
    config: ScanConfig,
    *,
    locator: dict[str, Any] | None = None,
    variant: str = "normal",
    page: int | None = None,
    psm: int = 11,
    bbox_offset: tuple[int, int] = (0, 0),
    _analyze: bool = True,
) -> OCRResult:
    """OCR and analyze one raster image under strict resource budgets.

    ``config.ocr_mode == "off"`` returns an empty result without invoking an
    external process.  Callers select normal/autocontrast/alpha variants based
    on the mode; this function processes exactly the supplied pixels.
    """

    if config.ocr_mode == "off":
        return OCRResult(variant=variant)
    if config.ocr_mode not in {"auto", "all"}:
        raise OCRError(f"unsupported OCR mode: {config.ocr_mode!r}")
    if len(config.ocr_languages) > 128 or config.ocr_languages and not re.fullmatch(r"[A-Za-z0-9_-]+(?:\+[A-Za-z0-9_-]+)*", config.ocr_languages):
        raise OCRError("OCR language selection contains unsupported characters")
    if config.ocr_timeout_seconds <= 0:
        raise OCRError("OCR timeout must be positive")
    if not isinstance(psm, int) or not 0 <= psm <= 13:
        raise ValueError("psm must be an integer from 0 through 13")
    if (
        len(bbox_offset) != 2
        or not all(isinstance(value, int) and value >= 0 for value in bbox_offset)
    ):
        raise ValueError("bbox_offset must contain two nonnegative integers")

    width, height = image.size
    if width <= 0 or height <= 0:
        raise OCRError("OCR image has invalid dimensions")
    raster, raster_scale = _bounded_ocr_raster(image)

    executable = shutil.which("tesseract")
    if executable is None:
        raise OCRError("tesseract executable is not available")

    payload = _encode_for_tesseract(raster)
    command = [
        executable,
        "stdin",
        "stdout",
        *(["-l", config.ocr_languages] if config.ocr_languages else []),
        "--psm",
        str(psm),
        "tsv",
    ]
    try:
        stdout, stderr_bytes, return_code, stderr_truncated = _run_tesseract(
            command, payload, config.ocr_timeout_seconds
        )
    except OSError as exc:
        raise OCRError(f"could not execute tesseract: {exc}") from exc

    stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
    if return_code != 0:
        truncation = "[stderr truncated] " if stderr_truncated else ""
        detail = truncation + (stderr[-1000:] if stderr else "no diagnostic output")
        raise OCRError(f"tesseract failed with code {return_code}: {detail}")
    try:
        tsv = stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise OCRError("Tesseract TSV is not valid UTF-8") from exc

    lines = _offset_line_geometry(
        _restore_line_geometry(
            _parse_tsv(tsv, variant=variant, page=page), raster_scale
        ),
        bbox_offset,
    )
    findings = _findings_for_lines(lines, locator or {}) if _analyze else []
    return OCRResult(variant=variant, lines=lines, findings=findings)


def ocr_image_tiles(
    image: Image.Image,
    config: ScanConfig,
    *,
    locator: dict[str, Any] | None = None,
    variant: str = "local_autocontrast",
    page: int | None = None,
    tile_size: int = LOCAL_OCR_TILE_SIZE,
    overlap: int = LOCAL_OCR_TILE_OVERLAP,
) -> OCRResult:
    """Run bounded overlapping local-autocontrast OCR with global bboxes.

    This reusable entry point is intended for image files and rendered PDF
    pages.  It is active only for ``ocr_mode='all'``; callers using ``auto``
    should surface the missing local-contrast coverage when the raster is
    visually complex.
    """

    if config.ocr_mode == "off":
        return OCRResult(variant=variant)
    if config.ocr_mode != "all":
        raise OCRError("local tile OCR requires ocr_mode='all'")
    if tile_size < 256 or overlap < 0 or overlap >= tile_size // 2:
        raise ValueError("tile_size/overlap are outside safe local-OCR bounds")

    width, height = image.size
    if width <= 0 or height <= 0:
        raise OCRError("local OCR image has invalid dimensions")
    x_positions = _tile_positions(width, tile_size, overlap)
    y_positions = _tile_positions(height, tile_size, overlap)
    rectangles = [
        (
            x,
            y,
            min(width, x + tile_size),
            min(height, y + tile_size),
        )
        for y in y_positions
        for x in x_positions
    ]
    total_pixels = sum((x1 - x0) * (y1 - y0) for x0, y0, x1, y1 in rectangles)
    if len(rectangles) > MAX_LOCAL_OCR_TILES:
        raise OCRError(
            f"local OCR needs {len(rectangles)} tiles; budget is "
            f"{MAX_LOCAL_OCR_TILES}"
        )
    if total_pixels > MAX_LOCAL_OCR_PIXELS:
        raise OCRError(
            f"local OCR needs {total_pixels} tile pixels; budget is "
            f"{MAX_LOCAL_OCR_PIXELS}"
        )

    lines: list[OCRLine] = []
    text_chars = 0
    base_locator = dict(locator or {})
    for tile_index, rectangle in enumerate(rectangles):
        x0, y0, x1, y1 = rectangle
        tile = image.crop(rectangle).convert("L")
        enhanced = ImageOps.autocontrast(tile)
        tile_locator = {
            **base_locator,
            "tile_index": tile_index,
            "tile_bbox": [x0, y0, x1, y1],
        }
        result = ocr_image(
            enhanced,
            config,
            locator=tile_locator,
            variant=variant,
            page=page,
            bbox_offset=(x0, y0),
            _analyze=False,
        )
        tile_lines = [
            replace(
                line,
                tile_index=tile_index,
                block=(tile_index + 1) * (MAX_OCR_LINES + 1) + line.block,
            )
            for line in result.lines
        ]
        text_chars += sum(len(line.text) for line in tile_lines)
        if (
            len(lines) + len(tile_lines) > MAX_LOCAL_RAW_LINES
            or text_chars > MAX_LOCAL_RAW_TEXT_CHARS
        ):
            raise OCRError("local OCR exceeds raw tile line or text budget")
        lines.extend(tile_lines)

    merged_lines = _deduplicate_and_sort_lines(lines)
    _validate_aggregate_budget(merged_lines)
    findings = _findings_for_lines(merged_lines, base_locator)
    for finding in findings:
        if (
            finding.locator.get("aggregation") == "full_text"
            and finding.locator.get("aggregate_tile_count", 0) > 1
        ):
            finding.locator["aggregation"] = "cross_tiles"
            finding.signals = sorted(
                set(finding.signals).union({"aggregation:full_text"})
            )
    return OCRResult(
        variant=variant,
        lines=merged_lines,
        findings=findings,
    )


__all__ = ["OCRError", "OCRLine", "OCRResult", "ocr_image", "ocr_image_tiles"]
