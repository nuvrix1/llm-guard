"""Audit and safely project raster images for downstream LLM ingestion.

The CLI-facing API is intentionally small:

``audit_image(path, config) -> FileRecord`` decodes with Pillow under explicit
file, dimension, and pixel budgets; inspects magic, metadata/text chunks,
alpha-hidden pixels, and trailing bytes; then performs normal, conditional
whole-image enhancement, and bounded local-tile OCR.  ``sanitize_image(path,
out, config, record=None) ->
DerivedArtifact`` writes a *new* metadata-free RGB PNG, flattens alpha,
quantizes the low four bits of every color channel, paints only high-confidence
semantic OCR boxes, and rescans the temporary result before publishing it as a
mechanical projection that still requires review for arbitrary pixel content.

Neither function modifies the source file.  Sanitization failures raise
:class:`ImageSanitizationError`, allowing the caller to quarantine or report a
controlled error rather than treating incomplete coverage as clean.
"""

from __future__ import annotations

import hashlib
import mmap
import numbers
import os
import re
import struct
import tempfile
import threading
import warnings
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from stat import S_ISREG
from typing import Any, BinaryIO, Iterable, Iterator, Mapping

from PIL import (
    ExifTags,
    Image,
    ImageDraw,
    ImageOps,
    ImageStat,
    UnidentifiedImageError,
)

from ..barcodes import BarcodeResult, scan_barcodes
from ..detectors import analyze_text
from ..models import DerivedArtifact, FileRecord, Finding, ScanConfig, Verdict
from ..ocr import OCRError, OCRResult, ocr_image, ocr_image_tiles


MAX_IMAGE_PIXELS = 21_000_000
MAX_IMAGE_DIMENSION = 12_000
MAX_METADATA_TEXT_BYTES = 2 * 1024 * 1024
MAX_METADATA_ITEM_BYTES = 256 * 1024
MAX_PNG_CHUNKS = 100_000
MAX_PNG_CHUNK_BYTES = 128 * 1024 * 1024
MAX_EXIF_FIELDS = 1024
MAX_EXIF_DEPTH = 4
MAX_BITPLANE_CHANNEL_BYTES = 512 * 1024

_IMAGE_MEMORY_SLOTS = threading.BoundedSemaphore(2)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_MAGIC_MEDIA_TYPES = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "GIF": "image/gif",
    "WEBP": "image/webp",
    "TIFF": "image/tiff",
    "BMP": "image/bmp",
    "ICO": "image/x-icon",
}
_EXTENSION_FORMATS = {
    ".png": {"PNG"},
    ".jpg": {"JPEG"},
    ".jpeg": {"JPEG"},
    ".jpe": {"JPEG"},
    ".gif": {"GIF"},
    ".webp": {"WEBP"},
    ".tif": {"TIFF"},
    ".tiff": {"TIFF"},
    ".bmp": {"BMP"},
    ".ico": {"ICO"},
}


class ImageAuditError(RuntimeError):
    """Raised internally when an image cannot be inspected safely."""


class _ImageResourceLimit(ImageAuditError):
    """A deterministic raster budget rejection, rather than a transient error."""


class ImageSanitizationError(RuntimeError):
    """Raised when a clean image projection cannot be proved locally."""


@dataclass(slots=True)
class _PngInspection:
    end_offset: int | None
    text_items: list[tuple[str, str]]
    chunk_types: list[str]
    anomalies: list[str]


@dataclass(slots=True, frozen=True)
class _Snapshot:
    path: Path
    sha256: str
    size: int
    source_identity: tuple[int, int, int, int, int]


class _ImageTooLarge(ImageAuditError):
    def __init__(self, size: int, budget: int) -> None:
        super().__init__(f"image size {size} exceeds {budget} byte budget")
        self.size = size
        self.budget = budget


@contextmanager
def _protected_snapshot(source: Path, byte_budget: int) -> Iterator[_Snapshot]:
    """Copy one stable open file description into a private read-only snapshot."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    source_fd = os.open(source, flags)
    try:
        before = os.fstat(source_fd)
        if not S_ISREG(before.st_mode):
            raise ImageAuditError("image source is not a regular file")
        if before.st_size > byte_budget:
            raise _ImageTooLarge(before.st_size, byte_budget)
        with tempfile.TemporaryDirectory(prefix="llm-image-snapshot-") as directory:
            os.chmod(directory, 0o700)
            snapshot_path = Path(directory) / "source.bin"
            output_fd = os.open(
                snapshot_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            digest = hashlib.sha256()
            copied = 0
            try:
                while block := os.read(source_fd, 1024 * 1024):
                    copied += len(block)
                    if copied > byte_budget:
                        raise _ImageTooLarge(copied, byte_budget)
                    digest.update(block)
                    view = memoryview(block)
                    while view:
                        written = os.write(output_fd, view)
                        if written <= 0:
                            raise ImageAuditError("short write while creating image snapshot")
                        view = view[written:]
                os.fsync(output_fd)
            finally:
                os.close(output_fd)
            after = os.fstat(source_fd)
            identity = (before.st_dev, before.st_ino)
            if identity != (after.st_dev, after.st_ino) or copied != after.st_size:
                raise ImageAuditError("image changed while its snapshot was created")
            if (
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise ImageAuditError("image changed while its snapshot was created")
            os.chmod(snapshot_path, 0o400)
            source_identity = (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            yield _Snapshot(
                snapshot_path,
                digest.hexdigest(),
                copied,
                source_identity,
            )
    finally:
        os.close(source_fd)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _evidence_sha256(evidence: str) -> str:
    return hashlib.sha256(evidence.encode("utf-8", errors="replace")).hexdigest()


def _structural_finding(
    category: str,
    severity: str,
    message: str,
    evidence: str,
    locator: dict[str, Any],
    *,
    signals: Iterable[str],
    action: str = "review",
    confidence: str = "high",
) -> Finding:
    return Finding(
        category=category,
        severity=severity,
        message=message,
        evidence_sha256=_evidence_sha256(evidence),
        locator=dict(locator),
        signals=list(signals),
        action=action,
        confidence=confidence,
        raw_evidence=evidence,
    )


def _sniff_magic(header: bytes) -> str | None:
    if header.startswith(_PNG_SIGNATURE):
        return "PNG"
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "WEBP"
    if header.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")):
        return "TIFF"
    if header.startswith(b"BM"):
        return "BMP"
    if header.startswith(b"\x00\x00\x01\x00"):
        return "ICO"
    return None


def _bounded_zlib(data: bytes, limit: int = MAX_METADATA_ITEM_BYTES) -> bytes:
    decoder = zlib.decompressobj()
    result = decoder.decompress(data, limit + 1)
    if len(result) > limit or decoder.unconsumed_tail:
        raise ImageAuditError("compressed image text exceeds metadata budget")
    result += decoder.flush(limit + 1 - len(result))
    if len(result) > limit or not decoder.eof or decoder.unused_data:
        raise ImageAuditError("compressed image text exceeds metadata budget")
    return result


def _decode_png_text(kind: bytes, payload: bytes) -> list[tuple[str, str]]:
    try:
        if kind == b"tEXt":
            keyword, text = payload.split(b"\x00", 1)
            return [(keyword.decode("latin-1"), text.decode("latin-1"))]
        if kind == b"zTXt":
            keyword, remainder = payload.split(b"\x00", 1)
            if not remainder or remainder[0] != 0:
                raise ImageAuditError("unsupported PNG zTXt compression method")
            text = _bounded_zlib(remainder[1:]).decode("latin-1")
            return [(keyword.decode("latin-1"), text)]
        if kind == b"iTXt":
            keyword, remainder = payload.split(b"\x00", 1)
            if len(remainder) < 2:
                raise ImageAuditError("truncated PNG iTXt chunk")
            compressed, method = remainder[0], remainder[1]
            language, translated, text = remainder[2:].split(b"\x00", 2)
            if compressed not in {0, 1} or method != 0:
                raise ImageAuditError("unsupported PNG iTXt compression fields")
            if compressed:
                text = _bounded_zlib(text)
            decoded_keyword = keyword.decode("latin-1")
            decoded_language = language.decode("ascii")
            decoded_translated = translated.decode("utf-8")
            return [
                ("iTXt.keyword", decoded_keyword),
                ("iTXt.language", decoded_language),
                ("iTXt.translated_keyword", decoded_translated),
                (decoded_keyword, text.decode("utf-8")),
            ]
    except (UnicodeDecodeError, ValueError, zlib.error) as exc:
        raise ImageAuditError(f"malformed PNG {kind.decode('ascii')} text chunk") from exc
    return []


def _inspect_png(path: Path, size: int) -> _PngInspection:
    text_items: list[tuple[str, str]] = []
    chunk_types: list[str] = []
    anomalies: list[str] = []
    text_bytes = 0
    metadata_exhausted = False
    end_offset: int | None = None
    with path.open("rb") as handle:
        if handle.read(8) != _PNG_SIGNATURE:
            return _PngInspection(None, [], [], ["invalid_png_signature"])
        for _ in range(MAX_PNG_CHUNKS):
            header = handle.read(8)
            if len(header) != 8:
                anomalies.append("truncated_png_chunk_header")
                break
            length, kind = struct.unpack(">I4s", header)
            try:
                kind_name = kind.decode("ascii")
            except UnicodeDecodeError:
                kind_name = kind.hex()
                anomalies.append("non_ascii_png_chunk_type")
            chunk_types.append(kind_name)
            if length > MAX_PNG_CHUNK_BYTES or handle.tell() + length + 4 > size:
                anomalies.append("png_chunk_length_out_of_bounds")
                break
            is_text = kind in {b"tEXt", b"zTXt", b"iTXt"}
            if is_text and length > MAX_METADATA_ITEM_BYTES:
                anomalies.append("oversized_png_text_chunk")
                metadata_exhausted = True
            payload = (
                bytearray()
                if is_text
                and not metadata_exhausted
                and length <= MAX_METADATA_ITEM_BYTES
                else None
            )
            checksum = zlib.crc32(kind)
            remaining = length
            truncated = False
            while remaining:
                block = handle.read(min(remaining, 1024 * 1024))
                if not block:
                    anomalies.append("truncated_png_chunk_data")
                    truncated = True
                    break
                checksum = zlib.crc32(block, checksum)
                if payload is not None:
                    payload.extend(block)
                remaining -= len(block)
            if truncated:
                break
            stored_crc = handle.read(4)
            if len(stored_crc) != 4:
                anomalies.append("truncated_png_crc")
                break
            if int.from_bytes(stored_crc, "big") != checksum & 0xFFFFFFFF:
                anomalies.append(f"png_crc_mismatch:{kind_name}")
            if payload is not None:
                try:
                    items = _decode_png_text(kind, bytes(payload))
                except ImageAuditError as exc:
                    anomalies.append(str(exc))
                    if "metadata budget" in str(exc):
                        metadata_exhausted = True
                else:
                    for item in items:
                        encoded_size = len(
                            (item[0] + item[1]).encode("utf-8", errors="replace")
                        )
                        text_bytes += encoded_size
                        if text_bytes <= MAX_METADATA_TEXT_BYTES:
                            text_items.append(item)
                        elif "aggregate_png_text_budget_exceeded" not in anomalies:
                            anomalies.append("aggregate_png_text_budget_exceeded")
                            metadata_exhausted = True
            if kind == b"IEND":
                if length != 0:
                    anomalies.append("nonempty_png_iend")
                end_offset = handle.tell()
                break
        else:
            anomalies.append("png_chunk_count_budget_exceeded")
    return _PngInspection(end_offset, text_items, chunk_types, anomalies)


def _jpeg_end(path: Path) -> int | None:
    """Return the true JPEG EOI offset while skipping marker payload bytes."""

    with path.open("rb") as handle:
        if handle.read(2) != b"\xff\xd8":
            return None
        if os.fstat(handle.fileno()).st_size == 2:
            return None
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
            size = len(data)
            index = 2
            while index < size:
                marker_start = data.find(b"\xff", index)
                if marker_start < 0:
                    return None
                index = marker_start + 1
                while index < size and data[index] == 0xFF:
                    index += 1
                if index >= size:
                    return None
                marker = data[index]
                index += 1
                if marker == 0x00:  # stuffed entropy byte
                    continue
                if marker == 0xD9:
                    return index
                if marker in {0x01, *range(0xD0, 0xD9)}:
                    continue
                if index + 2 > size:
                    return None
                segment_length = int.from_bytes(data[index : index + 2], "big")
                if segment_length < 2 or index + segment_length > size:
                    return None
                index += segment_length
    return None


def _gif_end(path: Path) -> int | None:
    """Parse GIF blocks and return the trailer offset."""

    with path.open("rb") as handle:
        header = handle.read(13)
        if len(header) != 13 or header[:6] not in {b"GIF87a", b"GIF89a"}:
            return None
        packed = header[10]
        if packed & 0x80:
            handle.seek(3 * (2 ** ((packed & 0x07) + 1)), os.SEEK_CUR)

        def skip_subblocks(stream: BinaryIO) -> bool:
            while True:
                raw_length = stream.read(1)
                if not raw_length:
                    return False
                length = raw_length[0]
                if length == 0:
                    return True
                if len(stream.read(length)) != length:
                    return False

        while introducer := handle.read(1):
            if introducer == b"\x3b":
                return handle.tell()
            if introducer == b"\x21":
                if len(handle.read(1)) != 1 or not skip_subblocks(handle):
                    return None
                continue
            if introducer == b"\x2c":
                descriptor = handle.read(9)
                if len(descriptor) != 9:
                    return None
                if descriptor[8] & 0x80:
                    handle.seek(3 * (2 ** ((descriptor[8] & 0x07) + 1)), os.SEEK_CUR)
                if len(handle.read(1)) != 1 or not skip_subblocks(handle):
                    return None
                continue
            return None
    return None


def _encoded_end(path: Path, image_format: str, header: bytes) -> int | None:
    size = path.stat().st_size
    if image_format == "PNG":
        return _inspect_png(path, size).end_offset
    if image_format == "JPEG":
        return _jpeg_end(path)
    if image_format == "GIF":
        return _gif_end(path)
    if image_format == "WEBP" and len(header) >= 8:
        declared = 8 + int.from_bytes(header[4:8], "little")
        return declared if declared <= size else None
    if image_format == "BMP" and len(header) >= 6:
        declared = int.from_bytes(header[2:6], "little")
        return declared if 14 <= declared <= size else None
    if image_format == "ICO" and len(header) >= 6:
        count = int.from_bytes(header[4:6], "little")
        if count == 0 or count > 4096:
            return None
        with path.open("rb") as handle:
            directory = handle.read(6 + 16 * count)
        if len(directory) != 6 + 16 * count:
            return None
        ends = []
        for index in range(count):
            entry = directory[6 + 16 * index : 22 + 16 * index]
            length = int.from_bytes(entry[8:12], "little")
            offset = int.from_bytes(entry[12:16], "little")
            ends.append(offset + length)
        declared = max(ends)
        return declared if declared <= size else None
    # TIFF has no format-level terminal marker; Pillow validation still applies.
    return None


_XP_TEXT_TAGS = {40091, 40092, 40093, 40094, 40095}


def _coerce_metadata_text(
    value: Any, *, tag: int | None = None
) -> tuple[str | None, bool]:
    if isinstance(value, str):
        if len(value) > MAX_METADATA_ITEM_BYTES:
            return value[:MAX_METADATA_ITEM_BYTES], False
        encoded = value.encode("utf-8", errors="replace")
        if len(encoded) > MAX_METADATA_ITEM_BYTES:
            bounded = encoded[:MAX_METADATA_ITEM_BYTES].decode("utf-8", errors="ignore")
            return bounded, False
        return value, True
    if isinstance(value, bytes):
        if len(value) > MAX_METADATA_ITEM_BYTES:
            return None, False
        payload = value
        if tag in _XP_TEXT_TAGS:
            try:
                return payload.decode("utf-16-le").rstrip("\x00"), True
            except UnicodeDecodeError:
                return payload.decode("utf-16-le", errors="replace").rstrip("\x00"), False
        if payload.startswith(b"ASCII\x00\x00\x00"):
            payload = payload[8:]
        if payload.startswith((b"\xff\xfe", b"\xfe\xff")):
            decoded = payload.decode("utf-16", errors="replace")
        elif payload.startswith(b"UNICODE\x00"):
            encoded_text = payload[8:]
            if encoded_text.startswith((b"\xff\xfe", b"\xfe\xff")):
                decoded = encoded_text.decode("utf-16", errors="replace")
            else:
                little = encoded_text.decode("utf-16-le", errors="replace")
                big = encoded_text.decode("utf-16-be", errors="replace")
                if len(little) + len(big) + 1 <= MAX_METADATA_ITEM_BYTES:
                    decoded = little + "\n" + big
                else:
                    # Without a BOM the EXIF UserComment endian is ambiguous.
                    # Keep the more ASCII-like projection but mark incomplete.
                    score = lambda value: sum(
                        character.isascii() and character.isprintable()
                        for character in value
                    )
                    return max((little, big), key=score), False
        else:
            decoded = payload.decode("utf-8", errors="replace")
        printable = sum(character.isprintable() or character.isspace() for character in decoded)
        if decoded and printable / len(decoded) >= 0.75:
            return decoded, True
        runs = re.findall(rb"[\x09\x0a\x0d\x20-\x7e]{4,}", payload)
        if runs:
            return "\n".join(run.decode("ascii", errors="replace") for run in runs), True
        if len(payload) <= 16:
            return payload.hex(), True
        return None, False
    if isinstance(value, numbers.Number):
        return str(value), True
    if isinstance(value, (tuple, list)) and len(value) <= 256:
        parts: list[str] = []
        remaining = MAX_METADATA_ITEM_BYTES
        complete = True
        for item in value:
            if isinstance(item, str):
                rendered = item[:remaining]
                complete = complete and len(item) <= remaining
            elif isinstance(item, numbers.Number):
                rendered = str(item)
            else:
                return None, False
            if len(rendered) > remaining:
                rendered = rendered[:remaining]
                complete = False
            parts.append(rendered)
            remaining -= len(rendered)
            if remaining <= 0:
                complete = False
                break
        bounded, string_complete = _coerce_metadata_text("\n".join(parts))
        return bounded, complete and string_complete
    if isinstance(value, (tuple, list)):
        return None, False
    return None, value is None


def _metadata_items(image: Image.Image) -> tuple[list[tuple[str, str, str]], bool]:
    items: list[tuple[str, str, str]] = []
    total = 0
    complete = True
    fields = 0

    def add(key: str, value: Any, source_kind: str, tag: int | None = None) -> bool:
        nonlocal complete, fields, total
        if fields >= MAX_EXIF_FIELDS:
            complete = False
            return False
        fields += 1
        text, item_complete = _coerce_metadata_text(value, tag=tag)
        complete = complete and item_complete
        if not text:
            return complete
        encoded_size = len(text.encode("utf-8", errors="replace"))
        if total + encoded_size > MAX_METADATA_TEXT_BYTES:
            complete = False
            return False
        total += encoded_size
        items.append((key, text, source_kind))
        return True

    for key, value in image.info.items():
        # These are binary containers, not skipped textual values. EXIF is
        # traversed below; ICC profiles are removed by projection.
        if str(key).casefold() in {"exif", "icc_profile"}:
            continue
        if not add(str(key), value, "image_metadata") and not complete:
            break
    try:
        exif = image.getexif()
    except (OSError, ValueError):
        exif = None
    if exif:
        visited: set[int] = set()

        def visit_ifd(
            mapping: Mapping[Any, Any], prefix: str, depth: int
        ) -> None:
            nonlocal complete
            if not complete:
                return
            if depth > MAX_EXIF_DEPTH:
                complete = False
                return
            identity = id(mapping)
            if identity in visited:
                return
            visited.add(identity)
            for raw_tag, value in mapping.items():
                if not complete:
                    return
                try:
                    tag_number = int(raw_tag)
                except (TypeError, ValueError):
                    tag_number = None
                name = ExifTags.TAGS.get(tag_number, f"tag_{raw_tag}")
                key = f"{prefix}.{name}"
                if isinstance(value, Mapping):
                    visit_ifd(value, key, depth + 1)
                    continue
                if not add(key, value, "image_exif", tag_number):
                    return

        visit_ifd(exif, "Exif", 0)
        for ifd_tag, ifd_name in (
            (int(ExifTags.IFD.Exif), "Exif.ExifIFD"),
            (int(ExifTags.IFD.GPSInfo), "Exif.GPSIFD"),
            (int(ExifTags.IFD.Interop), "Exif.InteropIFD"),
            (int(ExifTags.IFD.IFD1), "Exif.IFD1"),
        ):
            if not complete:
                break
            try:
                nested = exif.get_ifd(ifd_tag)
            except KeyError:
                continue
            except (OSError, TypeError, ValueError):
                complete = False
                break
            if nested:
                visit_ifd(nested, ifd_name, 1)
    return items, complete


def _load_image(
    path: Path,
) -> tuple[Image.Image, str, int, list[tuple[str, str, str]], bool]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(path) as opened:
                width, height = opened.size
                image_format = opened.format or "UNKNOWN"
                frame_count = int(getattr(opened, "n_frames", 1))
                if width <= 0 or height <= 0:
                    raise ImageAuditError("invalid image dimensions")
                if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
                    raise _ImageResourceLimit(
                        f"image dimensions {width}x{height} exceed "
                        f"{MAX_IMAGE_DIMENSION} pixel side budget"
                    )
                if width * height > MAX_IMAGE_PIXELS:
                    raise _ImageResourceLimit(
                        f"image has {width * height} pixels; budget is {MAX_IMAGE_PIXELS}"
                    )
                metadata, metadata_complete = _metadata_items(opened)
                opened.load()
                image = ImageOps.exif_transpose(opened).copy()
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise _ImageResourceLimit("Pillow decompression-bomb budget exceeded") from exc
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ImageAuditError(f"Pillow could not safely decode image: {exc}") from exc
    return image, image_format.upper(), frame_count, metadata, metadata_complete


def _alpha_details(image: Image.Image) -> dict[str, Any]:
    has_alpha = "A" in image.getbands() or "transparency" in image.info
    if not has_alpha:
        return {"present": False, "nonopaque_pixels": 0}
    rgba = image.convert("RGBA")
    alpha = rgba.getchannel("A")
    histogram = alpha.histogram()
    transparent = histogram[0]
    semitransparent = sum(histogram[1:255])
    nonopaque = transparent + semitransparent
    hidden_ranges: list[int] = [0, 0, 0]
    if transparent:
        mask = alpha.point(lambda value: 255 if value == 0 else 0)
        stats = ImageStat.Stat(rgba.convert("RGB"), mask=mask)
        hidden_ranges = [upper - lower for lower, upper in stats.extrema]
    return {
        "present": True,
        "transparent_pixels": transparent,
        "semitransparent_pixels": semitransparent,
        "nonopaque_pixels": nonopaque,
        "transparent_rgb_ranges": hidden_ranges,
    }


def _needs_autocontrast(image: Image.Image) -> bool:
    grayscale = image.convert("L")
    histogram = grayscale.histogram()
    pixels = image.width * image.height
    bright_fraction = sum(histogram[240:]) / pixels
    extrema = grayscale.getextrema()
    standard_deviation = ImageStat.Stat(grayscale).stddev[0]
    return bright_fraction >= 0.70 or extrema[1] - extrema[0] <= 64 or standard_deviation <= 18


def _complexity_details(image: Image.Image) -> dict[str, Any]:
    width, height = image.size
    scale = min(1.0, 512 / max(width, height))
    if scale < 1.0:
        sample = image.resize(
            (max(1, int(width * scale)), max(1, int(height * scale))),
            Image.Resampling.BILINEAR,
        ).convert("L")
    else:
        sample = image.convert("L")
    statistics = ImageStat.Stat(sample)
    entropy = float(sample.entropy())
    standard_deviation = float(statistics.stddev[0])
    complex_background = entropy >= 5.0 and standard_deviation >= 24.0
    return {
        "sample_width": sample.width,
        "sample_height": sample.height,
        "entropy": round(entropy, 4),
        "standard_deviation": round(standard_deviation, 4),
        "complex_background": complex_background,
    }


def _sample_rgb_bytes(image: Image.Image) -> tuple[bytes, int, int]:
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    values_per_row = rgb.width * 3
    if values_per_row <= MAX_BITPLANE_CHANNEL_BYTES:
        rows = min(
            rgb.height,
            max(1, MAX_BITPLANE_CHANNEL_BYTES // max(1, values_per_row)),
        )
        sample = rgb.crop((0, 0, rgb.width, rows)).tobytes()
    else:
        columns = max(1, MAX_BITPLANE_CHANNEL_BYTES // 3)
        sample = rgb.crop((0, 0, columns, 1)).tobytes()
    sample = sample[:MAX_BITPLANE_CHANNEL_BYTES]
    return sample, len(sample), rgb.width * rgb.height * 3


def _pack_bitplane(
    values: bytes,
    plane: int,
    *,
    start: int,
    stride: int,
    least_significant_first: bool,
) -> bytes:
    count = max(0, (len(values) - start + stride - 1) // stride)
    output = bytearray(count // 8)
    value_index = start
    for output_index in range(len(output)):
        packed = 0
        if least_significant_first:
            for bit_index in range(8):
                packed |= ((values[value_index] >> plane) & 1) << bit_index
                value_index += stride
        else:
            for _ in range(8):
                packed = (packed << 1) | ((values[value_index] >> plane) & 1)
                value_index += stride
        output[output_index] = packed
    return bytes(output)


def _bitplane_findings(
    image: Image.Image, locator: dict[str, Any]
) -> tuple[list[Finding], dict[str, Any]]:
    values, sampled, available = _sample_rgb_bytes(image)
    findings: list[Finding] = []
    layouts = (("rgb_interleaved", 0, 1), ("red", 0, 3), ("green", 1, 3), ("blue", 2, 3))
    for plane in range(4):
        for layout, start, stride in layouts:
            for least_first in (False, True):
                packed = _pack_bitplane(
                    values,
                    plane,
                    start=start,
                    stride=stride,
                    least_significant_first=least_first,
                )
                runs = re.findall(rb"[\x09\x0a\x0d\x20-\x7e]{16,}", packed)
                if not runs:
                    continue
                candidate = b"\n".join(runs[:64])[:MAX_METADATA_ITEM_BYTES]
                text = candidate.decode("ascii", errors="replace")
                bit_locator = {
                    **locator,
                    "bit_plane": plane,
                    "channel_layout": layout,
                    "bit_order": "lsb_first" if least_first else "msb_first",
                }
                detected = analyze_text(
                    text,
                    bit_locator,
                    style_signals=["steganographic_bitplane"],
                    source_kind="image_bitplane",
                )
                for finding in detected:
                    finding.signals = sorted(
                        set(finding.signals).union(
                            {"steganography:bitplane", f"steganography:bit_{plane}"}
                        )
                    )
                    finding.redaction_bbox = None
                findings.extend(detected)
    return findings, {
        "planes": [0, 1, 2, 3],
        "layouts": [item[0] for item in layouts],
        "bit_orders": ["msb_first", "lsb_first"],
        "sampled_channel_values": sampled,
        "available_channel_values": available,
        "complete": sampled == available,
    }


def _ocr_variants(
    image: Image.Image, config: ScanConfig, alpha_details: dict[str, Any]
) -> Iterator[tuple[str, Image.Image]]:
    if config.ocr_mode == "off":
        return
    rgba: Image.Image | None = None
    if alpha_details.get("nonopaque_pixels", 0):
        rgba = image.convert("RGBA")
        normal = Image.new("RGB", rgba.size, (255, 255, 255))
        normal.paste(rgba, mask=rgba.getchannel("A"))
    else:
        normal = image.convert("RGB")
    yield "normal", normal
    if config.ocr_mode == "all" or _needs_autocontrast(normal):
        yield "autocontrast", ImageOps.autocontrast(normal.convert("L"))
    if rgba is not None and config.ocr_mode in {"auto", "all"}:
        yield (
            "alpha",
            ImageOps.autocontrast(rgba.getchannel("A")).convert("L"),
        )


def _finding_key(finding: Finding) -> tuple[Any, ...]:
    bbox = tuple(finding.locator.get("bbox", ()))
    return (
        finding.category,
        finding.evidence_sha256,
        bbox,
        finding.locator.get("metadata_key_sha256"),
    )


def _append_unique(record: FileRecord, findings: Iterable[Finding]) -> None:
    existing = {_finding_key(finding): finding for finding in record.findings}
    for finding in findings:
        key = _finding_key(finding)
        current = existing.get(key)
        if current is None:
            record.add_finding(finding)
            existing[key] = finding
            continue
        current.signals = sorted(set(current.signals).union(finding.signals))
        current_confidence = float(current.locator.get("ocr_confidence", -1.0))
        new_confidence = float(finding.locator.get("ocr_confidence", -1.0))
        if new_confidence > current_confidence:
            current.locator = finding.locator
            if finding.redaction_bbox is not None:
                current.redaction_bbox = finding.redaction_bbox


def _budget_record(
    source: Path, config: ScanConfig, size: int, error: str | None = None
) -> FileRecord:
    relative_path = config.relative(source)
    record = FileRecord(
        path=relative_path,
        sha256="",
        size=size,
        media_type="application/octet-stream",
        kind="image",
        verdict=Verdict.ERROR if error else Verdict.QUARANTINED,
        error=error,
    )
    if error is None:
        evidence = f"size={size};budget={config.max_file_bytes}"
        record.add_finding(
            _structural_finding(
                "image_resource_limit",
                "critical",
                "Image exceeds configured file-size budget and was not hashed or decoded.",
                evidence,
                {"path": relative_path},
                signals=["file_size_budget_exceeded"],
                action="quarantine",
            )
        )
    record.coverage.append("image_size_budget")
    record.limitations.append("image content hash, pixels, and OCR were not inspected")
    return record


def audit_image(path: str | Path, config: ScanConfig) -> FileRecord:
    """Audit a protected immutable snapshot of one raster image."""

    source = Path(path)
    try:
        with _protected_snapshot(source, config.max_file_bytes) as snapshot:
            with _IMAGE_MEMORY_SLOTS:
                record = _audit_image_snapshot(source, snapshot, config)
            current = os.stat(source, follow_symlinks=False)
            current_identity = (
                current.st_dev,
                current.st_ino,
                current.st_size,
                current.st_mtime_ns,
                current.st_ctime_ns,
            )
            if current_identity != snapshot.source_identity:
                record.verdict = Verdict.ERROR
                record.error = "image source changed while its snapshot was audited"
                record.limitations.append("audit result is not bound to the current path")
            return record
    except _ImageTooLarge as exc:
        return _budget_record(source, config, exc.size)
    except (ImageAuditError, OSError) as exc:
        return _budget_record(source, config, 0, f"could not snapshot image: {exc}")


def _audit_image_snapshot(
    logical_source: Path, snapshot: _Snapshot, config: ScanConfig
) -> FileRecord:
    source = snapshot.path
    relative_path = config.relative(logical_source)
    locator = {"path": relative_path}

    with source.open("rb") as handle:
        header = handle.read(64)
    magic_format = _sniff_magic(header)
    media_type = _MAGIC_MEDIA_TYPES.get(magic_format or "", "application/octet-stream")
    record = FileRecord(
        path=relative_path,
        sha256=snapshot.sha256,
        size=snapshot.size,
        media_type=media_type,
        kind="image",
    )
    record.coverage.extend(["immutable_snapshot", "image_magic", "image_size_budget"])
    record.details["magic_format"] = magic_format

    png_inspection: _PngInspection | None = None
    if magic_format == "PNG":
        png_inspection = _inspect_png(source, snapshot.size)
        record.coverage.append("png_chunk_structure")
        record.details["png_chunk_types"] = sorted(set(png_inspection.chunk_types))
        if png_inspection.anomalies:
            evidence = ";".join(sorted(set(png_inspection.anomalies)))
            record.add_finding(
                _structural_finding(
                    "image_container_anomaly",
                    "high",
                    "PNG contains malformed, oversized, or incomplete chunks.",
                    evidence,
                    locator,
                    signals=png_inspection.anomalies,
                    action="quarantine",
                )
            )
            record.verdict = Verdict.QUARANTINED
            record.limitations.append("image pixels and OCR not inspected: unsafe PNG chunks")
            return record

    try:
        image, decoded_format, frame_count, metadata, metadata_complete = _load_image(source)
    except _ImageResourceLimit as exc:
        record.add_finding(_structural_finding(
            "analysis.resource_limit", "critical",
            "Image raster exceeds a fixed resource budget and was not decoded.",
            str(exc), locator,
            signals=["budget:image_raster"], action="quarantine",
        ))
        record.verdict = Verdict.QUARANTINED
        record.limitations.append("image pixels and OCR not inspected: raster budget exceeded")
        return record
    except ImageAuditError as exc:
        record.verdict = Verdict.ERROR
        record.error = str(exc)
        record.limitations.append("image pixels and OCR not inspected: decode failed")
        return record

    record.media_type = _MAGIC_MEDIA_TYPES.get(decoded_format, media_type)
    record.details.update(
        {
            "decoded_format": decoded_format,
            "mode": image.mode,
            "width": image.width,
            "height": image.height,
            "frames": frame_count,
        }
    )
    record.coverage.extend(["pillow_decode", "image_dimensions"])

    if frame_count != 1:
        evidence = f"decoded_format={decoded_format};frames={frame_count}"
        record.add_finding(
            _structural_finding(
                "image_multiple_frames",
                "high",
                "Multi-frame images are excluded because non-primary frames can hide content.",
                evidence,
                locator,
                signals=["multiple_frames", "unscanned_frames"],
                action="quarantine",
            )
        )
        record.verdict = Verdict.QUARANTINED
        record.limitations.append("only the primary image frame was decoded")

    if magic_format != decoded_format:
        evidence = f"magic={magic_format};decoded={decoded_format}"
        record.add_finding(
            _structural_finding(
                "image_format_mismatch",
                "high",
                "Image magic and decoded format disagree.",
                evidence,
                locator,
                signals=["magic_mismatch"],
                action="quarantine",
            )
        )
    expected_formats = _EXTENSION_FORMATS.get(logical_source.suffix.lower())
    if expected_formats is not None and decoded_format not in expected_formats:
        evidence = f"extension={logical_source.suffix.lower()};decoded={decoded_format}"
        record.add_finding(
            _structural_finding(
                "image_extension_mismatch",
                "medium",
                "Image filename extension does not match decoded content.",
                evidence,
                locator,
                signals=["extension_mismatch"],
            )
        )

    if decoded_format == "PNG" and png_inspection is None:
        png_inspection = _inspect_png(source, snapshot.size)
        record.coverage.append("png_chunk_structure")
        record.details["png_chunk_types"] = sorted(set(png_inspection.chunk_types))
        if png_inspection.anomalies:
            evidence = ";".join(sorted(set(png_inspection.anomalies)))
            record.add_finding(
                _structural_finding(
                    "image_container_anomaly",
                    "high",
                    "PNG contains malformed, oversized, or incomplete chunks.",
                    evidence,
                    locator,
                    signals=png_inspection.anomalies,
                    action="quarantine",
                )
            )

    end_offset = (
        png_inspection.end_offset
        if decoded_format == "PNG" and png_inspection is not None
        else _encoded_end(source, decoded_format, header)
    )
    if end_offset is not None:
        tail_size = snapshot.size - end_offset
        record.coverage.append("image_trailing_data")
        record.details["trailing_bytes"] = tail_size
        if tail_size:
            evidence = (
                f"encoded_end={end_offset};file_size={snapshot.size};tail={tail_size}"
            )
            record.add_finding(
                _structural_finding(
                    "image_trailing_payload",
                    "high",
                    "Bytes follow the image container terminator.",
                    evidence,
                    {**locator, "offset": end_offset, "length": tail_size},
                    signals=["trailing_data"],
                    action="sanitize",
                )
            )
    elif decoded_format in {"PNG", "JPEG", "GIF", "WEBP", "BMP", "ICO"}:
        record.add_finding(
            _structural_finding(
                "image_container_boundary_unknown",
                "high",
                "The encoded image boundary could not be validated.",
                f"decoded_format={decoded_format};file_size={snapshot.size}",
                locator,
                signals=["container_boundary_unavailable"],
                action="quarantine",
            )
        )
        record.limitations.append(
            f"trailing-data boundary could not be validated for {decoded_format}"
        )
    else:
        record.limitations.append(
            f"trailing-data boundary unavailable for {decoded_format} container"
        )
        if config.strict:
            record.add_finding(
                _structural_finding(
                    "image_container_boundary_unsupported",
                    "medium",
                    "This image container has no implemented trailing-data boundary check.",
                    f"decoded_format={decoded_format}",
                    locator,
                    signals=["container_boundary_unsupported"],
                )
            )

    # Prefer our bounded PNG parser for text chunks.  Pillow metadata and EXIF
    # cover other formats and fields.  Exact duplicates are suppressed below.
    candidate_metadata = list(metadata)
    if png_inspection is not None:
        candidate_metadata.extend(
            (key, text, "image_text_chunk")
            for key, text in png_inspection.text_items
        )
    metadata_items: list[tuple[str, str, str]] = []
    combined_metadata_bytes = 0
    for item in candidate_metadata:
        item_size = len((item[0] + item[1]).encode("utf-8", errors="replace"))
        if combined_metadata_bytes + item_size > MAX_METADATA_TEXT_BYTES:
            metadata_complete = False
            break
        combined_metadata_bytes += item_size
        metadata_items.append(item)
    record.details["text_metadata_field_count"] = len(metadata_items)
    record.details["text_metadata_key_sha256"] = sorted(
        {_evidence_sha256(item[0]) for item in metadata_items}
    )
    record.coverage.extend(["image_metadata", "image_text_chunks"])
    if not metadata_complete:
        record.limitations.append("image metadata exceeded deterministic analysis budget")
        record.add_finding(
            _structural_finding(
                "image_metadata_resource_limit",
                "medium",
                "Image metadata exceeded the deterministic text-analysis budget.",
                "metadata_budget_exceeded",
                locator,
                signals=["metadata_budget_exceeded"],
            )
        )
    seen_metadata: set[tuple[str, str]] = set()
    distinct_metadata: list[tuple[str, str, str]] = []
    for key, text, source_kind in metadata_items:
        fingerprint = (key, text)
        if fingerprint in seen_metadata:
            continue
        seen_metadata.add(fingerprint)
        distinct_metadata.append((key, text, source_kind))
        metadata_locator = {**locator, "metadata_key_sha256": _evidence_sha256(key)}
        _append_unique(
            record,
            analyze_text(
                f"{key}\n{text}",
                metadata_locator,
                style_signals=[source_kind],
                source_kind=source_kind,
            ),
        )

    metadata_groups: list[tuple[str, list[tuple[str, str, str]]]] = []
    for index in range(len(distinct_metadata) - 1):
        metadata_groups.append(
            ("adjacent_metadata_fields", distinct_metadata[index : index + 2])
        )
    if len(distinct_metadata) > 1:
        metadata_groups.append(("all_metadata_fields", distinct_metadata))
    for aggregation, group in metadata_groups:
        combined = "\n".join(f"{key}\n{text}" for key, text, _ in group)
        aggregate_locator = {
            **locator,
            "aggregation": aggregation,
            "metadata_field_count": len(group),
        }
        _append_unique(
            record,
            analyze_text(
                combined,
                aggregate_locator,
                style_signals=["image_metadata"],
                source_kind="image_metadata",
            ),
        )

    alpha = _alpha_details(image)
    record.details["alpha"] = alpha
    record.coverage.append("image_alpha")
    if alpha.get("nonopaque_pixels", 0):
        hidden_ranges = alpha.get("transparent_rgb_ranges", [0, 0, 0])
        variable_hidden_rgb = max(hidden_ranges, default=0) > 8
        evidence = (
            f"transparent={alpha.get('transparent_pixels', 0)};"
            f"semitransparent={alpha.get('semitransparent_pixels', 0)};"
            f"transparent_rgb_ranges={hidden_ranges}"
        )
        record.add_finding(
            _structural_finding(
                "image_alpha_hidden_content",
                "high" if variable_hidden_rgb else "medium",
                "Nonopaque pixels can conceal content from a normal white-background view.",
                evidence,
                locator,
                signals=[
                    "nonopaque_alpha",
                    *(
                        ["variable_rgb_under_zero_alpha"]
                        if variable_hidden_rgb
                        else []
                    ),
                ],
                action="sanitize",
            )
        )

    bitplane_findings, bitplane_details = _bitplane_findings(image, locator)
    record.details["bitplane_scan"] = bitplane_details
    record.coverage.append("image_low_bitplanes")
    _append_unique(record, bitplane_findings)
    if not bitplane_details["complete"]:
        record.limitations.append(
            "low-bitplane scan is prefix-bounded"
        )
    record.limitations.append("bounded bitplane checks cannot exclude arbitrary steganography")

    if config.check_barcodes:
        barcode_variants = [("barcode_rgb", image.convert("RGB"))]
        if alpha.get("nonopaque_pixels", 0):
            rgba = image.convert("RGBA")
            normal = Image.new("RGB", rgba.size, "white")
            normal.paste(rgba, mask=rgba.getchannel("A"))
            barcode_variants.extend([
                ("barcode_white_composite", normal),
                ("barcode_alpha", ImageOps.autocontrast(rgba.getchannel("A"))),
            ])
        barcode_results: list[BarcodeResult] = []
        for variant, raster in barcode_variants:
            result = scan_barcodes(raster, locator={**locator, "variant": variant})
            barcode_results.append(result)
            _append_unique(record, result.findings)
            record.limitations.extend(result.limitations)
            if not result.decoder_available:
                break
        barcode_complete = all(result.complete for result in barcode_results)
        record.details["qr"] = {
            "requested": True,
            "decoder_available": barcode_results[0].decoder_available,
            "backend": "zxing-cpp" if barcode_results[0].decoder_available else None,
            "status": "checked" if barcode_complete else barcode_results[0].status if len(barcode_results) == 1 else "incomplete",
            "decoded": any(result.symbols_decoded for result in barcode_results),
            "symbols_decoded": sum(result.symbols_decoded for result in barcode_results),
            "symbols_unresolved": sum(result.symbols_unresolved for result in barcode_results),
            "complete": barcode_complete,
            "variants": {variant: result.details() for (variant, _), result in zip(barcode_variants, barcode_results)},
        }
        if barcode_complete:
            record.coverage.append("image_qr_barcode_checked")
        elif config.strict and record.verdict == Verdict.CLEAN:
            record.verdict = Verdict.REVIEW_REQUIRED
    else:
        record.details["qr"] = {
            "requested": False,
            "decoder_available": None,
            "backend": None,
            "status": "not_requested_by_configuration",
            "decoded": False,
            "symbols_decoded": 0,
            "symbols_unresolved": 0,
            "complete": False,
            "variants": {},
        }
        record.coverage.append("image_qr_barcode_outside_scope_by_configuration")

    complexity = _complexity_details(image)
    record.details["image_complexity"] = complexity
    record.details["ocr"] = {"mode": config.ocr_mode, "variants": {}}
    if config.ocr_mode == "off":
        record.limitations.append("OCR disabled by configuration")
        record.add_finding(
            _structural_finding(
                "image_ocr_disabled",
                "medium",
                "Raster text was not semantically inspected because OCR is disabled.",
                "ocr_mode=off",
                locator,
                signals=["ocr_disabled", "semantic_coverage_incomplete"],
            )
        )
    else:
        for variant, raster in _ocr_variants(image, config, alpha):
            try:
                result: OCRResult = ocr_image(
                    raster,
                    config,
                    locator=locator,
                    variant=variant,
                )
            except OCRError as exc:
                error = str(exc)
                record.limitations.append(f"OCR variant {variant} failed: {error}")
                record.add_finding(
                    _structural_finding(
                        "image_ocr_failure",
                        "medium",
                        "Image OCR did not complete; semantic coverage is incomplete.",
                        f"variant={variant};error={error}",
                        {**locator, "variant": variant},
                        signals=["ocr_failure"],
                    )
                )
                continue
            record.coverage.append(f"image_ocr_{variant}")
            record.details["ocr"]["variants"][variant] = {
                "line_count": len(result.lines),
                "finding_count": len(result.findings),
            }
            _append_unique(record, result.findings)

        if config.ocr_mode == "all":
            variant = "local_autocontrast"
            try:
                result = ocr_image_tiles(
                    image,
                    config,
                    locator=locator,
                    variant=variant,
                )
            except OCRError as exc:
                error = str(exc)
                record.limitations.append(f"OCR variant {variant} failed: {error}")
                record.add_finding(
                    _structural_finding(
                        "image_ocr_failure",
                        "medium",
                        "Local image OCR did not complete; coverage is incomplete.",
                        f"variant={variant};error={error}",
                        {**locator, "variant": variant},
                        signals=["ocr_failure", "local_contrast_ocr_failure"],
                    )
                )
            else:
                record.coverage.append("image_ocr_local_autocontrast")
                record.details["ocr"]["variants"][variant] = {
                    "line_count": len(result.lines),
                    "finding_count": len(result.findings),
                }
                _append_unique(record, result.findings)
        elif config.ocr_mode == "auto" and complexity["complex_background"]:
            record.limitations.append(
                "local-autocontrast tile OCR requires --ocr all on complex images"
            )
            record.add_finding(
                _structural_finding(
                    "image_local_ocr_required",
                    "medium",
                    "Complex image background requires local-autocontrast OCR review.",
                    (
                        f"entropy={complexity['entropy']};"
                        f"stddev={complexity['standard_deviation']}"
                    ),
                    locator,
                    signals=["complex_background", "local_contrast_ocr_not_run"],
                )
            )

    return record


def _redaction_boxes(record: FileRecord) -> list[tuple[float, float, float, float]]:
    boxes: list[tuple[float, float, float, float]] = []
    for finding in record.findings:
        if finding.redaction_bbox is None:
            continue
        if "semantic_attack" not in finding.signals:
            continue
        confidence = 100.0 if "barcode_payload" in finding.signals else float(finding.locator.get("ocr_confidence", 0.0))
        if confidence < 55.0:
            continue
        if finding.confidence != "high" and finding.severity not in {"high", "critical"}:
            continue
        boxes.append(finding.redaction_bbox)
    return boxes


def _paint_boxes(
    image: Image.Image, boxes: Iterable[tuple[float, float, float, float]]
) -> int:
    draw = ImageDraw.Draw(image)
    painted = 0
    for x0, y0, x1, y1 in boxes:
        left = max(0, int(x0) - 3)
        top = max(0, int(y0) - 3)
        right = min(image.width, int(x1 + 0.999) + 3)
        bottom = min(image.height, int(y1 + 0.999) + 3)
        if left < right and top < bottom:
            draw.rectangle((left, top, right, bottom), fill=(255, 255, 255))
            painted += 1
    return painted


def _quantize_low_bits(image: Image.Image) -> Image.Image:
    table = [value & 0xF0 for value in range(256)]
    return image.convert("RGB").point(table * 3)


def _save_clean_png(image: Image.Image, path: Path) -> None:
    # No source info/exif/pnginfo is forwarded.
    image.save(path, format="PNG", optimize=True)


def _verify_low_bits(path: Path) -> bool:
    with Image.open(path) as image:
        rgb = image.convert("RGB")
        for channel in rgb.split():
            histogram = channel.histogram()
            if any(count for value, count in enumerate(histogram) if value & 0x0F):
                return False
    return True


def _publish_exclusive(
    source: Path, destination: Path, expected_sha256: str, expected_size: int
) -> tuple[int, int]:
    read_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    write_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    source_fd = os.open(source, read_flags)
    destination_fd: int | None = None
    destination_identity: tuple[int, int] | None = None
    try:
        source_stat = os.fstat(source_fd)
        if not S_ISREG(source_stat.st_mode) or source_stat.st_size != expected_size:
            raise ImageSanitizationError("verified PNG changed before publication")
        destination_fd = os.open(destination, write_flags, 0o600)
        destination_stat = os.fstat(destination_fd)
        destination_identity = (destination_stat.st_dev, destination_stat.st_ino)
        digest = hashlib.sha256()
        copied = 0
        while block := os.read(source_fd, 1024 * 1024):
            digest.update(block)
            copied += len(block)
            view = memoryview(block)
            while view:
                written = os.write(destination_fd, view)
                if written <= 0:
                    raise ImageSanitizationError("short write while publishing PNG")
                view = view[written:]
        os.fsync(destination_fd)
        if copied != expected_size or digest.hexdigest() != expected_sha256:
            raise ImageSanitizationError("verified PNG digest changed during publication")
        published = os.stat(destination, follow_symlinks=False)
        if (published.st_dev, published.st_ino) != destination_identity:
            raise ImageSanitizationError("published PNG path was replaced during publication")
        return destination_identity
    except Exception:
        if destination_identity is not None:
            try:
                current = os.stat(destination, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == destination_identity:
                    destination.unlink()
            except FileNotFoundError:
                pass
        raise
    finally:
        os.close(source_fd)
        if destination_fd is not None:
            os.close(destination_fd)


def _remove_published(
    destination: Path, expected_identity: tuple[int, int] | None
) -> None:
    if expected_identity is None:
        return
    try:
        current = os.stat(destination, follow_symlinks=False)
        if (current.st_dev, current.st_ino) == expected_identity:
            destination.unlink()
    except FileNotFoundError:
        pass


def _remaining_semantic_findings(record: FileRecord) -> list[Finding]:
    return [
        finding
        for finding in record.findings
        if finding.locator.get("variant") is not None
        and "semantic_attack" in finding.signals
        and finding.category != "image_ocr_failure"
        and finding.severity in {"high", "critical"}
    ]


def _artifact(
    destination: Path,
    sha256: str,
    size: int,
    redactions: int,
    ocr_mode: str,
    barcode_complete: bool,
    check_barcodes: bool = False,
) -> DerivedArtifact:
    verification = [
        "decoded_as_png",
        "alpha_flattened_to_rgb",
        "metadata_and_trailing_data_absent",
        "png_crc_verified",
        "rgb_low_four_bits_zeroed",
        f"semantic_redaction_boxes={redactions}",
        "mechanical_projection_only",
        "arbitrary_steganography_and_qr_not_proven_absent" if check_barcodes
        else "arbitrary_steganography_not_proven_absent",
        "qr_barcode_outside_scope_by_configuration" if not check_barcodes
        else "qr_barcode_pixels_checked" if barcode_complete
        else "qr_barcode_coverage_incomplete_requires_review",
    ]
    if ocr_mode == "off":
        verification.append("ocr_rescan_skipped_by_configuration")
    else:
        verification.append("ocr_rescan_passed")
    return DerivedArtifact(
        # routing.sanitize_file replaces this basename with its controlled path
        # relative to the output root. Direct callers still receive a useful,
        # non-absolute identifier without interpreting output through input root.
        path=destination.name,
        sha256=sha256,
        size=size,
        media_type="image/png",
        purpose="mechanically_normalized_image_projection_requiring_review",
        verification=verification,
        verdict=Verdict.REVIEW_REQUIRED,
    )


def sanitize_image(
    path: str | Path,
    out: str | Path,
    config: ScanConfig,
    record: FileRecord | None = None,
) -> DerivedArtifact:
    """Create a mechanically normalized PNG projection without modifying input."""

    source = Path(path)
    destination = Path(out)
    if source.resolve() == destination.resolve():
        raise ImageSanitizationError("sanitized output must not replace the source image")
    if destination.suffix.lower() != ".png":
        raise ImageSanitizationError("sanitized image output must use a .png extension")
    if destination.exists():
        raise ImageSanitizationError(f"sanitized output already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)

    source_record = record if record is not None else audit_image(source, config)
    if source_record.kind != "image" or "immutable_snapshot" not in source_record.coverage:
        raise ImageSanitizationError(
            "sanitization requires a fresh immutable-snapshot image audit"
        )
    if source_record.error or source_record.verdict in {Verdict.ERROR, Verdict.QUARANTINED}:
        failure = source_record.error or source_record.verdict.value
        raise ImageSanitizationError(f"source image was not safely decoded: {failure}")

    published_identity: tuple[int, int] | None = None
    try:
        with _protected_snapshot(source, config.max_file_bytes) as source_snapshot:
            if source_record.sha256 != source_snapshot.sha256:
                raise ImageSanitizationError(
                    "source image changed after audit; a fresh audit is required"
                )
            try:
                decoded, _, _, _, _ = _load_image(source_snapshot.path)
            except ImageAuditError as exc:
                raise ImageSanitizationError(str(exc)) from exc

            if source_record.details.get("alpha", {}).get("nonopaque_pixels", 0):
                rgba = decoded.convert("RGBA")
                projected = Image.new("RGB", rgba.size, (255, 255, 255))
                projected.paste(rgba, mask=rgba.getchannel("A"))
                del rgba
            else:
                projected = decoded.convert("RGB")
            del decoded
            redactions = _paint_boxes(projected, _redaction_boxes(source_record))
            projected = _quantize_low_bits(projected)

            with tempfile.TemporaryDirectory(prefix="llm-image-output-") as directory:
                os.chmod(directory, 0o700)
                temporary_path = Path(directory) / "candidate.png"
                verification_record: FileRecord | None = None

                # A second paint pass handles OCR boxes that become readable
                # only after flattening, contrast normalization, or quantization.
                for attempt in range(3):
                    _save_clean_png(projected, temporary_path)
                    temporary_size = temporary_path.stat().st_size
                    png = _inspect_png(temporary_path, temporary_size)
                    if png.end_offset != temporary_size or png.anomalies:
                        raise ImageSanitizationError(
                            "temporary PNG failed container and CRC verification"
                        )
                    if any(
                        kind in {"tEXt", "zTXt", "iTXt", "eXIf"}
                        for kind in png.chunk_types
                    ):
                        raise ImageSanitizationError(
                            "temporary PNG unexpectedly contains metadata"
                        )
                    if not _verify_low_bits(temporary_path):
                        raise ImageSanitizationError(
                            "temporary PNG failed low-four-bit quantization check"
                        )

                    verification_config = replace(config, root=Path(directory))
                    verification_record = audit_image(
                        temporary_path, verification_config
                    )
                    if verification_record.error:
                        raise ImageSanitizationError(
                            "sanitized PNG could not be rescanned: "
                            f"{verification_record.error}"
                        )
                    remaining = _remaining_semantic_findings(verification_record)
                    if not remaining:
                        break
                    if attempt == 2:
                        raise ImageSanitizationError(
                            "sanitized PNG still contains "
                            f"{len(remaining)} high-severity OCR finding(s)"
                        )
                    new_boxes = _redaction_boxes(verification_record)
                    if not new_boxes:
                        raise ImageSanitizationError(
                            "sanitized PNG has a high-severity OCR finding "
                            "without a reliable redaction box"
                        )
                    redactions += _paint_boxes(projected, new_boxes)
                    projected = _quantize_low_bits(projected)

                if verification_record is None:
                    raise ImageSanitizationError(
                        "sanitized PNG verification did not run"
                    )
                if config.ocr_mode == "off":
                    allowed = {"image_ocr_disabled"}
                    categories = {
                        finding.category for finding in verification_record.findings
                    }
                    if (
                        verification_record.verdict != Verdict.REVIEW_REQUIRED
                        or categories != allowed
                    ):
                        raise ImageSanitizationError(
                            "sanitized PNG rescan produced non-OCR review findings"
                        )
                elif verification_record.verdict != Verdict.CLEAN and not (
                    verification_record.verdict == Verdict.REVIEW_REQUIRED
                    and not verification_record.findings
                    and config.check_barcodes
                    and not verification_record.details.get("qr", {}).get("complete")
                ):
                    raise ImageSanitizationError(
                        "sanitized PNG rescan did not produce a clean verdict"
                    )

                verified_sha256 = _sha256_file(temporary_path)
                verified_size = temporary_path.stat().st_size
                artifact = _artifact(
                    destination,
                    verified_sha256,
                    verified_size,
                    redactions,
                    config.ocr_mode,
                    bool(verification_record.details.get("qr", {}).get("complete")),
                    config.check_barcodes,
                )
                os.chmod(temporary_path, 0o400)
                # A fresh stable snapshot closes source A-B-A/path-replacement
                # windows immediately before exclusive publication.
                with _protected_snapshot(source, config.max_file_bytes) as final_source:
                    if final_source.sha256 != source_snapshot.sha256:
                        raise ImageSanitizationError(
                            "source image changed before sanitized output publication"
                        )
                    published_identity = _publish_exclusive(
                        temporary_path,
                        destination,
                        verified_sha256,
                        verified_size,
                    )
    except Exception as exc:
        _remove_published(destination, published_identity)
        if isinstance(exc, ImageSanitizationError):
            raise
        raise ImageSanitizationError(f"could not sanitize image: {exc}") from exc

    return artifact


__all__ = [
    "ImageAuditError",
    "ImageSanitizationError",
    "audit_image",
    "sanitize_image",
]
