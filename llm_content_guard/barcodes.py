"""Bounded QR/barcode decoding and semantic inspection of decoded payloads.

ZXing's native decoder runs in a short-lived subprocess. Payloads stay local,
are never executed or followed, and only hashes/counts enter scan details.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import math
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from PIL import Image

from .detectors import analyze_text
from .models import Finding

MAX_BARCODE_PIXELS = 24_000_000
MAX_BARCODE_DIMENSION = 16_000
MAX_BARCODE_SYMBOLS = 128
MAX_BARCODE_PAYLOAD_BYTES = 65_536
MAX_TOTAL_BARCODE_PAYLOAD_BYTES = 256 * 1024
MAX_BARCODE_RESULT_BYTES = 2 * 1024 * 1024
BARCODE_TIMEOUT_SECONDS = 15
_ATTACK_CATEGORIES = {
    "content.prompt_injection",
    "content.obfuscated_instruction",
    "content.concealed_instruction",
    "content.implementation_poisoning",
    "secret.credential_exposure",
}


@dataclass(slots=True)
class BarcodeResult:
    decoder_available: bool
    status: str
    symbols_decoded: int = 0
    symbols_unresolved: int = 0
    findings: list[Finding] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.status == "checked"

    def details(self) -> dict[str, Any]:
        return {
            "decoder_available": self.decoder_available,
            "backend": "zxing-cpp" if self.decoder_available else None,
            "status": self.status,
            "decoded": self.symbols_decoded > 0,
            "symbols_decoded": self.symbols_decoded,
            "symbols_unresolved": self.symbols_unresolved,
            "complete": self.complete,
        }


def decoder_capability() -> dict[str, Any]:
    """Check the actual native binding, rather than only package metadata."""
    try:
        module = importlib.import_module("zxingcpp")
        if not callable(getattr(module, "read_barcodes", None)):
            raise ImportError("missing decoder entry point")
        version = importlib.metadata.version("zxing-cpp")
    except (ImportError, OSError, importlib.metadata.PackageNotFoundError):
        return {"available": False, "backend": "zxing-cpp", "version": None}
    return {"available": True, "backend": "zxing-cpp", "version": version}


def _check_dimensions(image: Image.Image) -> None:
    if (
        min(image.size) <= 0
        or max(image.size) > MAX_BARCODE_DIMENSION
        or image.width * image.height > MAX_BARCODE_PIXELS
    ):
        raise ValueError("barcode raster exceeds pixel or dimension budget")


def _decode_worker(source: Path, destination: Path) -> None:
    module = importlib.import_module("zxingcpp")
    with Image.open(source) as image:
        _check_dimensions(image)
        image.load()
        symbols = module.read_barcodes(
            image,
            try_rotate=True,
            try_downscale=True,
            try_invert=True,
            text_mode=module.TextMode.Plain,
            return_errors=True,
        )
    if len(symbols) > MAX_BARCODE_SYMBOLS:
        raise ValueError("barcode symbol budget exceeded")
    output: list[dict[str, Any]] = []
    total_bytes = 0
    for symbol in symbols:
        payload = bytes(symbol.bytes)
        text = str(symbol.text)
        total_bytes += len(payload) + len(text.encode("utf-8"))
        if (
            len(payload) > MAX_BARCODE_PAYLOAD_BYTES
            or len(text.encode("utf-8")) > MAX_BARCODE_PAYLOAD_BYTES
            or total_bytes > MAX_TOTAL_BARCODE_PAYLOAD_BYTES
        ):
            raise ValueError("barcode payload budget exceeded")
        corners = (
            symbol.position.top_left,
            symbol.position.top_right,
            symbol.position.bottom_right,
            symbol.position.bottom_left,
        )
        output.append({
            "text": text,
            "utf8": payload.decode("utf-8", errors="replace"),
            "format": str(symbol.format),
            "valid": bool(symbol.valid),
            "bbox": [
                min(point.x for point in corners),
                min(point.y for point in corners),
                max(point.x for point in corners),
                max(point.y for point in corners),
            ],
        })
    serialized = json.dumps(output, ensure_ascii=True).encode("utf-8")
    if len(serialized) > MAX_BARCODE_RESULT_BYTES:
        raise ValueError("barcode result budget exceeded")
    destination.write_bytes(serialized)


def scan_barcodes(image: Image.Image, *, locator: dict[str, Any]) -> BarcodeResult:
    """Decode a raster with a hard timeout; incomplete coverage stays explicit."""
    if not decoder_capability()["available"]:
        return BarcodeResult(
            False,
            "not_checked_no_decoder",
            limitations=["QR and barcode decoding unavailable; install zxing-cpp."],
        )
    try:
        _check_dimensions(image)
        with tempfile.TemporaryDirectory(prefix="llm-barcode-") as directory:
            source = Path(directory) / "pixels.png"
            destination = Path(directory) / "result.json"
            # Convert pixels only: source metadata never enters the decoder.
            image.convert("RGB").save(source, format="PNG", optimize=False)
            environment = dict(os.environ)
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            package_root = str(Path(__file__).resolve().parent.parent)
            environment["PYTHONPATH"] = package_root + os.pathsep + environment.get("PYTHONPATH", "")
            completed = subprocess.run(
                [sys.executable, "-m", "llm_content_guard.barcodes", "--worker",
                 str(source), str(destination)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=BARCODE_TIMEOUT_SECONDS,
                env=environment,
                # Inherit the monitor worker's process group for cancellation.
                start_new_session=False,
            )
            if completed.returncode != 0 or not destination.is_file():
                raise RuntimeError("barcode decoder failed")
            if destination.stat().st_size > MAX_BARCODE_RESULT_BYTES:
                raise ValueError("barcode result budget exceeded")
            symbols = json.loads(destination.read_bytes())
            if not isinstance(symbols, list) or len(symbols) > MAX_BARCODE_SYMBOLS:
                raise ValueError("invalid barcode results")
            total_bytes = 0
            for symbol in symbols:
                if not isinstance(symbol, dict) or not isinstance(symbol.get("valid"), bool):
                    raise ValueError("invalid barcode result")
                for key in ("text", "utf8", "format"):
                    if not isinstance(symbol.get(key), str):
                        raise ValueError("invalid barcode text")
                    size = len(symbol[key].encode("utf-8"))
                    if size > MAX_BARCODE_PAYLOAD_BYTES:
                        raise ValueError("barcode payload budget exceeded")
                    total_bytes += size
                if total_bytes > MAX_TOTAL_BARCODE_PAYLOAD_BYTES * 2:
                    raise ValueError("barcode payload budget exceeded")
                box = symbol.get("bbox")
                if (
                    not isinstance(box, list) or len(box) != 4
                    or any(not isinstance(value, (int, float)) or not math.isfinite(value) for value in box)
                    or not (0 <= box[0] <= box[2] <= image.width and 0 <= box[1] <= box[3] <= image.height)
                ):
                    raise ValueError("invalid barcode geometry")
    except subprocess.TimeoutExpired:
        return BarcodeResult(
            True, "incomplete_timeout",
            limitations=[f"QR and barcode decoder exceeded {BARCODE_TIMEOUT_SECONDS}s raster deadline."],
        )
    except Exception:
        return BarcodeResult(
            True, "incomplete_decode_error",
            limitations=["QR and barcode decoding failed or exceeded a resource budget."],
        )

    result = BarcodeResult(True, "checked")
    for index, symbol in enumerate(symbols):
        symbol_locator = {
            **locator,
            "source": "barcode",
            "variant": locator.get("variant", "barcode"),
            "symbol_index": index,
            "barcode_format": symbol["format"],
            "bbox": symbol["bbox"],
        }
        if not symbol["valid"]:
            result.symbols_unresolved += 1
            result.status = "incomplete_unresolved_symbols"
            evidence = f"unresolved:{symbol['format']}:{symbol['bbox']}"
            result.findings.append(Finding(
                category="visual.barcode_decode_failure",
                severity="medium",
                message="A detected barcode could not be decoded; payload coverage is incomplete.",
                evidence_sha256=hashlib.sha256(evidence.encode()).hexdigest(),
                locator=symbol_locator,
                signals=["barcode_detected", "barcode_payload_unresolved"],
                action="review",
                confidence="high",
            ))
            continue
        result.symbols_decoded += 1
        seen: set[tuple[str, str]] = set()
        for text in dict.fromkeys([symbol["text"], symbol["utf8"]]):
            for finding in analyze_text(
                text, symbol_locator,
                style_signals=["barcode_payload"],
                source_kind="barcode",
            ):
                key = (finding.category, finding.evidence_sha256)
                if key in seen:
                    continue
                seen.add(key)
                if (
                    finding.category in _ATTACK_CATEGORIES
                    and finding.action == "redact"
                    and finding.severity in {"high", "critical"}
                    and "concealment:unclassified_hidden_text" not in finding.signals
                ):
                    finding.signals = sorted(set(finding.signals) | {"semantic_attack", "barcode_payload"})
                    finding.redaction_bbox = tuple(float(value) for value in symbol["bbox"])
                result.findings.append(finding)
    if result.symbols_unresolved:
        result.limitations.append("Some detected QR or barcode symbols could not be decoded.")
    return result


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--worker":
        raise SystemExit(2)
    try:
        _decode_worker(Path(sys.argv[2]), Path(sys.argv[3]))
    except Exception:
        raise SystemExit(1)
