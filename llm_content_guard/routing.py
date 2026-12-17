from __future__ import annotations

import os
import stat
from dataclasses import replace
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import shutil
from typing import Iterable
from urllib.parse import unquote, urlsplit

from .models import FileRecord, Finding, ScanConfig, Verdict
from .util import (
    controlled_error,
    evidence_sha256,
    immutable_snapshot,
    sha256_file,
    sha256_regular_nofollow,
)


TEXT_SUFFIXES = {
    ".asm", ".c", ".cc", ".cfg", ".conf", ".cpp", ".cs", ".css", ".csv",
    ".diff", ".f", ".f90", ".go", ".h", ".hpp", ".ini", ".java", ".js",
    ".json", ".jsx", ".log", ".lua", ".m", ".md", ".php", ".py", ".r",
    ".rb", ".rs", ".rst", ".s", ".sh", ".sql", ".sv", ".svg", ".tex",
    ".text", ".toml", ".ts", ".tsx", ".tsv", ".txt", ".v", ".xml",
    ".yaml", ".yml",
}
HTML_SUFFIXES = {".htm", ".html", ".xhtml"}
IMAGE_SUFFIXES = {".jpg", ".jpeg", ".png"}
ARCHIVE_SUFFIXES = {".zip", ".jar", ".zipx"}

TOOL_ROOT = Path(__file__).resolve().parent


class _StylesheetLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.casefold() != "link":
            return
        values = {key.casefold(): value or "" for key, value in attrs}
        if "stylesheet" in values.get("rel", "").casefold().split():
            self.hrefs.append(values.get("href", ""))


def _stage_local_stylesheets(
    source: Path, snapshot: Path, config: ScanConfig
) -> list[str]:
    """Copy bounded local CSS dependencies beside an immutable HTML snapshot."""
    try:
        if snapshot.stat().st_size > 8 * 1024 * 1024:
            return []
        text = snapshot.read_text(encoding="utf-8-sig", errors="strict")
    except (OSError, UnicodeError):
        return []
    parser = _StylesheetLinkParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return []
    hashes: list[str] = []
    root = config.root.resolve()
    snapshot_root = snapshot.parent.resolve()
    for href in parser.hrefs[:128]:
        try:
            split = urlsplit(href)
        except ValueError:
            continue
        decoded = unquote(split.path)
        if split.scheme or split.netloc or not decoded or Path(decoded).is_absolute():
            continue
        lexical = source.parent / decoded
        try:
            metadata = lexical.lstat()
            candidate = lexical.resolve()
            candidate.relative_to(root)
        except (OSError, ValueError):
            continue
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            continue
        if metadata.st_size > 8 * 1024 * 1024:
            continue
        destination = snapshot.parent / decoded
        try:
            destination.resolve(strict=False).relative_to(snapshot_root)
        except ValueError:
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with immutable_snapshot(candidate) as (dependency, digest, _size):
                with dependency.open("rb") as reader, destination.open("xb") as writer:
                    shutil.copyfileobj(reader, writer, 1024 * 1024)
                os.chmod(destination, 0o400)
        except (OSError, RuntimeError, ValueError):
            destination.unlink(missing_ok=True)
            continue
        hashes.append(digest)
    return hashes


def sniff_path(path: Path) -> tuple[str, str, bool]:
    """Return (kind, media_type, extension_mismatch) using bytes before suffix."""
    with path.open("rb") as handle:
        head = handle.read(8192)
    suffix = path.suffix.casefold()

    if head.startswith(b"%PDF-"):
        kind, media = "pdf", "application/pdf"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        kind, media = "image", "image/png"
    elif head.startswith(b"\xff\xd8\xff"):
        kind, media = "image", "image/jpeg"
    elif head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        kind, media = "archive", "application/zip"
    elif _looks_like_html(head, suffix):
        kind, media = "html", "text/html"
    elif suffix in TEXT_SUFFIXES or _looks_like_text(head):
        kind, media = "text", "text/plain"
    else:
        kind, media = "binary", "application/octet-stream"

    expected = _expected_kind(suffix)
    mismatch = expected is not None and expected != kind
    return kind, media, mismatch


def _expected_kind(suffix: str) -> str | None:
    if suffix == ".pdf":
        return "pdf"
    if suffix in HTML_SUFFIXES:
        return "html"
    if suffix in IMAGE_SUFFIXES:
        return "image"
    if suffix in ARCHIVE_SUFFIXES:
        return "archive"
    if suffix in TEXT_SUFFIXES:
        return "text"
    return None


def _looks_like_html(head: bytes, suffix: str) -> bool:
    if suffix in HTML_SUFFIXES:
        return True
    # Share the primary-view rule with the text processor: markup inside a
    # source string is an extra audit view, not an instruction to discard code.
    from .processors.text import _looks_like_html as text_looks_like_html
    from .processors.text import _strip_dangerous_controls
    encoding = "utf-16" if head.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        probe = head.decode(encoding, errors="strict")
    except UnicodeError:
        # The bounded probe may end inside a codepoint. The full text processor
        # still performs strict decoding and secondary markup inspection.
        return False
    return text_looks_like_html(_strip_dangerous_controls(probe))


def _looks_like_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head:
        # Accept UTF-16 only when a BOM makes the interpretation explicit.
        return head.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        decoded = head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    controls = sum(ord(char) < 32 and char not in "\n\r\t\f\b" for char in decoded)
    return controls <= max(1, len(decoded) // 100)


def discover_files(
    source: Path,
    *,
    excluded_roots: Iterable[Path] = (),
    include_tooling: bool = False,
    errors: list[Path] | None = None,
) -> list[Path]:
    source = Path(os.path.abspath(source))
    excluded = {Path(os.path.abspath(path)) for path in excluded_roots}
    if source.is_symlink() or not source.is_dir():
        return [source]

    found: list[Path] = []
    def on_walk_error(error: OSError) -> None:
        if errors is not None:
            errors.append(Path(error.filename) if error.filename else source)

    for directory, names, files in os.walk(
        source, followlinks=False, onerror=on_walk_error
    ):
        current = Path(directory)
        descend: list[str] = []
        for name in sorted(names):
            candidate = current / name
            if _excluded(candidate, excluded, include_tooling):
                continue
            if candidate.is_symlink():
                found.append(candidate)
            else:
                descend.append(name)
        names[:] = descend
        for name in sorted(files):
            candidate = current / name
            if not _excluded(candidate, excluded, include_tooling):
                found.append(candidate)
    return sorted(found, key=lambda item: item.relative_to(source).as_posix())


def _excluded(path: Path, excluded: set[Path], include_tooling: bool) -> bool:
    absolute = Path(os.path.abspath(path))
    if any(absolute == root or absolute.is_relative_to(root) for root in excluded):
        return True
    tool_root = Path(os.path.abspath(TOOL_ROOT))
    return not include_tooling and (absolute == tool_root or absolute.is_relative_to(tool_root))


def base_record(path: Path, config: ScanConfig, kind: str, media_type: str) -> FileRecord:
    return FileRecord(
        path=config.relative(path),
        sha256=sha256_file(path),
        size=path.stat().st_size,
        media_type=media_type,
        kind=kind,
    )


def audit_file(path: Path, config: ScanConfig) -> FileRecord:
    try:
        path_stat = path.lstat()
    except OSError as exc:
        return FileRecord(
            path=config.relative(path), sha256=evidence_sha256(config.relative(path)), size=0,
            media_type="application/octet-stream", kind="error", verdict=Verdict.ERROR,
            limitations=["filesystem_lstat_failed"], error=controlled_error(exc),
        )
    if stat.S_ISLNK(path_stat.st_mode):
        try:
            value = os.readlink(path)
        except OSError as exc:
            return FileRecord(
                path=config.relative(path), sha256=evidence_sha256(config.relative(path)),
                size=0, media_type="inode/symlink", kind="error",
                verdict=Verdict.ERROR, limitations=["symlink_identity_changed"],
                error=controlled_error(exc),
            )
        record = FileRecord(
            path=config.relative(path), sha256=evidence_sha256(value), size=0,
            media_type="inode/symlink", kind="symlink", verdict=Verdict.QUARANTINED,
        )
        record.add_finding(Finding(
            category="filesystem.symlink", severity="high",
            message="Symbolic links are not followed across the ingestion boundary.",
            evidence_sha256=evidence_sha256(value), action="quarantine", confidence="high",
        ))
        return record
    if not stat.S_ISREG(path_stat.st_mode):
        record = FileRecord(
            path=config.relative(path), sha256=evidence_sha256(str(path_stat.st_mode)), size=0,
            media_type="inode/special", kind="special", verdict=Verdict.QUARANTINED,
            limitations=["non_regular_file_not_opened"],
        )
        record.add_finding(Finding(
            category="filesystem.non_regular", severity="critical",
            message="Only regular files may cross the audit parser boundary.",
            evidence_sha256=evidence_sha256(str(path_stat.st_mode)),
            action="quarantine", confidence="high",
        ))
        return record

    try:
        if path_stat.st_size > config.max_file_bytes:
            digest, current_size = sha256_regular_nofollow(path)
            record = FileRecord(
                path=config.relative(path), sha256=digest, size=current_size,
                media_type="application/octet-stream", kind="oversized",
                verdict=Verdict.QUARANTINED,
            )
            record.add_finding(Finding(
                category="resource.file_too_large", severity="high",
                message="File exceeds the configured direct-processing budget.",
                evidence_sha256=evidence_sha256(str(current_size)),
                action="quarantine", confidence="high",
            ))
            return record

        with immutable_snapshot(path) as (snapshot, snapshot_sha256, snapshot_size):
            snapshot_config = replace(config, root=snapshot.parent)
            kind, media_type, mismatch = sniff_path(snapshot)
            stylesheet_hashes = (
                _stage_local_stylesheets(path, snapshot, config) if kind == "html" else []
            )
            if kind == "pdf":
                from .processors.pdf import audit_pdf
                record = audit_pdf(snapshot, snapshot_config)
            elif kind == "image":
                from .processors.image import audit_image
                record = audit_image(snapshot, snapshot_config)
            elif kind == "archive":
                from .processors.archive import audit_archive
                record = audit_archive(snapshot, snapshot_config)
            elif kind == "html":
                from .processors.text import audit_html
                record = audit_html(snapshot, snapshot_config)
            elif kind == "text":
                from .processors.text import audit_text
                record = audit_text(snapshot, snapshot_config)
            else:
                record = base_record(snapshot, snapshot_config, kind, media_type)
                record.verdict = Verdict.QUARANTINED
                record.limitations.append("opaque_binary_not_semantically_decoded")
                record.add_finding(Finding(
                    category="format.opaque_binary", severity="high",
                    message="Opaque binary content is excluded from LLM ingestion.",
                    evidence_sha256=record.sha256, action="quarantine", confidence="high",
                ))
            record.path = config.relative(path)
            record.sha256 = snapshot_sha256
            record.size = snapshot_size
            if stylesheet_hashes:
                record.details["local_stylesheet_sha256"] = sorted(stylesheet_hashes)

        # Detect cooperative and ordinary replacement races after parsing the bound copy.
        current_sha256, current_size = sha256_regular_nofollow(path)
        if current_sha256 != record.sha256 or current_size != record.size:
            if record.verdict != Verdict.ERROR:
                record.verdict = Verdict.QUARANTINED
            record.add_finding(Finding(
                category="filesystem.input_changed", severity="critical",
                message="Input bytes changed while the bound audit snapshot was processed.",
                evidence_sha256=record.sha256, action="quarantine", confidence="high",
            ))

        # A complete text parse may discover markup beyond the bounded sniff
        # prefix. Evaluate the processor's actual primary representation too.
        expected_kind = _expected_kind(path.suffix.casefold())
        mismatch = mismatch or (expected_kind is not None and expected_kind != record.kind)
        if mismatch:
            record.add_finding(Finding(
                category="format.extension_magic_mismatch", severity="high",
                message="Filename extension and byte signature select different parsers.",
                evidence_sha256=evidence_sha256(path.name),
                locator={"filename_sha256": evidence_sha256(path.name)},
                action="quarantine", confidence="high",
            ))
            if record.verdict != Verdict.ERROR:
                record.verdict = Verdict.QUARANTINED
        from .detectors import analyze_text
        relative_parts = Path(config.relative(path)).parts
        for index, component in enumerate(relative_parts):
            locator = {
                "field": "filename" if index == len(relative_parts) - 1 else "parent_directory",
                "component_index": index, "component_sha256": evidence_sha256(component),
            }
            for finding in analyze_text(
                component, locator,
                style_signals=["metadata_channel"], source_kind="filename",
            ):
                finding.locator = locator
                record.add_finding(finding)
        record.coverage.append("relative-path-component-signatures")
        # Enumerate only existence/names: attribute values remain an unsupported
        # metadata channel, not bytes certified by the file's SHA-256 snapshot.
        try:
            attribute_names = os.listxattr(path, follow_symlinks=False)
        except (AttributeError, OSError):
            record.limitations.append("extended_attribute_enumeration_unavailable")
        else:
            record.coverage.append("extended-attribute-presence")
            record.details["extended_attribute_count"] = len(attribute_names)
            if attribute_names:
                record.limitations.append("extended_attribute_values_not_inspected_or_bound_to_file_hash")
                record.add_finding(Finding(
                    category="filesystem.extended_attributes", severity="high",
                    message="Extended attribute values are not inspected by content parsers.",
                    evidence_sha256=evidence_sha256("\n".join(sorted(attribute_names))),
                    locator={"attribute_count": len(attribute_names)},
                    action="quarantine", confidence="high",
                ))
                if record.verdict != Verdict.ERROR:
                    record.verdict = Verdict.QUARANTINED
        return record
    except Exception as exc:
        return FileRecord(
            path=config.relative(path),
            sha256=evidence_sha256(
                f"unreadable:{path_stat.st_dev}:{path_stat.st_ino}:{path_stat.st_mtime_ns}"
            ),
            size=path_stat.st_size,
            media_type="application/octet-stream", kind="error",
            verdict=Verdict.ERROR, coverage=[],
            limitations=["processing_failed_closed"], error=controlled_error(exc),
        )


def safe_output_path(output_root: Path, record: FileRecord) -> Path:
    path_digest = hashlib.sha256(record.path.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    stem = f"{record.sha256}-{path_digest}.llm-safe"
    if record.kind == "pdf":
        suffix = ".pdf"
    elif record.kind == "image":
        suffix = ".png"
    else:
        suffix = ".txt"
    root = output_root.resolve(strict=False)
    destination = root / "artifacts" / f"{stem}{suffix}"
    if not destination.resolve(strict=False).is_relative_to(root):
        raise ValueError("derived path escapes output root")
    return destination


def sanitize_file(
    path: Path, output_root: Path, config: ScanConfig, record: FileRecord,
    *, pdf_text: bool = False,
):
    destination = safe_output_path(output_root, record)
    if record.kind == "pdf" and pdf_text:
        from .processors.pdf_text import sanitize_pdf_text
        destination = destination.with_suffix(".txt")
        artifact = sanitize_pdf_text(path, destination, config, record)
    elif record.kind == "pdf":
        from .processors.pdf import sanitize_pdf
        artifact = sanitize_pdf(path, destination, config, record)
    elif record.kind == "image":
        from .processors.image import sanitize_image
        artifact = sanitize_image(path, destination, config, record)
    elif record.kind == "html":
        from .processors.text import sanitize_html
        artifact = sanitize_html(path, destination, config, record)
    elif record.kind == "text":
        from .processors.text import sanitize_text
        artifact = sanitize_text(path, destination, config, record)
    else:
        raise ValueError("format has no safe automatic projection")
    artifact.path = destination.relative_to(output_root.resolve(strict=False)).as_posix()
    return artifact
