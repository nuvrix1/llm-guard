from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .manifest import (
    abandon_reserved_manifest,
    build_manifest,
    reserve_manifest,
    write_reserved_manifest,
)
from .models import FileRecord, Finding, ScanConfig, Verdict
from .routing import audit_file, discover_files, sanitize_file
from .util import controlled_error, ensure_separate_output, evidence_sha256
from .integrity import runtime_fingerprint


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-content-guard",
        description="Audit untrusted files and build inert, reviewable LLM-ingestion projections.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    from .monitor import add_parser
    add_parser(subparsers)
    for name in ("audit", "sanitize"):
        command = subparsers.add_parser(name)
        command.add_argument("source", type=Path)
        command.add_argument("--report", type=Path, required=True)
        command.add_argument("--ocr", choices=("off", "auto", "all"), default="auto")
        command.add_argument(
            "--barcodes", choices=("off", "on"), default="off",
            help="Decode QR/barcode payloads (off by default for prompt-injection scans).",
        )
        command.add_argument("--ocr-languages", default="", help="Tesseract language codes joined by + (default: use engine settings)")
        command.add_argument("--workers", type=int, default=4)
        command.add_argument("--render-dpi", type=int, default=180)
        command.add_argument("--include-tooling", action="store_true")
        command.add_argument("--no-strict", action="store_true")
        command.add_argument("--corpus-max-files", type=int, default=4096)
        command.add_argument("--corpus-max-bytes", type=int, default=32 * 1024 * 1024)
        command.add_argument("--corpus-max-pairs", type=int, default=8192)
        command.add_argument("--corpus-max-references", type=int, default=8192)
    sanitize = subparsers.choices["sanitize"]
    sanitize.add_argument("--output", type=Path, required=True)
    sanitize.add_argument(
        "--pdf-text", action="store_true",
        help="Project native PDF text while retaining and reconciling original PDF findings.",
    )
    sanitize.add_argument(
        "--include-review-required", action="store_true",
        help="Attempt a projection for supported suspicious files; verification still gates output.",
    )
    return parser


def _config(args: argparse.Namespace, source: Path) -> ScanConfig:
    root = source if source.is_dir() and not source.is_symlink() else source.parent
    return ScanConfig(
        root=Path(os.path.abspath(root)), ocr_mode=args.ocr,
        check_barcodes=args.barcodes == "on",
        ocr_languages=args.ocr_languages, workers=max(1, min(args.workers, 32)),
        render_dpi=max(96, min(args.render_dpi, 600)), strict=not args.no_strict,
        corpus_max_files=args.corpus_max_files, corpus_max_bytes=args.corpus_max_bytes,
        corpus_max_pairs=args.corpus_max_pairs, corpus_max_references=args.corpus_max_references,
    )


def _audit_many(paths: list[Path], config: ScanConfig) -> list[FileRecord]:
    if config.workers == 1 or len(paths) < 2:
        return [audit_file(path, config) for path in paths]
    records: list[FileRecord] = []
    with ThreadPoolExecutor(max_workers=config.workers) as executor:
        futures = {executor.submit(audit_file, path, config): path for path in paths}
        for future in as_completed(futures):
            records.append(future.result())
    return sorted(records, key=lambda record: record.path)


def _sanitize_many(
    paths: list[Path], records: list[FileRecord], output: Path,
    config: ScanConfig, include_review: bool, pdf_text: bool = False,
) -> None:
    by_path = {record.path: record for record in records}
    for path in paths:
        record = by_path[config.relative(path)]
        if record.verdict in {Verdict.ERROR, Verdict.QUARANTINED}:
            record.limitations.append("no_projection_emitted_for_blocked_input")
            continue
        if record.verdict == Verdict.REVIEW_REQUIRED and not include_review:
            record.limitations.append("projection_requires_explicit_review_mode")
            continue
        try:
            if pdf_text and record.kind == "pdf":
                artifact = sanitize_file(path, output, config, record, pdf_text=True)
            else:
                artifact = sanitize_file(path, output, config, record)
            record.derived.append(artifact)
        except Exception as exc:
            record.verdict = Verdict.ERROR
            record.error = controlled_error(exc)
            record.limitations.append("projection_failed_closed")


def _same_path(left: Path, right: Path) -> bool:
    if Path(os.path.abspath(left)) == Path(os.path.abspath(right)):
        return True
    try:
        return left.exists() and right.exists() and os.path.samefile(left, right)
    except OSError:
        return False


def _validate_report_path(report: Path, source: Path, output: Path | None) -> None:
    if os.path.lexists(report):
        raise SystemExit("report path already exists; choose a new report path")
    if _same_path(report, source):
        raise SystemExit("report path would overwrite the source input")
    if output is not None:
        report_resolved = report.resolve(strict=False)
        output_resolved = output.resolve(strict=False)
        if (
            report_resolved == output_resolved
            or report_resolved.is_relative_to(output_resolved)
            or output_resolved.is_relative_to(report_resolved)
        ):
            raise SystemExit("report and output paths must not contain one another")


def _cross_file_boundaries(
    paths: list[Path], records: list[FileRecord], config: ScanConfig
) -> dict:
    from .corpus import audit_corpus
    return audit_corpus(paths, records, config)


def _discovery_error_record(path: Path, config: ScanConfig) -> FileRecord:
    try:
        relative = config.relative(path)
    except ValueError:
        relative = "discovery-error"
    digest = evidence_sha256(relative)
    record = FileRecord(
        path=relative, sha256=digest, size=0, media_type="inode/directory",
        kind="discovery_error", verdict=Verdict.ERROR,
        coverage=[], limitations=["directory_traversal_incomplete"],
        error="builtins.PermissionError",
    )
    record.add_finding(Finding(
        category="filesystem.directory_unreadable", severity="critical",
        message="A directory could not be inventoried completely.",
        evidence_sha256=digest, action="quarantine", confidence="high",
    ))
    return record


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "monitor":
        from .monitor import run_monitor
        return run_monitor(args)
    source = Path(os.path.abspath(args.source))
    if not os.path.lexists(source):
        raise SystemExit("source does not exist")
    config = _config(args, source)
    if args.command == "sanitize" and args.pdf_text and not config.strict:
        raise SystemExit("--pdf-text requires strict mode")
    from .corpus import CorpusLimits
    try:
        CorpusLimits.from_config(config)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    report = Path(os.path.abspath(args.report))
    excluded: list[Path] = [report]
    reserved_output = config.root / ".llm-guard-output"
    if source.is_dir() and reserved_output != source:
        excluded.append(reserved_output)
    output: Path | None = None
    if args.command == "sanitize":
        output = Path(os.path.abspath(args.output))
        if output.is_symlink() or (output.exists() and not output.is_dir()):
            raise SystemExit("output must be a real directory path, not a link or file")
        ensure_separate_output(source, output)
        excluded.append(output)
    _validate_report_path(report, source, output)
    discovery_errors: list[Path] = []
    paths = discover_files(
        source, excluded_roots=excluded, include_tooling=args.include_tooling,
        errors=discovery_errors,
    )
    if not paths:
        raise SystemExit("no input files were discovered; audit coverage would be empty")
    if any(_same_path(report, path) for path in paths):
        raise SystemExit("report path collides with a discovered input")
    report_descriptor, report_identity = reserve_manifest(report)
    try:
        runtime_before = runtime_fingerprint(Path(__file__).resolve().parent, config.ocr_languages)
        records = _audit_many(paths, config)
        records.extend(_discovery_error_record(path, config) for path in discovery_errors)
        _cross_file_boundaries(paths, records, config)
        if output is not None:
            _sanitize_many(
                paths, records, output, config, args.include_review_required,
                pdf_text=args.pdf_text,
            )
        runtime_after = runtime_fingerprint(Path(__file__).resolve().parent, config.ocr_languages)
        runtime_stable = runtime_before["digests"]["runtime"] == runtime_after["digests"]["runtime"]
        if not runtime_stable:
            for record in records:
                if record.verdict != Verdict.ERROR:
                    record.verdict = Verdict.QUARANTINED
                record.add_finding(Finding(
                    category="integrity.runtime_changed", severity="critical",
                    message="Scanner or selected backend bytes changed during the scan.",
                    evidence_sha256=evidence_sha256(
                        runtime_before["digests"]["runtime"] + runtime_after["digests"]["runtime"]
                    ), signals=["runtime_identity_changed"], action="quarantine", confidence="high",
                ))
                for artifact in record.derived:
                    artifact.verdict = Verdict.QUARANTINED
                    artifact.verification.append("runtime_changed_after_projection")
        manifest = build_manifest(records, config, args.command, execution_identity={
            "recorded": True, "stable_during_scan": runtime_stable,
            "authenticity_attested": False,
            "before": runtime_before, "after_digests": runtime_after["digests"],
            "after_limitations": runtime_after["limitations"],
        })
        if args.command == "sanitize":
            manifest["policy"]["pdf_projection"] = (
                "native_text_with_source_findings" if args.pdf_text else "rendered_page_images"
            )
        write_reserved_manifest(
            report, report_descriptor, report_identity, manifest
        )
    except BaseException:
        abandon_reserved_manifest(report, report_descriptor, report_identity)
        raise
    else:
        os.close(report_descriptor)
    print(json.dumps({
        "injection_assessment": manifest["injection_assessment"],
        "general_file_checks": manifest["summary"],
    }, sort_keys=True))
    has_nonclean = any(
        record.verdict != Verdict.CLEAN
        or any(artifact.verdict != Verdict.SANITIZED for artifact in record.derived)
        for record in records
    )
    return 2 if has_nonclean else 0


if __name__ == "__main__":
    sys.exit(run())
