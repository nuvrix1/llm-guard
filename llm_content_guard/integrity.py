"""Bounded content fingerprints, not authenticity or supply-chain attestation.

No metadata-only cache is used. Every selected file is opened without following
links and hashed again, including same-size/same-mtime replacements. Raw paths,
environment values and file contents are not returned to the caller.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from typing import Any


MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_FILES = 20_000
_CHUNK = 1024 * 1024
_PACKAGES = ("PyMuPDF", "Pillow", "beautifulsoup4", "lxml", "zxing-cpp")
_OCR_ROOTS = (Path("/usr/share/tesseract-ocr"), Path("/usr/share/tessdata"))
_TRUST_STATEMENT = (
    "Content fingerprints bind observed local implementation bytes; they do not "
    "authenticate publishers, attest a trustworthy scanner, or prove dependency safety. "
    "The OS, Python interpreter and standard library, external shared libraries, loaders and runtime "
    "process state are not fully attested."
)


def _hash(value: str | bytes) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass") if isinstance(value, str) else value).hexdigest()


def _digest(value: Any) -> str:
    return _hash(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


@dataclass
class _Budget:
    files: int = 0
    bytes: int = 0


def _open_directory(path: Path) -> int:
    """Walk from / using descriptor-relative opens; reject linked ancestors."""
    absolute = Path(os.path.abspath(path))
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _valid_relative(relative: Path) -> bool:
    return bool(relative.parts) and not relative.is_absolute() and all(
        part not in {"", ".", ".."} for part in relative.parts
    )


def _file(root: Path, relative: Path, budget: _Budget) -> dict[str, Any]:
    entry: dict[str, Any] = {"path_sha256": _hash(relative.as_posix())}
    if not _valid_relative(relative):
        return {**entry, "status": "unsafe_relative_path"}
    if budget.files >= MAX_FILES:
        return {**entry, "status": "file_count_limit"}
    budget.files += 1
    directory: int | None = None
    descriptor: int | None = None
    try:
        directory = _open_directory(root)
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        for part in relative.parts[:-1]:
            child = os.open(part, dir_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(relative.name, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0), dir_fd=directory)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            return {**entry, "status": "non_regular_file"}
        if before.st_size > MAX_FILE_BYTES:
            return {**entry, "status": "file_size_limit"}
        if budget.bytes + before.st_size > MAX_TOTAL_BYTES:
            return {**entry, "status": "total_bytes_limit"}
        digest = hashlib.sha256()
        count = 0
        while True:
            remaining = min(MAX_FILE_BYTES - count, MAX_TOTAL_BYTES - budget.bytes)
            chunk = os.read(descriptor, min(_CHUNK, remaining + 1))
            if not chunk:
                break
            if len(chunk) > remaining:
                return {**entry, "status": "content_grew_past_limit"}
            count += len(chunk)
            budget.bytes += len(chunk)
            digest.update(chunk)
        after = os.fstat(descriptor)
        current = os.stat(relative.name, dir_fd=directory, follow_symlinks=False)
        identities = {(item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
                      for item in (before, after, current)}
        if len(identities) != 1 or count != before.st_size:
            return {**entry, "status": "file_changed_during_hash"}
        return {**entry, "status": "hashed", "sha256": digest.hexdigest(), "bytes": count}
    except FileNotFoundError:
        return {**entry, "status": "missing_file"}
    except (OSError, ValueError):
        return {**entry, "status": "unreadable_or_linked_path"}
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if directory is not None:
            os.close(directory)


def _summarize(entries: list[dict[str, Any]], limitations: list[str] | None = None) -> dict[str, Any]:
    ordered = sorted(entries, key=lambda item: item["path_sha256"])
    gaps = sorted(set((limitations or []) + [item["status"] for item in ordered if item["status"] != "hashed"]))
    return {"sha256": _digest({"files": ordered, "limitations": gaps}), "file_count": len(ordered),
            "bytes_hashed": sum(item.get("bytes", 0) for item in ordered),
            "complete": not gaps, "limitations": gaps, "files": ordered}


def _walk(root: Path, suffix: str, exclusions: set[str], budget: _Budget,
          observed_names: set[str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    limitations: list[str] = []
    try:
        descriptor = _open_directory(root)
        os.close(descriptor)
    except (OSError, ValueError):
        return [], ["root_unreadable_or_linked"]
    def error(_exc: OSError) -> None:
        limitations.append("directory_inventory_incomplete")
    inventoried = 0
    for directory, directories, names in os.walk(root, followlinks=False, onerror=error):
        inventoried += 1 + len(directories) + len(names)
        if inventoried > MAX_FILES:
            return entries, [*limitations, "directory_inventory_limit"]
        kept = []
        for name in sorted(directories):
            if name in exclusions:
                continue
            child = Path(directory) / name
            if child.is_symlink():
                limitations.append("linked_directory_not_followed")
            else:
                kept.append(name)
        directories[:] = kept
        for name in sorted(names):
            if not name.endswith(suffix):
                continue
            if budget.files >= MAX_FILES:
                return entries, [*limitations, "file_count_limit"]
            entry = _file(root, (Path(directory) / name).relative_to(root), budget)
            entries.append(entry)
            if observed_names is not None and entry["status"] == "hashed":
                observed_names.add(Path(name).stem)
    return entries, limitations


def _scanner(tool_root: Path, budget: _Budget) -> dict[str, Any]:
    entries, limitations = _walk(tool_root, ".py", {"tests", "__pycache__"}, budget)
    entries.append(_file(tool_root.parent, Path("requirements.txt"), budget))
    launcher = _file(tool_root.parent, Path("llm_guard"), budget)
    launcher["path_sha256"] = _hash("../llm_guard:explicit_launcher")
    entries.append(launcher)
    result = _summarize(entries, limitations)
    result["source_sha256"] = result["sha256"]
    cache_entries, cache_gaps = _walk(tool_root, ".pyc", {"tests"}, budget)
    result["bytecode_cache"] = _summarize(cache_entries, cache_gaps)
    result["runtime_files_sha256"] = _digest({"source": result["source_sha256"],
                                             "bytecode": result["bytecode_cache"]["sha256"]})
    result["complete"] = result["complete"] and result["bytecode_cache"]["complete"]
    result["limitations"] = sorted(set(result["limitations"] + result["bytecode_cache"]["limitations"]))
    result["scope"] = "all_scanner_python_except_tests_and_cache_plus_requirements_and_launcher"
    return result


def _package(name: str, budget: _Budget) -> dict[str, Any]:
    try:
        distribution = importlib.metadata.distribution(name)
        listed = distribution.files
        if listed is None:
            return _summarize([], ["distribution_inventory_unavailable"])
        root = Path(os.path.abspath(distribution.locate_file("")))
        entries: list[dict[str, Any]] = []
        bytecode: list[dict[str, Any]] = []
        limitations: list[str] = []
        seen: set[str] = set()
        for index, item in enumerate(listed):
            if index >= MAX_FILES:
                limitations.append("distribution_inventory_limit")
                break
            relative = Path(str(item))
            if not _valid_relative(relative):
                limitations.append("external_distribution_entry_not_opened")
                continue
            key = relative.as_posix()
            if key in seen:
                limitations.append("duplicate_distribution_entry")
                continue
            seen.add(key)
            destination = bytecode if relative.suffix == ".pyc" else entries
            destination.append(_file(root, relative, budget))
        result = _summarize(entries, limitations)
        result["bytecode_cache"] = _summarize(bytecode)
        result["complete"] = result["complete"] and result["bytecode_cache"]["complete"]
        result["limitations"] = sorted(set(result["limitations"] + result["bytecode_cache"]["limitations"]))
        result["runtime_files_sha256"] = _digest({"source_native_data": result["sha256"],
                                                 "bytecode": result["bytecode_cache"]["sha256"]})
        result["version_sha256"] = _hash(distribution.version)
        result["installation_root_sha256"] = _hash(str(root))
        result["inventory_scope"] = "installed_distribution_manifest_with_separate_listed_bytecode"
        return result
    except importlib.metadata.PackageNotFoundError:
        return _summarize([], ["package_unavailable"])
    except (OSError, ValueError, TypeError):
        return _summarize([], ["package_inventory_failed"])


def _executable(path: str | None, budget: _Budget) -> dict[str, Any]:
    if not path:
        return _summarize([], ["executable_unavailable"])
    candidate = Path(os.path.abspath(path))
    result = _summarize([_file(candidate.parent, Path(candidate.name), budget)])
    result["resolved_configuration_path_sha256"] = _hash(str(candidate))
    return result


def _ocr_data(ocr_languages: str, budget: _Budget) -> dict[str, Any]:
    roots = list(_OCR_ROOTS)
    configured = os.environ.get("TESSDATA_PREFIX")
    if configured:
        roots.insert(0, Path(os.path.abspath(configured)))
    entries: list[dict[str, Any]] = []
    limitations: list[str] = []
    discovered: set[str] = set()
    existing_roots = 0
    for root in dict.fromkeys(roots):
        if not root.exists() and not root.is_symlink():
            if configured and root == Path(os.path.abspath(configured)):
                limitations.append("configured_tessdata_root_missing")
            continue
        existing_roots += 1
        scanned, gaps = _walk(root, ".traineddata", {"__pycache__"}, budget, discovered)
        limitations.extend(gaps)
        root_hash = _hash(str(root))
        for entry in scanned:
            entry["path_sha256"] = _hash(root_hash + ":" + entry["path_sha256"])
        entries.extend(scanned)
    if not existing_roots:
        limitations.append("tessdata_roots_unavailable")
    requested = ocr_languages.split("+") if ocr_languages else []
    if any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", language) for language in requested):
        limitations.append("ocr_language_selector_unsupported")
    elif any(language not in discovered for language in requested):
        limitations.append("requested_ocr_language_data_unavailable")
    result = _summarize(entries, limitations)
    result["requested_languages_sha256"] = _hash(ocr_languages)
    result["configured_root_sha256"] = _hash(configured) if configured is not None else None
    result["scope"] = "all_traineddata_in_standard_and_configured_roots"
    return result


def runtime_fingerprint(tool_root: Path, ocr_languages: str) -> dict[str, Any]:
    """Hash bounded scanner/backend contents freshly and report excluded trust."""
    budget = _Budget()
    scanner = _scanner(Path(os.path.abspath(tool_root)), budget)
    backends = {"packages": {name: _package(name, budget) for name in _PACKAGES},
                "tesseract": _executable(shutil.which("tesseract"), budget),
                "ocr_data": _ocr_data(ocr_languages, budget),
                "python_version_sha256": _hash(sys.version)}
    backend_digest = _digest(backends)
    limitations = list(scanner["limitations"])
    for value in [*backends["packages"].values(), backends["tesseract"], backends["ocr_data"]]:
        limitations.extend(value["limitations"])
    limitations.extend(["package_manifest_may_omit_unlisted_files", "transitive_packages_not_fully_fingerprinted",
                        "loaded_module_import_state_not_attested", "python_interpreter_and_stdlib_not_attested",
                        "external_shared_libraries_and_os_not_attested", "live_runtime_state_not_attested"])
    digests = {"scanner": scanner["runtime_files_sha256"], "backends": backend_digest}
    digests["runtime"] = _digest(digests)
    return {"schema": "org.llm-content-guard.runtime-fingerprint.v1", "scanner": scanner,
            "backends": backends, "digests": digests, "limitations": sorted(set(limitations)),
            "budget": {"max_files": MAX_FILES, "max_file_bytes": MAX_FILE_BYTES,
                       "max_total_bytes": MAX_TOTAL_BYTES, "files_attempted": budget.files,
                       "bytes_hashed": budget.bytes},
            "trust_statement": _TRUST_STATEMENT}
