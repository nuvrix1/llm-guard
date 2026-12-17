"""Persistent, read-only tree monitoring with explicitly human-only evidence."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from ctypes.util import find_library
from dataclasses import asdict
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from .models import FileRecord, ScanConfig, Verdict
from .monitor_report import record_details, render_report
from .routing import TOOL_ROOT, _StylesheetLinkParser, _looks_like_html, discover_files
from .util import controlled_error, evidence_sha256, _open_regular_nofollow, _verify_source_binding
from .coverage import threat_model
from .integrity import runtime_fingerprint


SCHEMA = "org.llm-content-guard.monitor.v1"
PROGRESS_INTERVAL = 10.0
REPORT_INTERVAL = 30.0
_worker_context = threading.local()


class MonitorError(ValueError):
    """An operator-facing error containing only trusted diagnostic text."""


def _kill_worker(process: subprocess.Popen) -> None:
    """Stop a worker and its OCR children, including separate OCR sessions."""
    if process.poll() is not None:
        return
    # Tesseract starts its own session. Freeze each parent before inspecting
    # children so termination does not orphan a still-running OCR subprocess.
    pending = [process.pid]
    stopped: list[int] = []
    seen: set[int] = set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        try:
            os.kill(pid, signal.SIGSTOP)
        except ProcessLookupError:
            continue
        stopped.append(pid)
        try:
            for task in Path(f"/proc/{pid}/task").iterdir():
                try:
                    pending.extend(int(child) for child in (task / "children").read_text().split())
                except (OSError, ValueError):
                    continue
        except OSError:
            pass
    for pid in reversed(stopped):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


class _ActiveWorkers:
    """One scan owns its subprocesses; simultaneous roots stay independent."""
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cancelled = False
        self.processes: set[subprocess.Popen] = set()

    def register(self, process: subprocess.Popen) -> None:
        with self.lock:
            self.processes.add(process)
            cancelled = self.cancelled
        if cancelled:
            _kill_worker(process)

    def discard(self, process: subprocess.Popen) -> None:
        with self.lock:
            self.processes.discard(process)

    def cancel(self) -> None:
        with self.lock:
            self.cancelled = True
            processes = list(self.processes)
        for process in processes:
            _kill_worker(process)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_state_dir(root: Path) -> Path:
    key = evidence_sha256(str(root.resolve()))[:16]
    return Path.home() / ".local" / "state" / "llm-content-guard" / key


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def _prepare_state(root: Path, state_dir: Path) -> None:
    if state_dir.is_symlink():
        raise MonitorError("monitor state directory must not be a symbolic link")
    resolved = state_dir.resolve()
    if resolved == root or resolved.is_relative_to(root) or root.is_relative_to(resolved):
        raise MonitorError("monitor state must be outside, and must not contain, the input tree")
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state_dir.stat().st_uid != os.getuid():
        raise MonitorError("monitor state directory must belong to the current user")
    marker = state_dir / ".llm-monitor.json"
    if marker.exists() and not marker.is_symlink():
        metadata = marker.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_uid != os.getuid():
            raise MonitorError("monitor ownership marker must be an owned, unlinked regular file")
        owner = json.loads(marker.read_text())
        if owner != {"schema": SCHEMA, "root": str(root)}:
            raise MonitorError("monitor state belongs to a different root or schema")
    else:
        if any(state_dir.iterdir()):
            raise MonitorError("new monitor state directory must be empty")
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(_json({"schema": SCHEMA, "root": str(root)}))
    for name in ("state.sqlite3", "state.sqlite3-journal", "state.sqlite3-wal", "state.sqlite3-shm",
                 "monitor.lock", "report.json", "report.html"):
        path = state_dir / name
        if os.path.lexists(path):
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_uid != os.getuid():
                raise MonitorError("monitor output must be an owned regular file without links")
            os.chmod(path, 0o600)
    os.chmod(state_dir, 0o700)


def _policy(config: ScanConfig, file_timeout: float) -> str:
    """Invalidate cached checks when code, policy or installed backends change."""
    values = asdict(config)
    values.pop("workers")
    values["root"] = str(config.root)
    values["file_timeout"] = file_timeout
    digest = hashlib.sha256(_json(values).encode())
    # Hash the implementation and selected backend contents every pass. In
    # particular, same-size/mtime replacements and enforcement changes in the
    # monitor/CLI must invalidate cached observations.
    implementation = runtime_fingerprint(TOOL_ROOT, config.ocr_languages)
    digest.update(implementation["digests"]["runtime"].encode())
    versions = {"python": sys.version}
    for package in ("PyMuPDF", "Pillow", "beautifulsoup4", "lxml", "pyzbar", "zxing-cpp"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "unavailable"
    from .barcodes import decoder_capability
    versions["barcode_decoder"] = decoder_capability()
    versions["tessdata_prefix"] = os.environ.get("TESSDATA_PREFIX", "")
    versions["zbar_library"] = find_library("zbar") or "unavailable"
    executable = shutil.which("tesseract")
    if executable:
        info = Path(executable).stat()
        versions["tesseract"] = f"{executable}:{info.st_size}:{info.st_mtime_ns}"
        # Language/backend installation changes must invalidate previous gaps.
        for base in (Path("/usr/share/tesseract-ocr"), Path("/usr/share/tessdata"),
                     Path(os.environ.get("TESSDATA_PREFIX") or "/nonexistent-tessdata")):
            if base.is_dir():
                for data in sorted(base.rglob("*.traineddata")):
                    info = data.stat()
                    versions[str(data)] = f"{info.st_size}:{info.st_mtime_ns}"
    digest.update(_json(versions).encode())
    return digest.hexdigest()


def _identity(path: Path) -> dict[str, Any]:
    """Hash every regular input each pass, including same-size/mtime rewrites."""
    try:
        before = path.lstat()
        if stat.S_ISLNK(before.st_mode):
            return {"sha256": evidence_sha256(os.readlink(path)), "size": 0, "type": "symlink"}
        if not stat.S_ISREG(before.st_mode):
            return {"sha256": evidence_sha256(str(before.st_mode)), "size": 0, "type": "special"}
        descriptor = _open_regular_nofollow(path)
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise RuntimeError("file type changed")
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
            after = os.fstat(handle.fileno())
            _verify_source_binding(path, handle.fileno(), opened)
        current = path.lstat()
        identities = {(item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
                      for item in (before, opened, after, current)}
        if len(identities) != 1:
            raise RuntimeError("input changed during inventory")
        return {"sha256": digest, "size": after.st_size, "type": "regular",
                "metadata_change_ns": after.st_ctime_ns}
    except (OSError, RuntimeError, ValueError) as exc:
        return {"sha256": None, "size": 0, "type": "unreadable", "error": controlled_error(exc)}


def _inventory(root: Path) -> tuple[dict[str, dict], list[str]]:
    errors: list[Path] = []
    paths = discover_files(root, include_tooling=True, errors=errors)
    inventory = {path.relative_to(root).as_posix(): _identity(path) for path in paths}
    return inventory, [os.path.relpath(path, root) for path in errors]


def _stylesheet_identity(root: Path, source: Path, decoded: str, inventory: dict) -> dict:
    """Track a staged CSS file, including missing files and linked ancestors.

    Directory timestamps are deliberately excluded: adding unrelated siblings
    cannot affect the stylesheet. A link itself is recorded before following
    its target, and no target bytes outside the monitored root are opened.
    """
    lexical = source.parent / decoded
    chain = []
    prefix = root
    metadata = root.lstat()
    resolved = root
    for part in lexical.relative_to(root).parts:
        prefix = prefix / part
        try:
            metadata = prefix.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                item = {"type": "symlink", "sha256": evidence_sha256(os.readlink(prefix))}
            elif stat.S_ISDIR(metadata.st_mode):
                item = {"type": "directory"}
            elif stat.S_ISREG(metadata.st_mode):
                item = {"type": "regular"}
            else:
                item = {"type": "special", "mode": metadata.st_mode}
            chain.append(item)
            resolved = prefix.resolve()
            if not resolved.is_relative_to(root):
                return {"path": lexical.relative_to(root).as_posix(), "chain": chain,
                        "status": "outside-root"}
        except FileNotFoundError:
            chain.append({"type": "missing"})
            return {"path": lexical.relative_to(root).as_posix(), "chain": chain, "status": "missing"}
        except (OSError, RuntimeError, ValueError) as exc:
            chain.append({"type": "unreadable", "error": controlled_error(exc)})
            return {"path": lexical.relative_to(root).as_posix(), "chain": chain, "status": "unreadable"}
    reference = {"path": lexical.relative_to(root).as_posix(), "chain": chain}
    # The staging boundary rejects symlink leaves and nonregular files.
    if not stat.S_ISREG(metadata.st_mode):
        return {**reference, "status": "not-regular"}
    if metadata.st_size > 8 * 1024 * 1024:
        return {**reference, "status": "over-budget"}
    relative = resolved.relative_to(root).as_posix()
    identity = inventory.get(relative) or _identity(resolved)
    return {**reference, "status": "staged", "identity": identity}


def _html_dependencies(root: Path, relative: str, inventory: dict) -> dict | None:
    """Mirror bounded HTML snapshot staging rather than all-tree changes."""
    identity = inventory.get(relative)
    if not identity or identity["type"] != "regular" or identity["size"] > 8 * 1024 * 1024:
        return None
    source = root / relative
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(source, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            head = handle.read(8192)
            if not _looks_like_html(head, source.suffix.casefold()):
                return None
            raw = head + handle.read(8 * 1024 * 1024 + 1 - len(head))
        if len(raw) > 8 * 1024 * 1024:
            return {"status": "over-budget", "references": [], "staged_sha256": []}
        if hashlib.sha256(raw).hexdigest() != identity["sha256"]:
            return {"status": "source-changed", "references": [], "staged_sha256": []}
        text = raw.decode("utf-8-sig", errors="strict")
        parser = _StylesheetLinkParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception as exc:
            # Snapshot staging declines malformed parser input in the same
            # way; a link-parser failure must not abort the entire monitor.
            return {"status": "parse-failed", "error": controlled_error(exc),
                    "references": [], "staged_sha256": []}
    except UnicodeError:
        # The staging implementation also declines non-UTF-8 HTML.
        return {"status": "not-utf8", "references": [], "staged_sha256": []}
    except (OSError, RuntimeError, ValueError) as exc:
        return {"status": "unreadable", "error": controlled_error(exc),
                "references": [], "staged_sha256": []}
    references = []
    hashes = []
    destinations = set()
    for href in parser.hrefs[:128]:
        try:
            split = urlsplit(href)
            decoded = unquote(split.path)
            if split.scheme or split.netloc or not decoded or Path(decoded).is_absolute():
                continue
            # Parent references escaping the HTML snapshot directory cannot
            # be staged, even when their original files are inside root.
            candidate = Path(os.path.abspath(source.parent / decoded))
            if not candidate.is_relative_to(source.parent):
                continue
            reference = _stylesheet_identity(root, source, decoded, inventory)
        except (OSError, RuntimeError, ValueError):
            continue
        references.append(reference)
        if (reference["status"] == "staged" and reference["identity"].get("sha256")
                and candidate not in destinations):
            hashes.append(reference["identity"]["sha256"])
            destinations.add(candidate)
    return {"status": "ready", "references": references, "staged_sha256": sorted(hashes)}


def _stylesheets_match(dependencies: dict | None, result: dict) -> bool:
    """Bind cached HTML to the CSS bytes its worker actually staged."""
    if dependencies and dependencies["status"] in {"source-changed", "unreadable"}:
        return False
    expected = dependencies.get("staged_sha256", []) if dependencies else []
    actual = result.get("details", {}).get("local_stylesheet_sha256", [])
    return sorted(actual) == expected


def _selected_paths(root: Path, paths: list[str | Path] | None,
                    inventory: dict[str, dict]) -> set[str] | None:
    """Select inventoried leaves without resolving or following symlinks."""
    if paths is None:
        return None
    if not paths:
        raise MonitorError("selected monitor paths must not be empty")
    selected: set[str] = set()
    for value in paths:
        path = Path(value).expanduser()
        # Lexical normalization permits root-relative and absolute paths, but
        # never turns a link into its target or traverses a linked directory.
        candidate = Path(os.path.abspath(path if path.is_absolute() else root / path))
        try:
            relative = candidate.relative_to(root).as_posix()
        except ValueError as exc:
            raise MonitorError("selected monitor path is outside the monitored root") from exc
        identity = inventory.get(relative)
        if identity is None:
            raise MonitorError("selected monitor path is missing or is not an inventoried file")
        if identity["type"] not in {"regular", "symlink"}:
            raise MonitorError("selected monitor path is not an inspectable file or symlink")
        selected.add(relative)
    return selected


def _failure(path: Path, config: ScanConfig, reason: str) -> dict:
    record = FileRecord(path=config.relative(path), sha256="", size=0,
                        media_type="application/octet-stream", kind="error",
                        verdict=Verdict.ERROR, limitations=[reason], error=reason)
    return record_details(record)


def _audit_with_timeout(path: Path, config: ScanConfig, timeout: float) -> dict:
    """Isolate a parser failure or hang; never execute the material being scanned."""
    with tempfile.TemporaryDirectory(prefix="llm-guard-monitor-") as scratch:
        destination = Path(scratch) / "result.json"
        settings = asdict(config)
        settings["root"] = str(config.root)
        process = subprocess.Popen(
            [sys.executable, "-m", "llm_content_guard.monitor_worker", str(path), str(destination)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=TOOL_ROOT.parent, start_new_session=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        active = getattr(_worker_context, "active", None)
        if active is not None:
            active.register(process)
        try:
            process.communicate(_json(settings).encode(), timeout=timeout)
        except BaseException as exc:
            _kill_worker(process)
            process.wait()
            if isinstance(exc, subprocess.TimeoutExpired):
                return _failure(path, config, "monitor.file_timeout")
            raise
        finally:
            if active is not None:
                active.discard(process)
        if process.returncode != 0 or not destination.is_file():
            return _failure(path, config, "monitor.worker_failed")
        if destination.stat().st_size > 32 * 1024 * 1024:
            return _failure(path, config, "monitor.result_budget_exceeded")
        try:
            return json.loads(destination.read_text())
        except (ValueError, OSError):
            return _failure(path, config, "monitor.worker_result_invalid")


def _connect(state_dir: Path) -> sqlite3.Connection:
    path = state_dir / "state.sqlite3"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_uid != os.getuid():
            raise MonitorError("monitor database must be an owned regular file without links")
    finally:
        os.close(descriptor)
    connection = sqlite3.connect(path)
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS files (
            path TEXT PRIMARY KEY, observed TEXT NOT NULL, result TEXT,
            policy TEXT, scanned_at TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, at TEXT, path TEXT, change TEXT,
            old_sha256 TEXT, new_sha256 TEXT
        );
    """)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(files)")}
    if "failure_attempts" not in columns:
        connection.execute("ALTER TABLE files ADD COLUMN failure_attempts INTEGER NOT NULL DEFAULT 0")
    if "last_duration_seconds" not in columns:
        connection.execute("ALTER TABLE files ADD COLUMN last_duration_seconds REAL")
    if "dependencies" not in columns:
        connection.execute("ALTER TABLE files ADD COLUMN dependencies TEXT")
    if "pending_reason" not in columns:
        connection.execute("ALTER TABLE files ADD COLUMN pending_reason TEXT")
    connection.commit()
    return connection


def _sync_inventory(db: sqlite3.Connection, inventory: dict, errors: list[str], changes: list) -> None:
    previous = {row[0]: json.loads(row[1]) for row in db.execute("SELECT path, observed FROM files")}
    for path, identity in inventory.items():
        old = previous.get(path)
        if old != identity:
            change = {"path": path, "change": "added" if old is None else "modified",
                      "old_sha256": old.get("sha256") if old else None,
                      "new_sha256": identity.get("sha256"), "at": _now()}
            changes.append(change)
            db.execute("INSERT INTO events(at,path,change,old_sha256,new_sha256) VALUES(?,?,?,?,?)",
                       tuple(change[key] for key in ("at", "path", "change", "old_sha256", "new_sha256")))
        db.execute("INSERT INTO files(path,observed) VALUES(?,?) ON CONFLICT(path) DO UPDATE SET "
                   "policy=CASE WHEN files.observed != excluded.observed THEN NULL ELSE files.policy END, "
                   "failure_attempts=CASE WHEN files.observed != excluded.observed THEN 0 ELSE files.failure_attempts END, "
                   "pending_reason=CASE WHEN files.observed != excluded.observed THEN 'file_changed' ELSE files.pending_reason END, "
                   "observed=excluded.observed",
                   (path, _json(identity)))
    # A traversal error cannot establish that an unseen file was removed.
    if not errors:
        for path in sorted(previous.keys() - inventory.keys()):
            change = {"path": path, "change": "removed", "old_sha256": previous[path].get("sha256"),
                      "new_sha256": None, "at": _now()}
            changes.append(change)
            db.execute("INSERT INTO events(at,path,change,old_sha256,new_sha256) VALUES(?,?,?,?,?)",
                       tuple(change[key] for key in ("at", "path", "change", "old_sha256", "new_sha256")))
            db.execute("DELETE FROM files WHERE path=?", (path,))
    db.commit()


def _rows(db: sqlite3.Connection) -> dict:
    return {row[0]: {"observed": json.loads(row[1]), "result": json.loads(row[2]) if row[2] else None,
                     "policy": row[3], "scanned_at": row[4], "failure_attempts": row[5],
                     "last_duration_seconds": row[6],
                     "dependencies": json.loads(row[7]) if row[7] else None, "pending_reason": row[8]}
            for row in db.execute("SELECT path,observed,result,policy,scanned_at,failure_attempts,last_duration_seconds,dependencies,pending_reason FROM files")}


def _invalidate(db: sqlite3.Connection, rows: dict, path: str, reason: str) -> None:
    db.execute("UPDATE files SET policy=NULL,failure_attempts=0,pending_reason=? WHERE path=?", (reason, path))
    rows[path].update(policy=None, failure_attempts=0, pending_reason=reason)


def _sync_html_dependencies(db: sqlite3.Connection, root: Path, inventory: dict,
                            rows: dict, *, final: bool = False,
                            observed: dict | None = None) -> set[str]:
    invalid = set()
    for path, row in rows.items():
        result = row["result"]
        if not result or not (result.get("kind") == "html" or row["dependencies"] is not None):
            continue
        if path not in inventory:
            continue
        dependencies = _html_dependencies(root, path, inventory)
        if observed is not None:
            observed[path] = dependencies
        if row["dependencies"] is None:
            # Upgrade existing HTML checks without parsing them again when
            # their recorded staged CSS bytes still match the current files.
            if result.get("verdict") != "error" and not _stylesheets_match(dependencies, result):
                _invalidate(db, rows, path, "dependency_changed")
                invalid.add(path)
            elif not final and dependencies is not None:
                db.execute("UPDATE files SET dependencies=? WHERE path=?",
                           (_json(dependencies) if dependencies is not None else None, path))
                row["dependencies"] = dependencies
        elif row["dependencies"] != dependencies:
            _invalidate(db, rows, path, "dependency_changed")
            invalid.add(path)
    db.commit()
    return invalid


def _current(row: dict, identity: dict, policy: str) -> bool:
    record = row["result"]
    if not record:
        return False
    kind = record.get("kind")
    if identity["type"] == "regular" and kind in {"symlink", "special", "error"}:
        return False
    if identity["type"] in {"symlink", "special"} and kind != identity["type"]:
        return False
    return bool(record and row["policy"] == policy and identity.get("sha256")
                and record.get("sha256") == identity["sha256"]
                and record.get("size") == identity["size"]
                and record.get("verdict") != "error"
                and not any(f.get("category") == "filesystem.input_changed" for f in record.get("findings", [])))


def _retry_deferred(row: dict, identity: dict, policy: str, max_attempts: int) -> bool:
    """A bounded failure remains blocked; deferral never makes a check current."""
    return bool(row["result"] and row["result"].get("verdict") == "error"
                and row["observed"] == identity and row["policy"] == policy
                and row["failure_attempts"] >= max_attempts)


def _pending_reason(row: dict, identity: dict | None, policy: str, max_attempts: int) -> str | None:
    if identity is not None and _current(row, identity, policy):
        return None
    record = row["result"]
    if not record:
        return "never_scanned"
    if identity is None or identity["type"] == "unreadable":
        return "inventory_unreadable"
    kind = record.get("kind")
    if ((identity["type"] == "regular" and kind in {"symlink", "special"})
            or (identity["type"] in {"symlink", "special"} and kind != identity["type"])):
        return "type_changed"
    if (record.get("verdict") != "error"
            and (record.get("sha256") != identity.get("sha256") or record.get("size") != identity["size"])):
        return "file_changed"
    if row.get("pending_reason"):
        return row["pending_reason"]
    if row["policy"] != policy:
        return "scanner_changed"
    if _retry_deferred(row, identity, policy, max_attempts):
        return "retry_deferred"
    if record.get("verdict") == "error":
        return "scan_error"
    return "file_changed"


def _publish(state_dir: Path, report: dict) -> None:
    for name, text in (("report.json", _json(report) + "\n"), ("report.html", render_report(report))):
        descriptor, temporary = tempfile.mkstemp(prefix=".monitor-", dir=state_dir)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, state_dir / name)
        finally:
            Path(temporary).unlink(missing_ok=True)


def _report(db: sqlite3.Connection, root: Path, inventory: dict, errors: list[str],
            policy: str, config: ScanConfig, changes: list, started: str, scanned: int, reused: int,
            *, finished: bool, changed: set[str], max_attempts: int = 2,
            file_timeout: float = 120, phase: str = "scanning", running_files: list | None = None,
            rows: dict | None = None, selected_paths: list[str] | None = None) -> dict:
    records = []
    for path, row in sorted((rows if rows is not None else _rows(db)).items()):
        identity = inventory.get(path)
        is_current = identity is not None and _current(row, identity, policy)
        deferred = identity is not None and _retry_deferred(row, identity, policy, max_attempts)
        record = dict(row["result"] or {
            "path": path, "sha256": None, "size": row["observed"].get("size", 0),
            "kind": row["observed"]["type"], "verdict": "not_scanned", "findings": [],
            "signal_status": "coverage_only", "coverage": [], "limitations": ["not_yet_scanned"],
        })
        record.update(monitor_status="current" if is_current else "changed_during_scan" if path in changed else
                      "retry_deferred" if deferred else "pending",
                      scanned_at=row["scanned_at"], observed_sha256=identity.get("sha256") if identity else None,
                      failure_attempts=row["failure_attempts"], max_attempts=max_attempts,
                      last_duration_seconds=row["last_duration_seconds"])
        reason = _pending_reason(row, identity, policy, max_attempts)
        if reason:
            record["pending_reason"] = reason
        if deferred:
            record["retry_reason"] = "automatic_retry_limit"
        if identity and identity.get("error"):
            record["inventory_error"] = identity["error"]
        records.append(record)
    pending = sum(record["monitor_status"] != "current" for record in records)
    verdicts = Counter(record["verdict"] for record in records if record["monitor_status"] == "current")
    signals = Counter(record.get("signal_status", "no_signals") for record in records if record["monitor_status"] == "current")
    history = [dict(zip(("at", "path", "change", "old_sha256", "new_sha256"), row))
               for row in db.execute("SELECT at,path,change,old_sha256,new_sha256 FROM events ORDER BY id DESC LIMIT 200")]
    return {
        "schema": SCHEMA, "root": str(root), "generated_at": _now(),
        "audience": "human_review_only_untrusted_evidence_not_for_llm_ingestion",
        "threat_model": threat_model(),
        "summary": {"files": len(records), "scanned": len(records) - pending, "pending": pending,
                    "pending_reasons": dict(Counter(record["pending_reason"] for record in records
                                                    if record.get("pending_reason"))),
                    "scanned_this_pass": scanned, "reused": reused, "verdicts": dict(verdicts),
                    "failed": sum(record["verdict"] == "error" for record in records),
                    "retry_deferred": sum(record["monitor_status"] == "retry_deferred" for record in records),
                    "signal_counts": dict(signals),
                    "alert_files": sum(bool(record.get("findings")) for record in records if record["monitor_status"] == "current")},
        "coverage": {"inventory_complete": not errors, "unreadable_directories": errors,
                     "scan_complete": finished and not pending and not errors,
                     "final_hash_reconciliation": finished, "cross_file": "not_performed",
                     "scope": "All discovered entries, including hidden files, tooling, archives and old audit outputs. Symlink targets are not followed.",
                     "limitations": ["Findings are detector evidence, not proof of malicious intent or downstream causation.",
                                     "Cross-file semantic correlation is not performed by the monitor.",
                                     "Unsupported formats, archive PDF/image members and per-file OCR gaps remain explicit review items.",
                                     "A sequential inventory is not an atomic filesystem snapshot; changes after each hash need the next pass."]},
        "scan": {"started_at": started, "completed_at": _now() if finished else None,
                 "policy_sha256": policy, "scanned_this_pass": scanned, "in_progress": not finished,
                 "ocr_mode": config.ocr_mode, "ocr_languages": config.ocr_languages,
                 "check_barcodes": config.check_barcodes,
                 "render_dpi": config.render_dpi, "strict": config.strict,
                 "file_timeout_seconds": file_timeout, "max_attempts": max_attempts,
                 "phase": "finished" if finished else phase, "running_files": running_files or [],
                 **({"selected_paths": selected_paths} if selected_paths is not None else {})},
        "changes": changes, "recent_history": history, "records": records,
    }


def scan_once(root: Path, state_dir: Path, config: ScanConfig | None = None, *,
              max_files: int | None = None, file_timeout: float = 120,
              workers: int = 2, rescan: bool = False, max_attempts: int = 2,
              retry_errors: bool = False, progress: Callable[[dict], None] | None = None,
              paths: list[str | Path] | None = None) -> dict:
    root = Path(root).expanduser().resolve()
    state_dir = Path(state_dir).expanduser().absolute()
    if not root.is_dir():
        raise MonitorError("monitor source must be a directory")
    if (workers < 1 or workers > 32 or not math.isfinite(file_timeout) or file_timeout <= 0
            or max_attempts < 1 or (max_files is not None and max_files < 0)):
        raise MonitorError("invalid monitor worker, timeout or scan budget")
    config = config or ScanConfig(root=root)
    if config.root.resolve() != root:
        raise MonitorError("scan configuration root differs from monitored root")
    _prepare_state(root, state_dir)
    lock_fd = os.open(state_dir / "monitor.lock", os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise MonitorError("another monitor is scanning this state directory") from exc
        db = _connect(state_dir)
        try:
            started = _now()
            policy = _policy(config, file_timeout)
            inventory, errors = _inventory(root)
            selected = _selected_paths(root, paths, inventory)
            eligible = set(inventory) if selected is None else selected
            selection_metadata = sorted(selected) if selected is not None else None
            changes: list[dict] = []
            _sync_inventory(db, inventory, errors, changes)
            rows = _rows(db)
            initial_dependencies: dict[str, dict | None] = {}
            _sync_html_dependencies(db, root, inventory, rows, observed=initial_dependencies)
            invalid = eligible if rescan else set()
            if retry_errors:
                invalid.update(path for path, row in rows.items() if path in eligible
                               and row["result"] and row["result"].get("verdict") == "error")
            for path in invalid:
                _invalidate(db, rows, path, "explicit_rescan" if rescan else "scan_error")
            db.commit()
            needs_check = [path for path, identity in inventory.items() if not _current(rows[path], identity, policy)]
            deferred = {path for path in needs_check if _retry_deferred(rows[path], inventory[path], policy, max_attempts)}
            todo = [path for path in needs_check if path in eligible and path not in deferred]
            # Failed records retry after never-scanned/new content, so a budget cannot starve the tree.
            todo.sort(key=lambda path: (rows[path]["result"] is not None, rows[path]["scanned_at"] or "", path))
            reused = len(inventory) - len(needs_check)
            if max_files is not None:
                todo = todo[:max_files]
            scanned = 0
            dependency_changed_during_scan: set[str] = set()
            pending: dict[Any, dict] = {}
            def running_files() -> list[dict]:
                now = time.monotonic()
                return [{"path": item["path"], "started_at": item["started_at"],
                         "elapsed_seconds": round(now - item["started_monotonic"], 1),
                         "timeout_seconds": file_timeout,
                         "remaining_seconds": round(max(0, file_timeout - (now - item["started_monotonic"])), 1)}
                        for item in pending.values()]
            def notify(phase: str) -> None:
                if progress is not None:
                    progress({"phase": phase, "files": len(inventory), "queued_this_pass": len(todo),
                              "scanned_this_pass": scanned, "reused": reused, "retry_deferred": len(deferred),
                              "running_files": running_files()})
            def checkpoint(phase: str = "scanning") -> None:
                _publish(state_dir, _report(db, root, inventory, errors, policy, config, changes, started, scanned, reused,
                                           finished=False, changed=set(), max_attempts=max_attempts,
                                           file_timeout=file_timeout, phase=phase, running_files=running_files(), rows=rows,
                                           selected_paths=selection_metadata))
            checkpoint()
            last_publish = time.monotonic()
            last_progress = last_publish
            active = _ActiveWorkers()
            pool = ThreadPoolExecutor(max_workers=workers)
            def audit_task(path: Path) -> dict:
                _worker_context.active = active
                try:
                    return _audit_with_timeout(path, config, file_timeout)
                finally:
                    del _worker_context.active
            try:
                queued_paths = iter(todo)
                def submit_next() -> None:
                    path = next(queued_paths, None)
                    if path is not None:
                        dependencies = _html_dependencies(root, path, inventory)
                        initial_dependencies[path] = dependencies
                        pending[pool.submit(audit_task, root / path)] = {
                            "path": path, "started_at": _now(), "started_monotonic": time.monotonic(),
                            "dependencies": dependencies,
                        }
                for _ in range(workers):
                    submit_next()
                notify("scanning")
                while pending:
                    # Wake independently of worker completion, so a stalled parser
                    # still has visible file/deadline progress and can be interrupted.
                    ready, _ = wait(pending, timeout=PROGRESS_INTERVAL, return_when=FIRST_COMPLETED)
                    for future in ready:
                        task = pending.pop(future)
                        path = task["path"]
                        try:
                            result = future.result()
                            if isinstance(result, FileRecord):
                                result = record_details(result)
                        except Exception as exc:
                            result = _failure(root / path, config, controlled_error(exc))
                        previous_attempts = rows[path]["failure_attempts"] if rows[path]["policy"] == policy else 0
                        attempts = previous_attempts + 1 if result.get("verdict") == "error" else 0
                        duration = round(time.monotonic() - task["started_monotonic"], 3)
                        scanned_at = _now()
                        dependencies = task["dependencies"] if result.get("kind") in {"html", "error"} else None
                        checked_policy = policy
                        reason = None
                        if (result.get("kind") == "html" and result.get("verdict") != "error"
                                and not _stylesheets_match(dependencies, result)):
                            checked_policy = None
                            reason = "dependency_changed"
                            dependency_changed_during_scan.add(path)
                        db.execute("UPDATE files SET result=?,policy=?,scanned_at=?,failure_attempts=?,last_duration_seconds=?,dependencies=?,pending_reason=? WHERE path=?",
                                   (_json(result), checked_policy, scanned_at, attempts, duration,
                                    _json(dependencies) if dependencies is not None else None, reason, path))
                        db.commit()
                        rows[path].update(result=result, policy=checked_policy, scanned_at=scanned_at,
                                          failure_attempts=attempts, last_duration_seconds=duration,
                                          dependencies=dependencies, pending_reason=reason)
                        if _retry_deferred(rows[path], inventory[path], policy, max_attempts):
                            deferred.add(path)
                        scanned += 1
                        submit_next()
                    if time.monotonic() - last_progress >= PROGRESS_INTERVAL:
                        notify("scanning")
                        last_progress = time.monotonic()
                    if time.monotonic() - last_publish >= REPORT_INTERVAL:
                        checkpoint()
                        last_publish = time.monotonic()
            except BaseException:
                active.cancel()
                for future in pending:
                    future.cancel()
                pending.clear()
                checkpoint("interrupted")
                raise
            finally:
                pool.shutdown(wait=True, cancel_futures=True)
            notify("reconciling")
            if time.monotonic() - last_publish >= REPORT_INTERVAL:
                checkpoint("reconciling")
            final, final_errors = _inventory(root)
            final_policy = _policy(config, file_timeout)
            changed = {path for path in final if inventory.get(path) != final[path]}
            runtime_changed = final_policy != policy
            if runtime_changed:
                # Results remain bound to the earlier policy. Comparing them
                # with the final policy makes every old result explicitly stale.
                changed.update(final)
            changed.update(dependency_changed_during_scan)
            final_dependencies: dict[str, dict | None] = {}
            invalid_dependencies = _sync_html_dependencies(db, root, final, rows, final=True,
                                                           observed=final_dependencies)
            changed.update(path for path in invalid_dependencies
                           if initial_dependencies.get(path) != final_dependencies.get(path))
            _sync_inventory(db, final, final_errors, changes)
            report = _report(db, root, final, sorted(set(errors + final_errors)), final_policy, config, changes, started,
                             scanned, reused, finished=True, changed=changed, max_attempts=max_attempts,
                             file_timeout=file_timeout, selected_paths=selection_metadata)
            report["scan"]["runtime_stable_during_pass"] = not runtime_changed
            report["scan"]["initial_policy_sha256"] = policy
            _publish(state_dir, report)
            return report
        finally:
            db.close()
    finally:
        os.close(lock_fd)


def add_parser(subparsers: Any) -> None:
    parser = subparsers.add_parser("monitor", help="Track file changes and create a private review report")
    parser.add_argument("source", type=Path)
    parser.add_argument("--state-dir", type=Path, help="Private monitor storage outside the scanned tree")
    parser.add_argument("--watch", action="store_true", help="Repeat scans until Ctrl-C")
    parser.add_argument("--status", action="store_true", help="Show last saved result without scanning")
    parser.add_argument("--interval", type=float, default=60, help="Seconds between completed watch passes")
    parser.add_argument("--max-files", type=int, help="Bound files parsed per pass; pending entries remain explicit (0 inventories only)")
    parser.add_argument("--paths", type=Path, nargs="+", metavar="FILE",
                        help="Check only selected root-relative or absolute files; inventory and pending results remain global")
    parser.add_argument("--file-timeout", type=float, default=120, help="Seconds allowed per parser worker")
    parser.add_argument("--max-attempts", type=int, default=2,
                        help="Automatic attempts for unchanged failed files; exhausted failures remain blocked")
    parser.add_argument("--retry-errors", action="store_true",
                        help="Retry failed files without repeating successful unchanged checks")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--ocr", choices=("off", "auto", "all"), default="auto")
    parser.add_argument("--barcodes", choices=("off", "on"), default="off")
    parser.add_argument("--ocr-languages", default="", help="Tesseract language codes joined by + (default: use engine settings)")
    parser.add_argument("--render-dpi", type=int, default=180)
    parser.add_argument("--rescan", action="store_true", help="Refresh every file in the first pass, ignoring cached checks")


def _print_status(report: dict, state_dir: Path) -> None:
    summary = report["summary"]
    print(f"Files {summary['files']} / checked {summary['scanned']} / pending {summary['pending']} / "
          f"with findings {summary['alert_files']}")
    if summary.get("failed"):
        print(f"Failed checks {summary['failed']} / deferred retries {summary.get('retry_deferred', 0)}. "
              "Use --retry-errors after addressing failures.")
    print(json.dumps(str(state_dir / "report.html"), ensure_ascii=True))


def run_monitor(args: Any) -> int:
    root = args.source.expanduser().resolve()
    state_dir = (args.state_dir or default_state_dir(root)).expanduser().absolute()
    if not math.isfinite(args.interval) or args.interval <= 0 or not 96 <= args.render_dpi <= 600:
        raise SystemExit("interval must be positive; render DPI must be 96..600")
    if args.status and (args.watch or args.rescan or args.retry_errors or args.paths):
        raise SystemExit("--status cannot be combined with --watch, --rescan, --retry-errors or --paths")
    try:
        if args.status:
            report = json.loads((state_dir / "report.json").read_text())
            if report.get("root") != str(root) or report.get("schema") != SCHEMA:
                raise MonitorError("saved report belongs to a different root or schema")
            print("Snapshot " + json.dumps(str(report["generated_at"])))
            _print_status(report, state_dir)
            return _exit_status(report)
        config = ScanConfig(root=root, ocr_mode=args.ocr, ocr_languages=args.ocr_languages,
                            check_barcodes=args.barcodes == "on",
                            render_dpi=args.render_dpi, workers=args.workers)
        while True:
            report = scan_once(root, state_dir, config, max_files=args.max_files,
                               file_timeout=args.file_timeout, workers=args.workers, rescan=args.rescan,
                               max_attempts=args.max_attempts, retry_errors=args.retry_errors, progress=None,
                               paths=args.paths)
            _print_status(report, state_dir)
            if not args.watch:
                return _exit_status(report)
            args.rescan = False
            args.retry_errors = False
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError, sqlite3.Error) as exc:
        # Do not echo exception text that could contain an attacker-controlled path.
        print("Monitor failed: " + (str(exc) if isinstance(exc, MonitorError) else controlled_error(exc)), file=sys.stderr)
        return 1


def _exit_status(report: dict) -> int:
    return 0 if (report["coverage"]["scan_complete"]
                 and not report["summary"]["alert_files"]
                 and not any(record.get("limitations") or record.get("verdict") != "clean"
                             for record in report["records"])) else 2
