from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


READ_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(READ_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open_regular_nofollow(path: Path) -> int:
    """Open every component relative to a directory descriptor, without links.

    The returned descriptor owns a regular file. Nonblocking open ensures that
    replacing the final component with a FIFO cannot stall before fstat.
    """
    # Preserve '..' while walking: normalizing it first could silently erase
    # an intervening symlink component whose kernel interpretation differs.
    absolute = path if path.is_absolute() else Path.cwd() / path
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    directory_flags = flags | os.O_DIRECTORY
    directory = os.open(absolute.anchor, directory_flags)
    try:
        for component in absolute.parts[1:-1]:
            next_directory = os.open(component, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        descriptor = os.open(absolute.name, flags | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("input is not a regular file")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _verify_source_binding(path: Path, descriptor: int, before: os.stat_result) -> None:
    """Rewalk the current name without links and require the same file state."""
    current = _open_regular_nofollow(path)
    try:
        if (_file_identity(os.fstat(current)) != _file_identity(before)
                or _file_identity(os.fstat(descriptor)) != _file_identity(before)):
            raise RuntimeError("input identity changed during its read")
    finally:
        os.close(current)


def sha256_regular_nofollow(path: Path) -> tuple[str, int]:
    descriptor = _open_regular_nofollow(path)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("input is not a regular file")
        digest = hashlib.sha256()
        read_bytes = 0
        while chunk := os.read(descriptor, READ_CHUNK):
            digest.update(chunk)
            read_bytes += len(chunk)
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after) or read_bytes != before.st_size:
            raise RuntimeError("input changed while it was hashed")
        _verify_source_binding(path, descriptor, before)
        return digest.hexdigest(), before.st_size
    finally:
        os.close(descriptor)


def evidence_sha256(value: str | bytes) -> str:
    data = value.encode("utf-8", "surrogatepass") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


@contextmanager
def atomic_destination(destination: Path) -> Iterator[Path]:
    """Yield a same-directory temporary path, then atomically install it."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    os.close(file_descriptor)
    temporary = Path(temporary_name)
    try:
        yield temporary
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def ensure_separate_output(source: Path, destination: Path) -> None:
    source_resolved = source.resolve()
    destination_resolved = destination.resolve(strict=False)
    if source_resolved == destination_resolved:
        raise ValueError("refusing to overwrite an original input")
    if source.is_dir() and source_resolved.is_relative_to(destination_resolved):
        raise ValueError("output directory cannot contain the input directory")


@contextmanager
def immutable_snapshot(source: Path) -> Iterator[tuple[Path, str, int]]:
    """Bind a no-symlink regular source to a read-only, independently hashed copy."""
    descriptor = _open_regular_nofollow(source)
    temporary_directory: tempfile.TemporaryDirectory[str] | None = None
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("input is not a regular file")
        temporary_directory = tempfile.TemporaryDirectory(prefix="llm-content-guard-")
        suffix = source.suffix if len(source.suffix) <= 32 else ""
        snapshot = Path(temporary_directory.name) / f"snapshot{suffix}"
        copied_bytes = 0
        copied_digest = hashlib.sha256()
        with snapshot.open("xb") as writer:
            while chunk := os.read(descriptor, READ_CHUNK):
                writer.write(chunk)
                copied_digest.update(chunk)
                copied_bytes += len(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        after = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(after) or copied_bytes != before.st_size:
            raise RuntimeError("input changed while its immutable audit snapshot was created")
        os.chmod(snapshot, 0o400)
        snapshot_digest, snapshot_size = sha256_regular_nofollow(snapshot)
        if snapshot_size != before.st_size or snapshot_digest != copied_digest.hexdigest():
            raise RuntimeError("immutable audit snapshot differs from the copied source bytes")
        _verify_source_binding(source, descriptor, before)
        yield snapshot, snapshot_digest, snapshot_size
    finally:
        os.close(descriptor)
        if temporary_directory is not None:
            temporary_directory.cleanup()


def controlled_error(exc: BaseException) -> str:
    """Return an exception class without reflecting attacker-controlled messages."""
    return f"{type(exc).__module__}.{type(exc).__name__}"
