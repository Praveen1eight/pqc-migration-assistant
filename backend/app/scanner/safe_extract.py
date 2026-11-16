"""
Secure ZIP archive extraction utility with defense-in-depth security validations.

Protects against:
- Path traversal (../) and directory escape attacks
- Absolute paths and drive letters (e.g. C:/)
- Backslash separators and obfuscation tricks
- Symlinks, hardlinks, and special Unix files (FIFOs, device nodes, sockets)
- Duplicate and case-colliding filenames (case-insensitive collision attacks)
- Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, etc.)
- Resource exhaustion & Zip bombs (max file count, max archive size, max file size,
  max total uncompressed size, and max compression ratio)
- Decompression streaming enforcement (in-flight byte counting)
- Temporary directory isolation and automatic cleanup on failure

Never executes any extracted content.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import io
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
from typing import BinaryIO, Final, Iterator
import zipfile


class ZipExtractionError(Exception):
    """Base exception for safe zip extraction failures."""
    pass


class PathTraversalError(ZipExtractionError):
    """Raised when an entry attempts directory traversal, absolute path, or drive letter."""
    pass


class ReservedNameError(ZipExtractionError):
    """Raised when an entry uses a reserved Windows device name."""
    pass


class CollidingNameError(ZipExtractionError):
    """Raised when duplicate or case-colliding entry names are detected."""
    pass


class LinkNotAllowedError(ZipExtractionError):
    """Raised when an entry is a symlink, hardlink, or non-regular special file."""
    pass


class ZipBombError(ZipExtractionError):
    """Raised when an archive violates compression ratio limits (zip bomb)."""
    pass


class FileLimitExceededError(ZipExtractionError):
    """Raised when an archive exceeds file count, individual size, or total size limits."""
    pass


# Windows reserved device names (case-insensitive, matched on base name before extension)
WINDOWS_RESERVED_NAMES: Final[frozenset[str]] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "CONIN$",
        "CONOUT$",
    }
)


@dataclass(frozen=True)
class ZipExtractionLimits:
    """Configurable limits for secure archive extraction."""

    max_archive_size_bytes: int = 50 * 1024 * 1024       # 50 MB archive file size
    max_file_size_bytes: int = 10 * 1024 * 1024          # 10 MB individual uncompressed file
    max_total_uncompressed_bytes: int = 100 * 1024 * 1024 # 100 MB total uncompressed
    max_file_count: int = 5000                           # Max 5,000 files
    max_compression_ratio: float = 100.0                 # Max 100:1 ratio (prevent zip bombs)


def is_windows_reserved_name(part: str) -> bool:
    """Return True if part matches a Windows reserved device name."""
    clean = part.strip()
    if not clean:
        return False
    # Check stem before first dot (e.g. NUL.txt, com1.dat)
    stem = clean.split(".", 1)[0].upper()
    return stem in WINDOWS_RESERVED_NAMES


def validate_entry_path(entry_name: str) -> None:
    """
    Validate zip entry name against path traversal, absolute paths, drive letters,
    backslash tricks, and reserved names. Raises specific ZipExtractionError subclasses.
    """
    if not entry_name:
        raise PathTraversalError("Empty zip entry name is disallowed")

    # 1. Backslash tricks: ZIP spec specifies forward slash '/' for directory separation.
    if "\\" in entry_name:
        raise PathTraversalError(f"Backslash in zip entry name is disallowed: {entry_name}")

    # 2. Drive letters (e.g. C:/file, D:file)
    if re.match(r"^[a-zA-Z]:", entry_name):
        raise PathTraversalError(f"Drive letter in zip entry name is disallowed: {entry_name}")

    # 3. Absolute paths
    if entry_name.startswith("/") or PurePosixPath(entry_name).is_absolute():
        raise PathTraversalError(f"Absolute path in zip entry name is disallowed: {entry_name}")

    # 4. Path traversal (..) or current directory (.) segments
    if (
        entry_name.startswith("./")
        or "/./" in entry_name
        or entry_name.endswith("/.")
        or entry_name == "."
        or "../" in entry_name
        or "/../" in entry_name
        or entry_name.endswith("/..")
        or entry_name == ".."
    ):
        raise PathTraversalError(f"Path traversal segment in entry name is disallowed: {entry_name}")

    posix_path = PurePosixPath(entry_name)
    parts = posix_path.parts

    for part in parts:
        if part in ("..", "."):
            raise PathTraversalError(f"Path traversal segment '{part}' disallowed: {entry_name}")
        # Check for trailing dots or spaces which Windows strips/alters
        if part.endswith(" ") or part.endswith("."):
            raise PathTraversalError(f"Entry path component ends with dot or space: {entry_name}")
        # 5. Reserved Windows names
        if is_windows_reserved_name(part):
            raise ReservedNameError(f"Reserved Windows device name in path component '{part}': {entry_name}")


def validate_entry_mode(info: zipfile.ZipInfo) -> None:
    """
    Verify entry is not a symlink, hardlink, FIFO, socket, or device node.
    """
    # Unix mode is in upper 16 bits of external_attr
    mode = info.external_attr >> 16
    if mode != 0:
        if stat.S_ISLNK(mode):
            raise LinkNotAllowedError(f"Symlinks are not allowed in archive: {info.filename}")
        if stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISSOCK(mode):
            raise LinkNotAllowedError(f"Special files are not allowed in archive: {info.filename}")
        # If mode indicates non-regular file and non-directory
        file_type = mode & 0o170000
        if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise LinkNotAllowedError(f"Non-regular file type disallowed in archive: {info.filename}")


def safe_extract_zip(
    archive: Path | str | bytes | BinaryIO,
    limits: ZipExtractionLimits | None = None,
    destination_dir: Path | str | None = None,
) -> Path:
    """
    Safely extract a ZIP archive into a fresh destination directory.

    If destination_dir is None, a fresh temporary directory is created.
    If any security validation fails, the extraction directory is completely
    deleted and an appropriate ZipExtractionError is raised.

    Returns the Path to the directory containing the safely extracted files.
    """
    active_limits = limits or ZipExtractionLimits()

    # Determine input type and archive size
    archive_file: BinaryIO
    archive_size: int = 0
    close_file = False

    if isinstance(archive, (str, Path)):
        p = Path(archive)
        if not p.is_file():
            raise ZipExtractionError(f"Archive file does not exist: {p}")
        archive_size = p.stat().st_size
        if archive_size > active_limits.max_archive_size_bytes:
            raise FileLimitExceededError(
                f"Archive size ({archive_size} bytes) exceeds limit ({active_limits.max_archive_size_bytes} bytes)"
            )
        archive_file = p.open("rb")
        close_file = True
    elif isinstance(archive, bytes):
        archive_size = len(archive)
        if archive_size > active_limits.max_archive_size_bytes:
            raise FileLimitExceededError(
                f"Archive size ({archive_size} bytes) exceeds limit ({active_limits.max_archive_size_bytes} bytes)"
            )
        archive_file = io.BytesIO(archive)
    else:
        # File-like object
        archive_file = archive
        try:
            current_pos = archive_file.tell()
            archive_file.seek(0, os.SEEK_END)
            archive_size = archive_file.tell()
            archive_file.seek(current_pos)
            if archive_size > active_limits.max_archive_size_bytes:
                raise FileLimitExceededError(
                    f"Archive size ({archive_size} bytes) exceeds limit ({active_limits.max_archive_size_bytes} bytes)"
                )
        except (AttributeError, io.UnsupportedOperation):
            archive_size = 0

    # Create destination directory
    created_temp = False
    if destination_dir is None:
        target_dest = Path(tempfile.mkdtemp(prefix="pqc_safe_zip_")).resolve()
        created_temp = True
    else:
        target_dest = Path(destination_dir).resolve()
        target_dest.mkdir(parents=True, exist_ok=True)

    try:
        try:
            zip_obj = zipfile.ZipFile(archive_file, "r")
        except zipfile.BadZipFile as e:
            raise ZipExtractionError(f"Invalid or corrupted ZIP archive: {e}") from e

        with zip_obj:
            infolist = zip_obj.infolist()

            # 1. Enforce file count limit
            if len(infolist) > active_limits.max_file_count:
                raise FileLimitExceededError(
                    f"Archive entry count ({len(infolist)}) exceeds limit ({active_limits.max_file_count})"
                )

            # 2. Check total uncompressed size & duplicate/colliding names
            seen_case_folded: set[str] = set()
            total_uncompressed = 0
            total_compressed = 0

            for info in infolist:
                # Check for raw backslash tricks before standard library normalization
                raw_name = getattr(info, "orig_filename", info.filename)
                if "\\" in raw_name or "\\" in info.filename:
                    raise PathTraversalError(f"Backslash in zip entry name is disallowed: {raw_name}")

                # Validate path structure
                validate_entry_path(info.filename)

                # Validate symlinks/hardlinks
                validate_entry_mode(info)

                # Check duplicate / colliding names (case-insensitive)
                normalized_name = PurePosixPath(info.filename).as_posix().lower()
                if normalized_name in seen_case_folded:
                    raise CollidingNameError(f"Duplicate or colliding entry name in archive: {info.filename}")
                seen_case_folded.add(normalized_name)

                # Validate individual file size
                if info.file_size > active_limits.max_file_size_bytes:
                    raise FileLimitExceededError(
                        f"Entry '{info.filename}' uncompressed size ({info.file_size} bytes) "
                        f"exceeds per-file limit ({active_limits.max_file_size_bytes} bytes)"
                    )

                total_uncompressed += info.file_size
                total_compressed += info.compress_size

                # Per-file compression ratio check (zip bomb defense)
                if info.compress_size > 0 and info.file_size > 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > active_limits.max_compression_ratio:
                        raise ZipBombError(
                            f"Entry '{info.filename}' compression ratio ({ratio:.1f}:1) "
                            f"exceeds threshold ({active_limits.max_compression_ratio}:1)"
                        )

            # Validate total uncompressed size limit
            if total_uncompressed > active_limits.max_total_uncompressed_bytes:
                raise FileLimitExceededError(
                    f"Total uncompressed size ({total_uncompressed} bytes) "
                    f"exceeds limit ({active_limits.max_total_uncompressed_bytes} bytes)"
                )

            # Total compression ratio check
            if total_compressed > 0 and total_uncompressed > 1024:
                overall_ratio = total_uncompressed / total_compressed
                if overall_ratio > active_limits.max_compression_ratio:
                    raise ZipBombError(
                        f"Overall archive compression ratio ({overall_ratio:.1f}:1) "
                        f"exceeds threshold ({active_limits.max_compression_ratio}:1)"
                    )

            # 3. Perform extraction with in-flight streaming byte counters
            chunk_size = 64 * 1024  # 64 KB
            streamed_total_bytes = 0

            for info in infolist:
                target_file_path = (target_dest / info.filename).resolve()

                # Verify target does not escape destination directory
                if not target_file_path.is_relative_to(target_dest):
                    raise PathTraversalError(
                        f"Entry '{info.filename}' resolves outside target directory: {target_file_path}"
                    )

                if info.is_dir():
                    target_file_path.mkdir(parents=True, exist_ok=True)
                    continue

                # Ensure parent directory exists
                target_file_path.parent.mkdir(parents=True, exist_ok=True)

                streamed_file_bytes = 0
                with zip_obj.open(info, "r") as source_fp:
                    with open(target_file_path, "wb") as dest_fp:
                        while True:
                            chunk = source_fp.read(chunk_size)
                            if not chunk:
                                break
                            streamed_file_bytes += len(chunk)
                            streamed_total_bytes += len(chunk)

                            # Guard against false header sizes (zip bomb streamed in flight)
                            if streamed_file_bytes > active_limits.max_file_size_bytes:
                                raise FileLimitExceededError(
                                    f"Entry '{info.filename}' exceeded uncompressed limit during extraction"
                                )
                            if streamed_total_bytes > active_limits.max_total_uncompressed_bytes:
                                raise FileLimitExceededError(
                                    "Total extracted bytes exceeded limit during extraction"
                                )

                            dest_fp.write(chunk)

        return target_dest

    except Exception:
        # On any validation or extraction error, clean up target directory completely
        if target_dest.exists():
            shutil.rmtree(target_dest, ignore_errors=True)
        raise

    finally:
        if close_file:
            archive_file.close()


@contextmanager
def safe_extracted_zip(
    archive: Path | str | bytes | BinaryIO,
    limits: ZipExtractionLimits | None = None,
) -> Iterator[Path]:
    """
    Context manager that safely extracts a ZIP archive to a temporary directory
    and guarantees complete directory cleanup when exiting the context.
    """
    extracted_path = safe_extract_zip(archive=archive, limits=limits)
    try:
        yield extracted_path
    finally:
        shutil.rmtree(extracted_path, ignore_errors=True)
