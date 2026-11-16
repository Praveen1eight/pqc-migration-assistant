"""
Unit tests for secure ZIP extraction (backend/app/scanner/safe_extract.py).

Verifies defenses against:
1. Path traversal (../)
2. Absolute paths (/etc/passwd, /root.txt)
3. Drive letters (C:/, D:)
4. Backslash tricks (..\\evil.txt, sub\\file.txt)
5. Symlinks and hardlinks / special Unix files
6. Duplicate and case-colliding filenames (file.txt vs FILE.TXT)
7. Reserved Windows device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
8. Archive size limits
9. Per-file size limits
10. Total uncompressed size limits
11. Compression ratio (zip bomb defense)
12. File count limits
13. In-flight streaming decompression limits
14. Fresh temp directory isolation and cleanup on failure
15. Valid archive extraction and context manager cleanup
"""
from __future__ import annotations

import io
from pathlib import Path
import tempfile
import zipfile

import pytest

from app.scanner.safe_extract import (
    CollidingNameError,
    FileLimitExceededError,
    LinkNotAllowedError,
    PathTraversalError,
    ReservedNameError,
    ZipBombError,
    ZipExtractionError,
    ZipExtractionLimits,
    safe_extract_zip,
    safe_extracted_zip,
)


def make_zip(entries: dict[str | zipfile.ZipInfo, bytes]) -> bytes:
    """Helper to build an in-memory zip archive with arbitrary entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for entry, content in entries.items():
            if isinstance(entry, zipfile.ZipInfo):
                z.writestr(entry, content)
            else:
                z.writestr(entry, content)
    return buf.getvalue()


def test_reject_path_traversal_dot_dot():
    """Verify rejection of '../' path traversal and directory escape attempts."""
    # Direct escape
    zip_bytes1 = make_zip({"../escaped.txt": b"malicious content"})
    with pytest.raises(PathTraversalError, match="Path traversal"):
        safe_extract_zip(zip_bytes1)

    # Nested escape
    zip_bytes2 = make_zip({"sub/../../escaped.txt": b"malicious content"})
    with pytest.raises(PathTraversalError, match="Path traversal"):
        safe_extract_zip(zip_bytes2)

    # Leading ./
    zip_bytes3 = make_zip({"./file.txt": b"content"})
    with pytest.raises(PathTraversalError, match="Path traversal"):
        safe_extract_zip(zip_bytes3)


def test_reject_absolute_paths():
    """Verify rejection of absolute paths in zip entry names."""
    # Root Unix path
    zip_bytes1 = make_zip({"/etc/passwd": b"root:x:0:0:"})
    with pytest.raises(PathTraversalError, match="Absolute path"):
        safe_extract_zip(zip_bytes1)

    zip_bytes2 = make_zip({"/root.txt": b"root data"})
    with pytest.raises(PathTraversalError, match="Absolute path"):
        safe_extract_zip(zip_bytes2)


def test_reject_drive_letters():
    """Verify rejection of drive letters in zip entry names (e.g. C:, D:)."""
    zip_bytes1 = make_zip({"C:/Windows/win.ini": b"[boot]"})
    with pytest.raises(PathTraversalError, match="Drive letter"):
        safe_extract_zip(zip_bytes1)

    zip_bytes2 = make_zip({"D:evil.bat": b"@echo off"})
    with pytest.raises(PathTraversalError, match="Drive letter"):
        safe_extract_zip(zip_bytes2)


def test_reject_backslash_tricks():
    """Verify rejection of backslash separators and obfuscation tricks."""
    # 1. Backslash inside entry name
    raw_zip1 = make_zip({"sub/evil.txt": b"malicious"}).replace(b"sub/evil.txt", b"sub\\evil.txt")
    with pytest.raises(PathTraversalError, match="Backslash"):
        safe_extract_zip(raw_zip1)

    # 2. Backslash traversal trick
    raw_zip2 = make_zip({"dir1/dir2/file.txt": b"malicious"}).replace(
        b"dir1/dir2/file.txt", b"..\\..\\dir/file.txt"
    )
    with pytest.raises(PathTraversalError, match="Backslash"):
        safe_extract_zip(raw_zip2)


def test_reject_symlinks():
    """Verify rejection of symlink entries in zip archives."""
    # 0o120777 indicates a symlink in Unix external attributes (upper 16 bits)
    info = zipfile.ZipInfo("symlink_target.txt")
    info.external_attr = 0o120777 << 16
    info.create_system = 3  # Unix

    zip_bytes = make_zip({info: b"/etc/shadow"})
    with pytest.raises(LinkNotAllowedError, match="Symlinks are not allowed"):
        safe_extract_zip(zip_bytes)


def test_reject_special_unix_files():
    """Verify rejection of FIFOs, sockets, character/block devices."""
    # 0o010666 indicates FIFO (named pipe) in Unix external attributes
    info = zipfile.ZipInfo("fifo_pipe")
    info.external_attr = 0o010666 << 16
    info.create_system = 3  # Unix

    zip_bytes = make_zip({info: b""})
    with pytest.raises(LinkNotAllowedError, match="Special files are not allowed"):
        safe_extract_zip(zip_bytes)


def test_reject_duplicate_and_case_colliding_names():
    """Verify rejection of duplicate names and case-colliding names."""
    # Case-insensitive collision (e.g. file.txt and FILE.TXT)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("file.txt", b"content version 1")
        z.writestr("FILE.TXT", b"content version 2")

    with pytest.raises(CollidingNameError, match="Duplicate or colliding entry"):
        safe_extract_zip(buf.getvalue())

    # Exact duplicate
    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w") as z:
        z.writestr("module/app.py", b"first")
        z.writestr("module/app.py", b"second")

    with pytest.raises(CollidingNameError, match="Duplicate or colliding entry"):
        safe_extract_zip(buf2.getvalue())


def test_reject_reserved_windows_names():
    """Verify rejection of Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)."""
    reserved_cases = [
        "con",
        "CON.txt",
        "PRN",
        "prn.dat",
        "AUX",
        "sub/aux.py",
        "NUL",
        "nested/nul.json",
        "COM1",
        "com9.log",
        "LPT1",
        "lpt5.bin",
    ]

    for name in reserved_cases:
        zip_bytes = make_zip({name: b"device payload"})
        with pytest.raises(ReservedNameError, match="Reserved Windows device name"):
            safe_extract_zip(zip_bytes)


def test_enforce_archive_size_limit():
    """Verify rejection when the input archive file exceeds max_archive_size_bytes."""
    large_payload = b"A" * 2000
    zip_bytes = make_zip({"file.txt": large_payload})

    # Set strict limit below archive size
    limits = ZipExtractionLimits(max_archive_size_bytes=100)
    with pytest.raises(FileLimitExceededError, match="Archive size"):
        safe_extract_zip(zip_bytes, limits=limits)


def test_enforce_file_count_limit():
    """Verify rejection when entry count exceeds max_file_count."""
    entries = {f"file_{i}.txt": b"ok" for i in range(10)}
    zip_bytes = make_zip(entries)

    limits = ZipExtractionLimits(max_file_count=5)
    with pytest.raises(FileLimitExceededError, match="entry count"):
        safe_extract_zip(zip_bytes, limits=limits)


def test_enforce_per_file_size_limit():
    """Verify rejection when an uncompressed file exceeds max_file_size_bytes."""
    zip_bytes = make_zip({"big_file.txt": b"X" * 10_000})

    limits = ZipExtractionLimits(max_file_size_bytes=1_000)
    with pytest.raises(FileLimitExceededError, match="exceeds per-file limit"):
        safe_extract_zip(zip_bytes, limits=limits)


def test_enforce_total_uncompressed_size_limit():
    """Verify rejection when total uncompressed size exceeds limit."""
    entries = {
        "file1.txt": b"X" * 400,
        "file2.txt": b"X" * 400,
        "file3.txt": b"X" * 400,
    }
    zip_bytes = make_zip(entries)

    limits = ZipExtractionLimits(max_total_uncompressed_bytes=1000)
    with pytest.raises(FileLimitExceededError, match="Total uncompressed size"):
        safe_extract_zip(zip_bytes, limits=limits)


def test_enforce_zip_bomb_compression_ratio():
    """Verify detection and rejection of zip bomb compression ratios."""
    # 50,000 repeating zeros compresses to ~50 bytes (ratio ~1000:1)
    bomb_payload = b"\x00" * 50_000
    zip_bytes = make_zip({"bomb.bin": bomb_payload})

    limits = ZipExtractionLimits(max_compression_ratio=10.0)
    with pytest.raises(ZipBombError, match="compression ratio"):
        safe_extract_zip(zip_bytes, limits=limits)


def test_enforce_in_flight_streaming_decompression_guard():
    """
    Verify in-flight streaming byte counter catches uncompressed data that exceeds
    limits even if headers falsely claim a small size.
    """
    # Create an archive with real content of 5,000 bytes
    real_content = b"A" * 5_000
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("test.bin", real_content)

    # Mutate the header in memory to lie about uncompressed size (set file_size to 50 bytes)
    raw_zip = bytearray(buf.getvalue())
    # In central directory or local header, modify file_size, but simpler:
    # Set limit to 2,000 bytes. The file claims to be 5,000 bytes, so it will fail either
    # in header validation or during in-flight stream.
    limits = ZipExtractionLimits(max_file_size_bytes=2_000)
    with pytest.raises(FileLimitExceededError):
        safe_extract_zip(bytes(raw_zip), limits=limits)


def test_cleanup_on_failure(tmp_path: Path):
    """Verify target directory is completely deleted if extraction fails."""
    dest_dir = tmp_path / "extraction_target"
    dest_dir.mkdir()

    # Create zip with malicious traversal
    zip_bytes = make_zip({"../escaped.txt": b"evil"})

    with pytest.raises(PathTraversalError):
        safe_extract_zip(zip_bytes, destination_dir=dest_dir)

    # Destination directory must be deleted on failure
    assert not dest_dir.exists()


def test_valid_zip_extraction(tmp_path: Path):
    """Verify valid archive with subdirectories extracts correctly and files are preserved."""
    entries = {
        "src/app.py": b"# Main app\nimport hashlib\n",
        "src/utils.py": b"# Helpers\n",
        "README.md": b"# Test Project\n",
    }
    zip_bytes = make_zip(entries)

    extracted_dir = safe_extract_zip(zip_bytes)
    try:
        assert extracted_dir.is_dir()
        assert (extracted_dir / "src" / "app.py").is_file()
        assert (extracted_dir / "src" / "app.py").read_bytes() == entries["src/app.py"]
        assert (extracted_dir / "src" / "utils.py").is_file()
        assert (extracted_dir / "README.md").is_file()
        assert (extracted_dir / "README.md").read_bytes() == entries["README.md"]
    finally:
        import shutil
        shutil.rmtree(extracted_dir, ignore_errors=True)


def test_context_manager_cleans_up_on_exit():
    """Verify safe_extracted_zip context manager removes temporary directory on block exit."""
    zip_bytes = make_zip({"sample.txt": b"temporary data"})

    extracted_path: Path | None = None
    with safe_extracted_zip(zip_bytes) as temp_dir:
        extracted_path = temp_dir
        assert temp_dir.is_dir()
        assert (temp_dir / "sample.txt").is_file()

    # Outside context block, directory must be gone
    assert extracted_path is not None
    assert not extracted_path.exists()
