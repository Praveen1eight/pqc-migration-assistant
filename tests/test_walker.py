"""Unit tests for the safe filesystem directory walker."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.scanner.walker import (
    DEFAULT_IGNORED_DIRS,
    WalkerLimits,
    collect_files,
    walk_directory,
)


def test_walk_directory_finds_nested_files(tmp_path: Path):
    """Verify standard directory walking finds nested files."""
    (tmp_path / "root.py").write_text("print('root')", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "nested.py").write_text("print('nested')", encoding="utf-8")
    (sub / "config.json").write_text("{}", encoding="utf-8")

    files = collect_files(tmp_path)
    file_names = {f.name for f in files}
    assert file_names == {"root.py", "nested.py", "config.json"}


def test_walk_directory_skips_ignored_directories(tmp_path: Path):
    """Verify that version control, cache, and build directories are ignored."""
    (tmp_path / "valid.py").write_text("print('ok')", encoding="utf-8")

    # Create ignored directories with files
    for ign_dir in [".git", "node_modules", ".venv", "__pycache__", "dist", "build"]:
        d = tmp_path / ign_dir
        d.mkdir(parents=True, exist_ok=True)
        (d / "ignored_file.py").write_text("# ignored", encoding="utf-8")

    files = collect_files(tmp_path)
    assert len(files) == 1
    assert files[0].name == "valid.py"


def test_walk_directory_skips_oversized_file(tmp_path: Path):
    """Verify that files exceeding max_file_size_bytes are skipped."""
    small_file = tmp_path / "small.py"
    small_file.write_bytes(b"a" * 100)

    large_file = tmp_path / "large.py"
    large_file.write_bytes(b"a" * 10_000)

    limits = WalkerLimits(max_file_size_bytes=500)
    files = collect_files(tmp_path, limits=limits)

    assert small_file in files
    assert large_file not in files


def test_walk_directory_enforces_max_files_limit(tmp_path: Path):
    """Verify that directory walk halts once max_files limit is reached."""
    for i in range(10):
        (tmp_path / f"file_{i:02d}.py").write_text(f"# {i}", encoding="utf-8")

    limits = WalkerLimits(max_files=4)
    files = collect_files(tmp_path, limits=limits)

    assert len(files) == 4


def test_walk_directory_enforces_max_depth_limit(tmp_path: Path):
    """Verify that directory walk respects max_depth limit."""
    # Depth 0
    (tmp_path / "level_0.py").write_text("0", encoding="utf-8")
    # Depth 1
    l1 = tmp_path / "l1"
    l1.mkdir()
    (l1 / "level_1.py").write_text("1", encoding="utf-8")
    # Depth 2
    l2 = l1 / "l2"
    l2.mkdir()
    (l2 / "level_2.py").write_text("2", encoding="utf-8")

    # max_depth=1 should include level_0 and level_1, but skip level_2
    limits = WalkerLimits(max_depth=1)
    files = collect_files(tmp_path, limits=limits)
    file_names = {f.name for f in files}

    assert "level_0.py" in file_names
    assert "level_1.py" in file_names
    assert "level_2.py" not in file_names


def test_walk_directory_skips_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Verify that symlinks (both files and directories) are never followed."""
    real_file = tmp_path / "real.py"
    real_file.write_text("print('real')", encoding="utf-8")

    # Try creating a real symlink on the filesystem
    symlink_created = False
    symlink_file = tmp_path / "symlink.py"
    try:
        os.symlink(real_file, symlink_file)
        symlink_created = True
    except OSError:
        # Windows without SeCreateSymbolicLinkPrivilege raises WinError 1314
        pass

    if symlink_created:
        files = collect_files(tmp_path)
        assert real_file in files
        assert symlink_file not in files
    else:
        # Mock os.scandir to simulate a symlink entry
        mock_real_entry = MagicMock()
        mock_real_entry.name = "real.py"
        mock_real_entry.path = str(real_file)
        mock_real_entry.is_symlink.return_value = False
        mock_real_entry.is_dir.return_value = False
        mock_real_entry.is_file.return_value = True
        mock_real_entry.stat.return_value.st_size = 50

        mock_symlink_entry = MagicMock()
        mock_symlink_entry.name = "symlink.py"
        mock_symlink_entry.path = str(tmp_path / "symlink.py")
        mock_symlink_entry.is_symlink.return_value = True

        mock_entries = [mock_real_entry, mock_symlink_entry]

        class MockScandirContext:
            def __enter__(self):
                return mock_entries

            def __exit__(self, *args):
                pass

        monkeypatch.setattr(os, "scandir", lambda p: MockScandirContext())
        files = collect_files(tmp_path)

        assert len(files) == 1
        assert files[0].name == "real.py"


def test_walk_directory_nonexistent_or_file_root(tmp_path: Path):
    """Verify graceful handling of non-existent root or file passed as root."""
    assert collect_files(tmp_path / "nonexistent") == []

    file_as_root = tmp_path / "a_file.txt"
    file_as_root.write_text("not a dir", encoding="utf-8")
    assert collect_files(file_as_root) == []
