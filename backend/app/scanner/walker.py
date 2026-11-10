"""
Safe filesystem directory walker for code scanning.

Enforces security and resource boundaries:
- Never traverses or follows symbolic links (prevents circular loops and path traversal).
- Skips build artifacts, package caches, and version control directories.
- Enforces strict configurable limits: maximum files, maximum file size, and maximum depth.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Iterator

DEFAULT_IGNORED_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        ".idea",
        ".vscode",
    }
)


@dataclass(frozen=True)
class WalkerLimits:
    """Resource constraints for safe repository traversal."""

    max_files: int = 10_000
    max_file_size_bytes: int = 10 * 1024 * 1024  # 10 MB default limit
    max_depth: int = 20


def walk_directory(
    root_path: Path | str,
    limits: WalkerLimits | None = None,
    ignored_dirs: frozenset[str] | None = None,
) -> Iterator[Path]:
    """
    Safely traverse root_path and yield valid file paths.

    Security guarantees:
    - Never follows symlinked directories or files (follow_symlinks=False).
    - Skips configured ignored directory names (.git, node_modules, .venv, etc.).
    - Skips files exceeding max_file_size_bytes.
    - Prevents unbounded directory recursion beyond max_depth.
    - Stops yielding once max_files limit is reached.
    """
    root = Path(root_path).resolve()
    if not root.exists() or not root.is_dir():
        return

    # Never follow a symlinked root
    if root.is_symlink():
        return

    effective_limits = limits if limits is not None else WalkerLimits()
    effective_ignored = ignored_dirs if ignored_dirs is not None else DEFAULT_IGNORED_DIRS

    yielded_count = 0

    def _walk_recursive(current_dir: Path, current_depth: int) -> Iterator[Path]:
        nonlocal yielded_count

        if current_depth > effective_limits.max_depth:
            return

        try:
            with os.scandir(current_dir) as entries:
                for entry in entries:
                    if yielded_count >= effective_limits.max_files:
                        return

                    # Rule: Never follow symlinks (files or directories)
                    try:
                        if entry.is_symlink():
                            continue
                    except OSError:
                        # Broken or inaccessible symlink
                        continue

                    # Directory handling
                    try:
                        is_directory = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        continue

                    if is_directory:
                        if entry.name in effective_ignored:
                            continue
                        sub_dir = Path(entry.path)
                        yield from _walk_recursive(sub_dir, current_depth + 1)
                        continue

                    # File handling
                    try:
                        is_file = entry.is_file(follow_symlinks=False)
                    except OSError:
                        continue

                    if is_file:
                        try:
                            file_size = entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            continue

                        # Skip files exceeding maximum size limit
                        if file_size > effective_limits.max_file_size_bytes:
                            continue

                        yielded_count += 1
                        yield Path(entry.path)

        except (PermissionError, OSError):
            # Gracefully handle unreadable or locked directory
            return

    yield from _walk_recursive(root, current_depth=0)


def collect_files(
    root_path: Path | str,
    limits: WalkerLimits | None = None,
    ignored_dirs: frozenset[str] | None = None,
) -> list[Path]:
    """Convenience helper to collect all walked files into a list."""
    return list(walk_directory(root_path, limits=limits, ignored_dirs=ignored_dirs))
