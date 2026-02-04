"""File handling utilities for VulnHunter."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


@dataclass
class FileInfo:
    """Information about a scanned file."""

    path: Path
    relative_path: Path
    size: int
    content: str
    lines: list[str]

    @property
    def line_count(self) -> int:
        return len(self.lines)


class FileWalker:
    """Walks directories and yields Python files for scanning."""

    def __init__(
        self,
        exclude_dirs: Optional[list[str]] = None,
        include_extensions: Optional[list[str]] = None,
        max_file_size: int = 1_048_576,
    ):
        self.exclude_dirs = exclude_dirs or [
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
        ]
        self.include_extensions = include_extensions or [".py"]
        self.max_file_size = max_file_size

    def _should_exclude_dir(self, dir_path: Path) -> bool:
        """Check if directory should be excluded."""
        dir_name = dir_path.name
        for pattern in self.exclude_dirs:
            if fnmatch.fnmatch(dir_name, pattern):
                return True
        return False

    def _should_include_file(self, file_path: Path) -> bool:
        """Check if file should be included in scan."""
        return file_path.suffix in self.include_extensions

    def walk(self, root: Path) -> Iterator[FileInfo]:
        """
        Walk directory tree and yield FileInfo for matching files.

        Args:
            root: Root directory to scan

        Yields:
            FileInfo objects for each matching file
        """
        root = Path(root).resolve()

        if not root.exists():
            raise FileNotFoundError(f"Path does not exist: {root}")

        if root.is_file():
            if self._should_include_file(root):
                yield from self._read_file(root, root.parent)
            return

        for path in root.rglob("*"):
            # Skip excluded directories
            if path.is_dir():
                continue

            # Check if any parent directory is excluded
            should_skip = False
            for parent in path.relative_to(root).parents:
                if parent != Path(".") and self._should_exclude_dir(root / parent):
                    should_skip = True
                    break

            if should_skip:
                continue

            if not self._should_include_file(path):
                continue

            yield from self._read_file(path, root)

    def _read_file(self, file_path: Path, root: Path) -> Iterator[FileInfo]:
        """Read a single file and yield FileInfo."""
        try:
            size = file_path.stat().st_size

            if size > self.max_file_size:
                return

            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()

            yield FileInfo(
                path=file_path,
                relative_path=file_path.relative_to(root),
                size=size,
                content=content,
                lines=lines,
            )
        except (OSError, PermissionError):
            # Skip files we can't read
            pass


def get_code_snippet(
    lines: list[str],
    target_line: int,
    context_before: int = 3,
    context_after: int = 3,
) -> tuple[str, int]:
    """
    Extract a code snippet with context around a target line.

    Args:
        lines: List of code lines
        target_line: 1-indexed line number
        context_before: Number of lines before target
        context_after: Number of lines after target

    Returns:
        Tuple of (snippet, start_line_number)
    """
    if not lines:
        return "", 0

    # Convert to 0-indexed
    target_idx = target_line - 1
    start_idx = max(0, target_idx - context_before)
    end_idx = min(len(lines), target_idx + context_after + 1)

    snippet_lines = []
    for i in range(start_idx, end_idx):
        line_num = i + 1
        marker = ">>> " if i == target_idx else "    "
        snippet_lines.append(f"{marker}{line_num:4d} | {lines[i]}")

    return "\n".join(snippet_lines), start_idx + 1
