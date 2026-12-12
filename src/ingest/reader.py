"""Streaming reader for raw IoT-23 Zeek conn.log.labeled files (Phase 2)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Tuple


def discover_log_files(root_dir: Path) -> list[Path]:
    """Find all raw *.log.labeled files under root_dir in deterministic sorted order."""
    if not root_dir.exists():
        raise FileNotFoundError(f"Raw data directory does not exist: {root_dir}")
    files = sorted(
        p for p in root_dir.rglob("*") if p.is_file() and p.name.endswith(".log.labeled")
    )
    return files


def extract_scenario_id(file_path: Path) -> str:
    """Extract canonical IoT-23 scenario ID from filename or parent directories."""
    name = file_path.name
    if "__" in name:
        prefix = name.split("__", 1)[0]
        if prefix.startswith("CTU-"):
            return prefix
    for part in reversed(file_path.parts):
        if part.startswith("CTU-"):
            return part
    return file_path.stem.replace(".log", "")


def stream_log_lines(file_path: Path) -> Iterator[Tuple[int, str]]:
    """Yield (1-based line_number, stripped_line) skipping Zeek '#' headers & blank lines."""
    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_number, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            yield line_number, line


def stream_log_chunks(
    file_path: Path, chunk_size: int = 100_000
) -> Iterator[list[Tuple[int, str]]]:
    """Yield chunks of (line_number, raw_line) so RAM stays flat for 20 GB+ files."""
    chunk: list[Tuple[int, str]] = []
    for item in stream_log_lines(file_path):
        chunk.append(item)
        if len(chunk) >= chunk_size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk
