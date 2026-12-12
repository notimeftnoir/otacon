"""Shared safe file output for CLI commands."""

from __future__ import annotations

from pathlib import Path

from ..utils.validate import safe_cli_path


def write_text_output(path: Path, content: str) -> Path | None:
    """Writes UTF-8 output to a safe operator-selected path, returning its resolved path."""
    resolved = safe_cli_path(str(path))
    if resolved is None:
        return None
    destination = Path(resolved)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")
    return destination


__all__ = ["write_text_output"]
