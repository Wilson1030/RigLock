"""Shared stdio configuration for RigLock CLI entrypoints."""

from __future__ import annotations

import sys


def configure_utf8_stdio() -> None:
    """Force UTF-8 with lossy replacement on stdin/stdout/stderr when supported."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
