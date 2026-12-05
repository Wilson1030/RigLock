#!/usr/bin/env python3
"""Zero-dependency root launcher for the RigLock setup wizard."""

from __future__ import annotations

import os
import sys

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from riglock.wizard import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
