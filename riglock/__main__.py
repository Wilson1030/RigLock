"""Module entrypoint for ``python -m riglock``."""

from __future__ import annotations

import sys

from riglock.cli import main

if __name__ == "__main__":
    sys.exit(main())
