#!/usr/bin/env python3
"""Zero-dependency root launcher for the RigLock setup wizard."""

from __future__ import annotations

import sys

from riglock.wizard import main

if __name__ == "__main__":
    sys.exit(main())
