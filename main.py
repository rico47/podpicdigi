#!/usr/bin/env python3
"""Bez argumentów otwiera okno programu, z argumentami działa w terminalu."""

import sys

if __name__ == "__main__":
    if len(sys.argv) > 1:
        from podpis import main
    else:
        from gui import main
    sys.exit(main())
