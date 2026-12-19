"""Entrypoint for NetGuard IDS."""

import sys
from netguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
