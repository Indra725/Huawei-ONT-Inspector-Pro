"""PyInstaller entry point for Huawei ONT Inspector Pro.

app/main.py uses package-relative imports (`from . import ...`), so it cannot be
the PyInstaller entry script directly: a script run as __main__ has no parent
package and the relative imports fail at startup.

This launcher exists only to fix that. It adds no logic of its own.
"""

from __future__ import annotations

import sys


def main() -> int:
    from app.main import main as app_main

    return app_main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
