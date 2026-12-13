"""Root ASGI / Vercel entrypoint exporting the FastAPI studio application."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from hwqa.web.server import create_app

app = create_app()
