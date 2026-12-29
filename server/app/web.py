"""Serves the built management panel from the API process.

Used when the stack runs without the Nginx container (see run.py). The panel
is a single page application, so every path that is not a file falls back to
index.html and the client side router takes over.
"""

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

log = logging.getLogger("sentinel")


def mount_web(app: FastAPI, directory: str) -> bool:
    """Register the panel routes. Must be called after every API route is registered."""
    root = Path(directory).resolve()
    index = root / "index.html"
    if not index.is_file():
        log.warning("Web arayüzü bulunamadı, yalnızca API sunuluyor: %s", root)
        return False

    if (root / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=root / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def panel(path: str) -> FileResponse:
        if path == "api" or path.startswith("api/"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Bulunamadı")
        candidate = (root / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(root):
            return FileResponse(candidate)
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    log.info("Web arayüzü sunuluyor: %s", root)
    return True
