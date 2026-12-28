"""A stand-in for the Hugging Face Hub, backed by the JSON and Markdown files in ``tests/fixtures``.

It implements the subset of the public API that the app uses:

* ``GET /api/models/{id}``                 model metadata (404 for unknown ids)
* ``GET /api/models/{id}/tree/main``       file tree (404 when the fixture has none)
* ``GET /api/models``                      search by substring, most downloaded first
* ``GET /{org}/{name}/raw/main/{path}``    repository text files (404 when absent)
* ``GET /{org}/{name}/resolve/main/{path}`` repository files with HTTP Range support

Tests use it in-process through ``httpx.ASGITransport``. ``scripts/mock_hub.py`` serves the same
app over HTTP so the frontend can be developed offline.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def load_fixture_models(fixtures_dir: Path = FIXTURES_DIR) -> dict[str, dict[str, Any]]:
    """Map each model id to its fixture directory, using the ``id`` field of ``info.json``."""
    models: dict[str, dict[str, Any]] = {}
    for info_path in sorted(fixtures_dir.glob("*/info.json")):
        info = json.loads(info_path.read_text(encoding="utf-8"))
        models[info["id"]] = {"dir": info_path.parent, "info": info}
    return models


def _summary(info: dict[str, Any]) -> dict[str, Any]:
    """Shape of an item in ``GET /api/models`` (search results omit most card fields)."""
    return {
        "_id": info.get("_id", info["id"]),
        "id": info["id"],
        "modelId": info["id"],
        "likes": info.get("likes", 0),
        "downloads": info.get("downloads", 0),
        "private": False,
        "tags": info.get("tags", []),
        "pipeline_tag": info.get("pipeline_tag"),
        "library_name": info.get("library_name"),
        "createdAt": info.get("createdAt"),
    }


def create_fake_hub(
    fixtures_dir: Path = FIXTURES_DIR,
    *,
    info_status: dict[str, int] | None = None,
    raw_status: dict[str, int] | None = None,
) -> FastAPI:
    """Build the fake Hub app.

    Args:
        fixtures_dir: directory containing one sub-directory per model.
        info_status: model id -> HTTP status to return from the model-info endpoint (fault injection).
        raw_status: ``"org/name/path"`` -> HTTP status to return from raw file requests (fault injection).
    """
    models = load_fixture_models(fixtures_dir)
    info_status = info_status or {}
    raw_status = raw_status or {}
    app = FastAPI(title="fake-hub", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/api/models/{org}/{name}/tree/{revision}")
    def tree(org: str, name: str, revision: str) -> Any:
        model_id = f"{org}/{name}"
        entry = models.get(model_id)
        if entry is None:
            return JSONResponse({"error": "Not Found"}, status_code=404)
        if revision == "main":
            tree_path = entry["dir"] / "tree.json"
            if not tree_path.exists():
                return JSONResponse({"error": "Not Found"}, status_code=404)
            return JSONResponse(json.loads(tree_path.read_text(encoding="utf-8")))
        revision_map = entry["dir"] / "revision_trees.json"
        if not revision_map.exists():
            return JSONResponse({"error": "Not Found"}, status_code=404)
        mapping = json.loads(revision_map.read_text(encoding="utf-8"))
        if revision not in mapping:
            return JSONResponse({"error": "Not Found"}, status_code=404)
        return JSONResponse(mapping[revision])

    @app.get("/api/models/{org}/{name}/commits/{revision}")
    def commits(org: str, name: str, revision: str, limit: int = Query(20)) -> Any:
        model_id = f"{org}/{name}"
        entry = models.get(model_id)
        commits_path = entry["dir"] / "commits.json" if entry else None
        if not commits_path or not commits_path.exists():
            return JSONResponse({"error": "Not Found"}, status_code=404)
        items = json.loads(commits_path.read_text(encoding="utf-8"))
        return JSONResponse(items[: max(1, min(limit, 100))])

    @app.get("/api/spaces/{org}/{name}/tree/main")
    def space_tree(org: str, name: str) -> Any:
        model_id = f"{org}/{name}"
        entry = models.get(model_id)
        tree_path = entry["dir"] / "tree.json" if entry else None
        if not tree_path or not tree_path.exists():
            return JSONResponse({"error": "Not Found"}, status_code=404)
        return JSONResponse(json.loads(tree_path.read_text(encoding="utf-8")))

    @app.get("/api/models/{org}/{name}")
    def model_info(org: str, name: str) -> Any:
        model_id = f"{org}/{name}"
        if model_id in info_status:
            return JSONResponse({"error": "injected"}, status_code=info_status[model_id])
        entry = models.get(model_id)
        if entry is None:
            return JSONResponse({"error": "Repository not found"}, status_code=404)
        return JSONResponse(entry["info"])

    @app.get("/api/models")
    def search(
        search: str = Query(""),
        limit: int = Query(20, ge=1, le=100),
        sort: str = Query("downloads"),
        direction: int = Query(-1),
    ) -> Any:
        needle = search.lower()
        matches = [
            _summary(entry["info"])
            for entry in models.values()
            if not needle or needle in entry["info"]["id"].lower()
        ]
        matches.sort(key=lambda item: item.get("downloads", 0), reverse=direction < 0)
        return JSONResponse(matches[:limit])

    def _model_file(entry: dict[str, Any], path: str) -> Path | None:
        directory = entry["dir"].resolve()
        candidate = (directory / path).resolve()
        try:
            candidate.relative_to(directory)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None

    @app.get("/{org}/{name}/raw/main/{path:path}")
    def raw(org: str, name: str, path: str) -> Any:
        model_id = f"{org}/{name}"
        key = f"{model_id}/{path}"
        if key in raw_status:
            return PlainTextResponse("injected", status_code=raw_status[key])
        entry = models.get(model_id)
        if entry is None:
            return PlainTextResponse("Not Found", status_code=404)
        file_path = _model_file(entry, path)
        if file_path is None:
            return PlainTextResponse("Not Found", status_code=404)
        try:
            return PlainTextResponse(file_path.read_text(encoding="utf-8"))
        except UnicodeDecodeError:
            return Response(content=file_path.read_bytes(), media_type="application/octet-stream")

    @app.get("/spaces/{org}/{name}/resolve/{revision}/{path:path}")
    def space_resolve(org: str, name: str, revision: str, path: str, request: Request) -> Any:
        return _serve_resolve(f"{org}/{name}", revision, path, request)

    @app.get("/{org}/{name}/resolve/{revision}/{path:path}")
    def resolve(org: str, name: str, revision: str, path: str, request: Request) -> Any:
        return _serve_resolve(f"{org}/{name}", revision, path, request)

    def _serve_resolve(model_id: str, revision: str, path: str, request: Request) -> Any:
        entry = models.get(model_id)
        if entry is None:
            return Response(status_code=404)
        if revision == "main":
            file_path = _model_file(entry, path)
        else:
            candidate = entry["dir"] / "revisions" / revision / path
            directory = (entry["dir"] / "revisions" / revision).resolve()
            resolved = candidate.resolve()
            try:
                resolved.relative_to(directory)
                file_path = resolved if resolved.is_file() else None
            except ValueError:
                file_path = None
        if file_path is None:
            return Response(status_code=404)
        data = file_path.read_bytes()
        total = len(data)
        header = request.headers.get("range", "")
        match = re.match(r"^bytes=(\d+)-(\d*)$", header.strip())
        if match:
            start = int(match.group(1))
            end = int(match.group(2)) if match.group(2) else total - 1
            if start >= total:
                return Response(
                    status_code=416,
                    headers={"Content-Range": f"bytes */{total}", "Accept-Ranges": "bytes"},
                )
            end = min(end, total - 1)
            chunk = data[start : end + 1]
            return Response(
                content=chunk,
                status_code=206,
                media_type="application/octet-stream",
                headers={
                    "Content-Range": f"bytes {start}-{end}/{total}",
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(len(chunk)),
                },
            )
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Accept-Ranges": "bytes"},
        )

    return app
