"""HTTP API and static frontend for the CloudyAI Model Hub.

Routes under ``/api`` are declared before the static mount at ``/``. This order matters on Vercel,
where the static files are served by the CDN and the API by the Python function.

Interactive API docs live at ``/api/docs`` and the OpenAPI document at ``/api/openapi.json``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .aibom import build_aibom
from .capacity import BYTES_PER_ELEMENT, DTYPE_LABELS, build_requirements_report
from .derisk import (
    DeriskError,
    prepare_local_clean_copy,
    prepare_remote_clean_copy,
    scan_huggingface_batch,
    scan_huggingface_model,
    scan_local_file,
)
from .derisk_report import derisk_report_filename, render_derisk_report_pdf
from .hf_client import HubError, ModelBundle, fetch_bundle, normalize_model_id, search_models
from .report import render_report_pdf, report_filename
from .settings import get_settings

log = logging.getLogger("cloudyai.api")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

#: Headers for HTML pages. API responses are JSON or PDF and are never rendered by a browser.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}

DeriskAction = Literal["keep", "strip", "replace"]

Dtype = Literal[
    "fp32",
    "fp16",
    "bf16",
    "int8",
    "int4",
    "gptq_4bit",
    "awq_4bit",
    "gguf_q8_0",
    "gguf_q4_k_m",
    "gguf_q2_k",
]

ModelQuery = Annotated[
    str,
    Query(
        max_length=200,
        description="Model id (org/name) or a huggingface.co model link.",
        examples=["Qwen/Qwen2.5-7B-Instruct"],
    ),
]

TAGS_METADATA = [
    {"name": "AIBOM", "description": "CycloneDX 1.6 ML-BOM (JSON) and PDF report for a Hugging Face model."},
    {"name": "Capacity", "description": "Memory, hardware-fit and complexity estimates for serving a model."},
    {
        "name": "DE-risk",
        "description": "Scan local GGUF files, Ollama Modelfiles and Hugging Face GGUF repositories for "
        "malicious chat templates, hidden padding/trailing data and template changes.",
    },
    {"name": "Discovery", "description": "Search Hugging Face models."},
    {"name": "Service", "description": "Health and reference data."},
]

app = FastAPI(
    title="CloudyAI Model Hub API",
    version=__version__,
    summary="Generate AI Bills of Materials (AIBOMs) and capacity estimates for Hugging Face models.",
    description=(
        "Read-only API. Each request fetches public metadata from the Hugging Face Hub, and nothing is "
        "stored. "
        "Responses are cached in memory per warm instance, for up to 10 minutes by default.\n\n"
        "Model ids look like `org/name`. Links such as `https://huggingface.co/org/name` are accepted too."
    ),
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
    openapi_tags=TAGS_METADATA,
    license_info={"name": "Apache-2.0", "identifier": "Apache-2.0"},
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "HEAD", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Response:
    """Add page security headers. Only non-API paths get them (see vercel.json for the CDN)."""
    response = await call_next(request)
    if not request.url.path.startswith("/api"):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
    return response


class HealthResponse(BaseModel):
    status: str
    version: str


class DtypeOption(BaseModel):
    id: str
    label: str
    bytes_per_element: float


class SearchHit(BaseModel):
    id: str
    author: str | None = None
    likes: int = 0
    downloads: int = 0
    pipeline_tag: str | None = None
    library_name: str | None = None
    tags: list[str] = []
    created_at: str | None = None


class SearchResponse(BaseModel):
    query: str
    results: list[SearchHit]


class AibomResponse(BaseModel):
    model_id: str
    aibom: dict[str, Any]
    completeness: dict[str, Any]


def _search_hit(item: dict[str, Any]) -> dict[str, Any]:
    model_id = item.get("id") or item.get("modelId") or ""
    return {
        "id": model_id,
        "author": model_id.split("/")[0] if "/" in model_id else None,
        "likes": int(item.get("likes") or 0),
        "downloads": int(item.get("downloads") or 0),
        "pipeline_tag": item.get("pipeline_tag"),
        "library_name": item.get("library_name"),
        "tags": [tag for tag in (item.get("tags") or []) if isinstance(tag, str)][:12],
        "created_at": item.get("createdAt"),
    }


async def _load_model(model: str, *, include_files: bool = True) -> tuple[str, ModelBundle]:
    """Validate the id, fetch the Hub data, and turn failures into HTTP errors."""
    try:
        model_id = normalize_model_id(model)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        bundle = await fetch_bundle(model_id, get_settings().hf_token, include_files=include_files)
    except HubError as exc:
        log.info("Hub lookup failed for %s (%s)", model_id, exc.__class__.__name__)
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return model_id, bundle


def _build(model_id: str, bundle: ModelBundle) -> tuple[dict[str, Any], dict[str, Any]]:
    return build_aibom(model_id, bundle.info, bundle.readme, bundle.effective_config, bundle.files)


@app.get("/api/health", response_model=HealthResponse, tags=["Service"], summary="Liveness check")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/api/dtypes", response_model=list[DtypeOption], tags=["Service"], summary="Weight precisions")
async def dtypes() -> list[dict[str, Any]]:
    return [
        {"id": key, "label": DTYPE_LABELS[key], "bytes_per_element": value}
        for key, value in BYTES_PER_ELEMENT.items()
    ]


@app.get("/api/models/search", response_model=SearchResponse, tags=["Discovery"], summary="Search models")
async def search(
    q: Annotated[str, Query(min_length=2, max_length=100, description="Text to search for.")],
    limit: Annotated[int, Query(ge=1, le=50, description="Maximum number of results (1 to 50).")] = 8,
) -> dict[str, Any]:
    query = q.strip()
    try:
        items = await search_models(query, limit, get_settings().hf_token)
    except HubError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"query": query, "results": [_search_hit(item) for item in items]}


@app.get(
    "/api/aibom/generate",
    response_model=AibomResponse,
    tags=["AIBOM"],
    summary="Generate an AIBOM (CycloneDX 1.6 JSON)",
)
async def generate_aibom(model: ModelQuery) -> dict[str, Any]:
    model_id, bundle = await _load_model(model)
    bom, completeness = _build(model_id, bundle)
    return {"model_id": model_id, "aibom": bom, "completeness": completeness}


@app.get(
    "/api/aibom/report.pdf",
    tags=["AIBOM"],
    summary="Download the AIBOM as a PDF report",
    response_class=Response,
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "PDF report. The CycloneDX JSON is attached as aibom.cdx.json.",
        }
    },
)
async def aibom_report(model: ModelQuery) -> Response:
    model_id, bundle = await _load_model(model)
    bom, completeness = _build(model_id, bundle)
    pdf = render_report_pdf(bom, completeness)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{report_filename(model_id)}"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/requirements", tags=["Capacity"], summary="Estimate memory, hardware fit and complexity")
async def requirements(
    model: ModelQuery,
    dtype: Annotated[Dtype, Query(description="Weight precision used for the estimate.")] = "fp16",
    context_length: Annotated[
        int, Query(ge=128, le=262144, description="Tokens of context per request.")
    ] = 4096,
    batch_size: Annotated[int, Query(ge=1, le=256, description="Concurrent sequences.")] = 1,
) -> dict[str, Any]:
    model_id, bundle = await _load_model(model, include_files=False)
    try:
        report = build_requirements_report(
            bundle.info,
            bundle.effective_config,
            dtype=dtype,
            context_length=context_length,
            batch_size=batch_size,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    alternatives: list[dict[str, Any]] = []
    family = str(bundle.effective_config.get("model_type") or "")
    if family:
        try:
            related = await search_models(family, 6, get_settings().hf_token)
        except HubError:
            related = []
        alternatives = [
            _search_hit(item) for item in related if item.get("id") and item.get("id") != model_id
        ][:5]

    return {"model_id": model_id, **report, "alternatives": alternatives}


# ---------------------------------------------------------------------------
# DE-risk
# ---------------------------------------------------------------------------


def _derisk_http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, FileNotFoundError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, HubError):
        log.info("Hub lookup failed during DE-risk scan (%s)", exc.__class__.__name__)
        return HTTPException(status_code=exc.status_code, detail=str(exc))
    if isinstance(exc, (DeriskError, ValueError)):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=500, detail="The DE-risk scan could not be completed.")


async def _derisk_scan_model(model: str, base_model: str | None) -> dict[str, Any]:
    try:
        return await scan_huggingface_model(
            model,
            base_model=base_model,
            token=get_settings().hf_token,
        )
    except Exception as exc:  # mapped to a clear HTTP status below
        raise _derisk_http_error(exc) from exc


@app.get(
    "/api/derisk/scan/local",
    tags=["DE-risk"],
    summary="Scan a local GGUF file or Ollama Modelfile",
)
async def derisk_scan_local(
    path: Annotated[
        str,
        Query(min_length=1, max_length=4096, description="Path to a local GGUF file or Ollama Modelfile."),
    ],
    base_model: Annotated[
        str | None,
        Query(
            max_length=200,
            description="Optional original/base model id for template comparison and replacement.",
        ),
    ] = None,
) -> dict[str, Any]:
    try:
        return await scan_local_file(path, base_model=base_model, token=get_settings().hf_token)
    except Exception as exc:
        raise _derisk_http_error(exc) from exc


@app.get(
    "/api/derisk/scan/hf",
    tags=["DE-risk"],
    summary="Scan a Hugging Face GGUF repository without downloading weights",
)
async def derisk_scan_hf(
    model: ModelQuery,
    base_model: Annotated[
        str | None,
        Query(max_length=200, description="Optional base model id override for the official template."),
    ] = None,
) -> dict[str, Any]:
    return await _derisk_scan_model(model, base_model)


@app.get(
    "/api/derisk/scan/batch",
    tags=["DE-risk"],
    summary="Scan several Hugging Face GGUF repositories",
)
async def derisk_scan_batch(
    models: Annotated[
        str,
        Query(
            min_length=1,
            max_length=5000,
            description="Comma or newline separated Hugging Face model ids (up to 25).",
        ),
    ],
    base_model: Annotated[
        str | None,
        Query(max_length=200, description="Optional base model id override for official templates."),
    ] = None,
) -> dict[str, Any]:
    try:
        return await scan_huggingface_batch(
            models,
            base_model=base_model,
            token=get_settings().hf_token,
        )
    except Exception as exc:
        raise _derisk_http_error(exc) from exc


@app.get(
    "/api/derisk/clean-copy",
    tags=["DE-risk"],
    summary="Download a clean GGUF copy with templates removed/replaced and padding/tail cleaned",
    response_class=Response,
    responses={200: {"content": {"application/octet-stream": {}}, "description": "Rebuilt GGUF file."}},
)
async def derisk_clean_copy(
    path: Annotated[str | None, Query(max_length=4096, description="Local GGUF path.")] = None,
    model: Annotated[str | None, Query(max_length=200, description="Hugging Face model id.")] = None,
    file: Annotated[
        str | None,
        Query(max_length=500, description="GGUF path inside the Hugging Face repository."),
    ] = None,
    template_action: Annotated[
        DeriskAction,
        Query(description="keep, strip all template keys, or replace with the trusted official template."),
    ] = "keep",
    template: Annotated[
        str | None,
        Query(
            max_length=500_000,
            description="Trusted replacement template text when template_action=replace.",
        ),
    ] = None,
    base_model: Annotated[
        str | None,
        Query(max_length=200, description="Base model id used for the replacement template or comparison."),
    ] = None,
) -> Response:
    if bool(path) == bool(model):
        raise HTTPException(
            status_code=400,
            detail="Provide either 'path' for a local GGUF file or 'model' with 'file' for Hugging Face.",
        )
    if model and not file:
        raise HTTPException(status_code=400, detail="Provide 'file', the GGUF path inside the repository.")
    try:
        if path:
            download = await prepare_local_clean_copy(
                path,
                action=template_action,
                template_text=template,
                base_model=base_model,
                token=get_settings().hf_token,
            )
        else:
            assert model is not None
            assert file is not None
            download = await prepare_remote_clean_copy(
                model,
                file,
                action=template_action,
                template_text=template,
                base_model=base_model,
                token=get_settings().hf_token,
            )
    except Exception as exc:
        raise _derisk_http_error(exc) from exc
    headers = {
        "Content-Disposition": f'attachment; filename="{download.filename}"',
        "Cache-Control": "no-store",
        "Content-Length": str(download.size),
        **download.headers,
    }
    return StreamingResponse(
        download.chunks,
        media_type="application/octet-stream",
        headers=headers,
    )


@app.get(
    "/api/derisk/report.pdf",
    tags=["DE-risk"],
    summary="Download a DE-risk scan or batch scan as a PDF report",
    response_class=Response,
    responses={
        200: {
            "content": {"application/pdf": {}},
            "description": "PDF report. The complete scan JSON is attached as derisk.json.",
        }
    },
)
async def derisk_report(
    model: Annotated[str | None, Query(max_length=200, description="Hugging Face model id.")] = None,
    path: Annotated[str | None, Query(max_length=4096, description="Local GGUF or Modelfile path.")] = None,
    models: Annotated[
        str | None,
        Query(max_length=5000, description="Comma or newline separated model ids for a batch report."),
    ] = None,
    base_model: Annotated[str | None, Query(max_length=200)] = None,
) -> Response:
    selected = sum(1 for item in (model, path, models) if item)
    if selected != 1:
        raise HTTPException(
            status_code=400,
            detail="Provide exactly one of 'model', 'path' or 'models'.",
        )
    token = get_settings().hf_token
    try:
        if path:
            data = await scan_local_file(path, base_model=base_model, token=token)
            target = Path(str(data.get("target") or "local-scan")).stem or "local-scan"
        elif models:
            data = await scan_huggingface_batch(models, base_model=base_model, token=token)
            target = f"{data.get('count', 0)}-models"
        else:
            assert model is not None
            data = await scan_huggingface_model(model, base_model=base_model, token=token)
            target = str(data.get("model_id") or "huggingface-scan")
    except Exception as exc:
        raise _derisk_http_error(exc) from exc
    pdf = render_derisk_report_pdf(data)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{derisk_report_filename(target)}"',
            "Cache-Control": "no-store",
        },
    )


if FRONTEND_DIR.is_dir():
    # Mounted last so that /api routes take precedence. cdn = true in pyproject.toml lets Vercel
    # serve these files from its CDN; locally, FastAPI serves them directly.
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
