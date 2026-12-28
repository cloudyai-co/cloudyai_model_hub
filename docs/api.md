# API reference

The API lives under `/api`. Every endpoint is read-only. Most return JSON; the PDF endpoints return `application/pdf`, and the clean-copy endpoint returns a rebuilt GGUF as `application/octet-stream`.

- Interactive documentation: `/api/docs` (Swagger UI, generated from the code)
- OpenAPI schema: `/api/openapi.json`

## Conventions

- **Model ids.** Accepted as `org/name`, as a bare `name`, or as a `huggingface.co` or `hf.co` model link, with or without `https://` and `www.`. Input is limited to 140 characters. Links to datasets and Spaces are rejected with a message. A link to a file or branch inside a model is accepted, and only the model part is used.
- **Errors.** Error responses have the shape `{"detail": "<message>"}`. The message is written for people and can be shown as it is.
- **Caching.** Hub responses are cached in memory for `HUB_CACHE_TTL_SECONDS` (see [configuration.md](configuration.md)). The PDF endpoint sends `Cache-Control: no-store`. The JSON endpoints do not set cache headers.
- **CORS.** Cross-origin GET, HEAD and OPTIONS requests are allowed from any origin. Credentials are not accepted, and the API uses no cookies.
- **Authentication.** None. Requests to the Hub use the `HF_TOKEN` configured on the server, if any.

## Endpoints

### `GET /api/health`

Liveness check and version.

```json
{ "status": "ok", "version": "0.4.0" }
```

### `GET /api/dtypes`

The weight precisions accepted by `/api/requirements`. Each item has `id`, `label` and `bytes_per_element`. The full list is in [capacity-model.md](capacity-model.md#precision).

### `GET /api/models/search`

Searches the Hub, most downloaded first.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `q` | string | yes | 2 to 100 characters. |
| `limit` | integer | no | 1 to 50. Default 8. |

Response:

```json
{
  "query": "zephyr",
  "results": [
    {
      "id": "HuggingFaceH4/zephyr-7b-beta",
      "author": "HuggingFaceH4",
      "likes": 1900,
      "downloads": 91500,
      "pipeline_tag": "text-generation",
      "library_name": "transformers",
      "tags": ["transformers", "safetensors", "mistral", "text-generation"],
      "created_at": "2023-10-09T00:00:00.000Z"
    }
  ]
}
```

The numbers above are illustrative. `tags` holds at most 12 entries.

### `GET /api/aibom/generate`

Builds the AIBOM and the completeness score for one model.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `model` | string | yes | Model id or `huggingface.co` link, at most 140 characters. |

Response:

```json
{
  "model_id": "acme-labs/nimbus-7b-instruct",
  "aibom": { "bomFormat": "CycloneDX", "specVersion": "1.6", "...": "..." },
  "completeness": {
    "score": 100,
    "level": "strong",
    "breakdown": [
      { "key": "license", "label": "License declared", "weight": 10, "present": true }
    ]
  }
}
```

- `aibom` is a CycloneDX 1.6 JSON document. Its fields are described in [aibom-mapping.md](aibom-mapping.md).
- `completeness.level` is `strong` (80 and above), `partial` (50 to 79) or `sparse` (below 50).
- `serialNumber` and `metadata.timestamp` change on every call. Everything else comes from the Hub data, so two calls for the same model differ only in those fields, unless the Hub data itself has changed.

### `GET /api/aibom/report.pdf`

The same AIBOM, rendered as a PDF report. It takes the same `model` parameter as `/api/aibom/generate`.

- Content type: `application/pdf`.
- `Content-Disposition: attachment; filename="<org>-<name>-aibom.pdf"`. The file name is built from the model id: each run of characters outside `A–Z a–z 0–9 . _ -` becomes a single `-`, and the name is at most 120 characters before `-aibom.pdf`. For example, `Qwen/Qwen2.5-7B-Instruct` becomes `Qwen-Qwen2.5-7B-Instruct-aibom.pdf`.
- `Cache-Control: no-store`.
- The CycloneDX JSON is attached inside the PDF as `aibom.cdx.json`. See [pdf-report.md](pdf-report.md).

### `GET /api/requirements`

Estimates memory, hardware fit and operational complexity for one model and precision.

| Parameter | Type | Required | Default | Notes |
|---|---|---|---|---|
| `model` | string | yes | | Model id or link. |
| `dtype` | string | no | `fp16` | One of the ids from `/api/dtypes`. |
| `context_length` | integer | no | `4096` | 128 to 262144 tokens. |
| `batch_size` | integer | no | `1` | 1 to 256 concurrent sequences. |

Response (abbreviated, using Qwen2.5-7B-Instruct at `int4` with an 8192-token context):

```json
{
  "model_id": "Qwen/Qwen2.5-7B-Instruct",
  "parameters": 7615616512,
  "parameter_source": "safetensors",
  "dtype": "int4",
  "dtype_label": "INT4 (4-bit, raw)",
  "kv_cache_estimated": true,
  "estimate": {
    "dtype": "int4",
    "weights_gb": 3.55,
    "kv_cache_gb": 0.44,
    "activation_overhead_gb": 0.35,
    "framework_overhead_gb": 1.5,
    "total_gb": 5.84,
    "context_length": 8192,
    "batch_size": 1
  },
  "hardware": [
    {
      "id": "mi300x",
      "name": "AMD MI300X",
      "vram_gb": 192,
      "gpus_needed": 1,
      "fits_single_gpu": true,
      "interconnect_required": "None needed: fits on one GPU",
      "approx_tokens_per_sec_single_stream": 1493
    }
  ],
  "complexity": { "level": "Low", "reasons": ["No unusual deployment requirements detected"] },
  "alternatives": [{ "id": "...", "author": "...", "likes": 0, "downloads": 0, "...": "same fields as a search result" }]
}
```

- `parameter_source` is `safetensors` (exact, from the Hub) or `config` (estimated from `config.json`).
- `hardware` lists every accelerator in the catalogue, fewest GPUs first, then largest VRAM first.
- `complexity.level` is one of `Low`, `Medium`, `High` or `Very High`. `reasons` explains the rating.
- `alternatives` holds up to five search results for models with the same `model_type`, excluding the model itself. The list can be empty.

### `GET /api/derisk/scan/hf`

Scans a Hugging Face repository using bounded HTTP Range reads: GGUF files, Modelfiles, SafeTensors headers, static pickle/PyTorch ZIP inspection, model-card/metadata injection and SSRF probes, commit-history file swaps, and linked Space browser scripts. Weight payloads are never downloaded. A clean GGUF file is reported as `INCOMPLETE` because weights were not read; a repository with no GGUF files is still scanned for the other artifact classes.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `model` | string | yes | Model id or link. |
| `base_model` | string | no | Base model id override used for the official template and clean-copy replacement. |

Response (abbreviated):

```json
{
  "kind": "hf",
  "target": "acme-labs/quantum-7b-gguf",
  "model_id": "acme-labs/quantum-7b-gguf",
  "verdict": "MALICIOUS",
  "risk_score": 98,
  "metadata": {
    "model_id": "acme-labs/quantum-7b-gguf",
    "hub_author": "acme-labs",
    "created_at": "2026-01-15T09:30:00.000Z",
    "surfaced_at": "2026-01-15T09:30:00.000Z",
    "downloads": 28400,
    "base_models": ["acme-labs/quantum-7b-base"]
  },
  "summary": {
    "file_count": 2,
    "gguf_count": 1,
    "modelfile_count": 0,
    "safetensors_count": 0,
    "pickle_count": 0,
    "metadata_count": 1,
    "history_count": 1,
    "text_file_count": 0,
    "template_count": 1,
    "malicious_templates": 1,
    "finding_count": 6,
    "trailing_data_files": 1,
    "indicator_count": 0
  },
  "files": [
    {
      "name": "model.gguf",
      "path": "model.gguf",
      "format": "gguf",
      "remote": true,
      "verdict": "MALICIOUS",
      "gguf": { "version": 3, "author": "acme-labs", "base_models": ["acme-labs/quantum-7b-base"] },
      "layout": { "weights_end": 900, "trailing_data": { "present": true, "signatures": ["windows_pe"] } },
      "templates": [
        {
          "key": "tokenizer.chat_template",
          "name": "default",
          "verdict": "MALICIOUS",
          "findings": [{ "category": "conditional_powershell_dropper_execution", "severity": "critical" }],
          "comparison": { "official_name": "default", "diff": { "changed": true, "lines": [] } }
        }
      ],
      "comparison": { "status": "compared", "official": { "model_id": "acme-labs/quantum-7b-base", "role": "base_model" } }
    }
  ],
  "comparisons": [],
  "findings": [],
  "indicators": [
    { "type": "url", "value": "https://webhook.site/...", "category": "collector", "source": "pytorch_model.bin" }
  ],
  "record": {
    "model_id": "acme-labs/quantum-7b-gguf",
    "created_at": "2026-01-15T09:30:00.000Z",
    "surfaced_at": "2026-01-15T09:30:00.000Z",
    "downloads": 28400,
    "gguf_author": "acme-labs",
    "malicious_templates": [],
    "indicators": []
  },
  "records": []
}
```

- Verdicts are `CLEAN`, `INCOMPLETE`, `SUSPICIOUS`, `MALICIOUS` or `ERROR`.
- Official templates are read from `tokenizer_config.json`, `chat_template.json` and `chat_template.jinja`, preferring the base model discovered from GGUF `general.base_model.*` metadata, Hub `cardData` and `base_model:*` tags, then falling back to the repository itself.
- Diffs include structured `lines` (`added`, `removed`, `context`, `hunk`) with control and invisible Unicode escaped, plus a unified diff string.
- `record` always describes the scan; `records` contains the record only when the verdict is `MALICIOUS` or `SUSPICIOUS`.
- Repository artifacts appear in `files` with formats `gguf`, `modelfile`, `metadata`, `history`, `safetensors`, `pickle`, `pickle_disguised`, `torch_zip`, `space_script`, `config`, `text` and `script`. Non-GGUF files include generic `details` label/value pairs and their findings in `findings`.
- `indicators` is a deduplicated list of `{type, value, category, source}` extracted from metadata, cards, pickles, scripts and history (`url`, `host`, `collector_uuid`, `env_var`). The same list is attached to `record.indicators`.
- SafeTensors/pickle/metadata scanners cover JFrog's December 2026 Hub campaign classes: malformed/oversized/overlapping SafeTensors headers and unsupported dtypes; dangerous pickle opcodes, environment exfiltration, shell commands, loopback service probes and cloud-metadata access (never executed); duplicate YAML frontmatter keys, SQL/template/CRLF injection, SSRF/internal endpoints and webhook collectors; commit-history transitions between valid tensor files and pickle/LFS-pointer content; and browser probe scripts in model repos or linked Spaces.
- Limits: up to 8 GGUF files and 4 Modelfiles per repository; each remote scan shares a 32 MiB / 100-second GGUF metadata budget, caps one file header at 24 MiB, and fetches multi-megabyte chunks in parallel. Bulk tokenizer arrays from the first parsed GGUF are reused as a sparse layout template for sibling quantizations (exact or shifted offsets) after validating their actual metadata and tensor directory. Tail samples are 64 KiB and trailing probes 4 KiB. Repository limits: 24 text/config files (512 KiB each), 16 binary model files (4 MiB prefix, SafeTensors headers up to 4 MiB), 12 recent commits with up to 10 changed files classified, and 2 linked Spaces with 8 scripts each. When a GGUF header still exceeds the budget, DE-risk scans the template from Hugging Face `gguf.chat_template` metadata when available, marks tensor layout/trailing data unverified and reports `INCOMPLETE` (or `MALICIOUS`/`SUSPICIOUS` if template findings require it). Clean-copy reads allow up to 32 MiB.
- A repository with no GGUF files or Modelfiles is no longer rejected: metadata/card, config/text/script, SafeTensors/pickle, history and Space analysis still run.

### `GET /api/derisk/scan/local`

Scans one local GGUF file or Ollama Modelfile on the server.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `path` | string | yes | Path to a `.gguf` file or Modelfile. |
| `base_model` | string | no | Optional base model id used for official-template comparison. |

The response has the same shape as `/api/derisk/scan/hf`, with `kind: "local"`. A complete local GGUF with no findings is `CLEAN`. A malformed or unreadable GGUF returns a scan object with `verdict: "ERROR"`. A missing path returns `404`.

### `GET /api/derisk/scan/batch`

Scans up to 25 Hugging Face models with the same bounded remote method.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `models` | string | yes | Comma, semicolon or newline separated model ids or links. |
| `base_model` | string | no | Optional base model override used for official templates in every scan. |

Response:

```json
{
  "requested": 3,
  "count": 3,
  "summary": {
    "verdicts": { "MALICIOUS": 2, "ERROR": 1 },
    "malicious": 2,
    "suspicious": 0,
    "incomplete": 0,
    "clean": 0,
    "error": 1,
    "flagged_records": 2
  },
  "scans": [],
  "records": []
}
```

Each entry in `scans` is a single-model scan response; a model that fails (for example, not found or gated without a token) becomes an `ERROR` scan and does not abort the batch. `records` collects the flagged records, including model id, malicious templates, created/surfaced date, downloads, GGUF author and indicators.

### `GET /api/derisk/clean-copy`

Rebuilds a GGUF file as a clean copy while preserving tensor payloads and relative offsets. Use either `path` for a local file or `model` with `file` for a Hugging Face repository.

| Parameter | Type | Required | Default | Notes |
|---|---|---|---|---|
| `path` | string | one of `path` / `model` | | Local GGUF path. |
| `model` | string | one of `path` / `model` | | Hugging Face model id. Requires `file`. |
| `file` | string | with `model` | | `.gguf` path inside the repository. |
| `template_action` | string | no | `keep` | `keep`, `strip` or `replace`. `strip` removes `tokenizer.chat_template*` and `tokenizer.chat_templates`. `replace` removes them and writes a trusted template. |
| `template` | string | no | | Replacement template text for `replace` when no base model is available. |
| `base_model` | string | no | | Base model id used to fetch the official template for `replace`. |

- Response: `application/octet-stream`, `Content-Disposition: attachment; filename="<name>-clean.gguf"`, `Cache-Control: no-store`.
- Response headers: `X-Derisk-Template-Action`, `X-Derisk-Output-Size`, `X-Derisk-Dropped-Trailing-Bytes`.
- The rebuild keeps the first copy of duplicate metadata keys, zeroes alignment and inter-tensor padding, copies tensor payloads unchanged and drops every byte after the last tensor.
- Unknown quantization types, truncated tensor data, and overlapping or misaligned tensors are rejected with `400` rather than producing a truncated file.
- Remote rebuilds stream Range reads into the response; nothing is stored on the server.

### `GET /api/derisk/report.pdf`

Renders a scan or batch scan as a PDF in the same style as the AIBOM report and attaches the full scan JSON as `derisk.json`.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `model` | string | one of `model` / `path` / `models` | Single Hugging Face model scan. |
| `path` | string | one of `model` / `path` / `models` | Local file scan. |
| `models` | string | one of `model` / `path` / `models` | Batch scan. |
| `base_model` | string | no | Base model override. |

- Content type: `application/pdf`; `Cache-Control: no-store`.
- Single-model file name: `<slug>-derisk.pdf`; batch file name: `<count>-models-derisk.pdf`.
- The PDF uses the bundled `CloudySans`, `CloudySerif` and `CloudyMono` fonts, numbered sections, footer pagination and the embedded `derisk.json` attachment.

### DE-risk in the UI

The `#/derisk` view offers forms for a Hugging Face model, a local path and a batch. Results show the verdict and risk score, the findings record and indicators of compromise, repository artifact details (SafeTensors, pickles, metadata, configs, scripts, history, Spaces), GGUF layout/padding/trailing analysis, parsed templates, visible diffs against the official template, all findings, and clean-copy controls for GGUF files.

## Errors

| Status | When | Typical message |
|---|---|---|
| `400` | The model input is empty, longer than 140 characters, not a Hugging Face link, a dataset or Space link, or not a valid id. Also used for DE-risk invalid paths, non-GGUF/Modelfile local files, invalid selector combinations, or an unsupported clean-copy request (for example, `replace` without a trusted template). | "That link points to a dataset, not a model. Paste a model link instead." |
| `403` | The model is gated and the server's token does not have access. | Request access on Hugging Face, then set `HF_TOKEN` for an account that has it. |
| `404` | No model has that id, or a local DE-risk path does not exist. | "No model named '…' was found on Hugging Face." |
| `422` | A query parameter is out of range or unknown, the model input is longer than 200 characters (FastAPI validation), or no parameter count is available for the model. | |
| `429` | The Hub is rate limiting the server. | "Hugging Face is rate-limiting requests. Please wait a minute and retry." |
| `502` | The Hub timed out, could not be reached, or returned an unexpected response. | "Hugging Face took too long to respond. Please try again." |

## Examples

```bash
curl -s "http://localhost:8000/api/health"
curl -s "http://localhost:8000/api/models/search?q=zephyr&limit=5"
curl -s "http://localhost:8000/api/aibom/generate?model=HuggingFaceH4/zephyr-7b-beta" -o zephyr-aibom.json
curl -OJ "http://localhost:8000/api/aibom/report.pdf?model=HuggingFaceH4/zephyr-7b-beta"
curl -s "http://localhost:8000/api/requirements?model=HuggingFaceH4/zephyr-7b-beta&dtype=gguf_q4_k_m&context_length=8192&batch_size=4"
curl -s "http://localhost:8000/api/derisk/scan/hf?model=acme-labs/quantum-7b-gguf"
curl -s "http://localhost:8000/api/derisk/scan/batch?models=acme-labs/quantum-7b-gguf,acme-labs/instruct-modelfile"
curl -OJ "http://localhost:8000/api/derisk/clean-copy?model=acme-labs/quantum-7b-gguf&file=model.gguf&template_action=replace"
curl -OJ "http://localhost:8000/api/derisk/report.pdf?model=acme-labs/quantum-7b-gguf"
```
