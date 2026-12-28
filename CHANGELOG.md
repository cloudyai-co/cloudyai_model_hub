# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-28

### Added

- **JFrog-blog-level repository supply-chain analysis** for Hugging Face models. DE-risk now scans more than GGUF files and Modelfiles: any model repository is checked for malicious pickles (including payloads disguised as `.safetensors` files and PyTorch ZIP members), malformed SafeTensors headers (oversized headers, bad/unsupported dtypes, invalid/overlapping/out-of-range offsets, shape/byte mismatches, nested metadata, padding abuse, empty bodies, PNG/malformed JSON/plain text), model-card YAML frontmatter duplicate keys (`base_model`, `license`, `evil/base-model`), SQL/template/CRLF injection in metadata, SSRF and cloud-metadata probes (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, loopback service ports 3000/6379/8500/9090/4646/8188, `sslip.io`/hex-IP hostnames), webhook/exfiltration collectors and environment-variable collection, commit-history file swaps / TOCTOU patterns (valid SafeTensors ? pickle/LFS pointer transitions, suspicious `pre-valid`/`swap-pkl` commit messages), and linked Hugging Face Space browser reconnaissance scripts (`fetch`/iframe probes to metadata/internal endpoints and collector UUIDs).
- **Indicators of compromise** extracted and deduplicated across repository content: URLs, collector UUIDs, metadata/loopback hosts, environment-variable names, suspicious files, and history transitions. They appear in JSON, the UI, and PDF reports.
- **Repository artifact file results** with generic detail tables and PDF/UI rendering for `metadata`, `history`, `safetensors`, `pickle`, `torch_zip`, `space_script`, `config` and `text` artifacts.
- **Bounded commit-history analysis** through Hub commit and tree endpoints, including revision-aware Range reads for blob classification.
- **Bounded linked-Space scanning** for public HTML/JavaScript reconnaissance pages.
- **Synthetic repository and history tests** in `test_repo_scan.py` and `test_supply_chain.py`, covering blog techniques end to end.

### Fixed

- **DE-risk no longer reports "GGUF header not parsed" for huge GGUF repositories.** Real GGUF headers can exceed 14 MB because of tokenizer vocabularies/merges (for example `ISTA-DASLab/Muse-Glimmer-1.5-30B-GSQ-RCO-GGUF` has ~13.9 MB headers across seven files). Remote scans now parse the first file with a larger bounded budget (24 MiB header cap, 32 MiB / 100 s per-scan budget), fetch large header chunks in parallel, reuse the bulk tokenizer arrays as a sparse layout template for sibling quantizations (both same-offset and shifted-offset layouts), and add an extra final budget of 100 s with a 180 s client timeout. All seven Muse-Glimmer files now parse their actual metadata, templates, tensor directories and weight end; trailing/padding analysis runs for every file.
- SafeTensors/pickle/metadata analysis is stateless and bounded; pickles are inspected with `pickletools`/string analysis and never executed.

## [0.3.1] - 2026-12-27

### Fixed

- **DE-risk remote scans no longer hit the client timeout on large GGUF repositories.** Real repositories can have 40+ GGUF files whose tokenizer vocabularies make each header 10 MB or more (`unsloth/Qwen4-35B-A3B-GGUF` has ~11 MB headers per file); scanning 8 such headers sequentially took minutes. Remote scans now share an 8 MiB / 20-second metadata byte/time budget, cap one file header at 6 MiB, fetch remaining files concurrently with the leftover budget, and fall back to the Hub's `gguf.chat_template` metadata when a header exceeds the budget (marking layout/trailing data unverified and `INCOMPLETE` unless template findings raise the verdict). The official tokenizer template lookups now fetch the three possible files in parallel. The frontend request timeout was raised from 60 to 120 seconds as a safety margin.
- Fixed the DE-risk layout display and PDF section for files whose header was skipped, and added tests for byte-budget fallback with clean and malicious Hub templates.

## [0.3.0] - 2026-12-24

### Added

- **DE-risk scan** for local GGUF files, Ollama Modelfiles and Hugging Face GGUF repositories at `GET /api/derisk/scan/local`, `GET /api/derisk/scan/hf` and `GET /api/derisk/scan/batch`.
- **GGUF container parser** (`backend/gguf.py`) for GGUF v2/v3: header, metadata entries, duplicate keys, tensor directory, quantization-aware tensor sizes, alignment padding, tensor gaps and the exact position where weights end.
- **Jinja-like chat template scanner** (`backend/template_scan.py`) with an AST, constant folding, split-command joining, hidden Unicode and encoded-blob detection, forced tool call detection, conditional logic bombs, date-triggered text, and rule families including `self_extracting_file_io`, `powershell_dropper_execution`, `agentic_tool_hijack`, `covert_script_poisoning`, `forced_tool_call`, `download_and_execute` and `conditional_logic_bomb`.
- **Ollama Modelfile scanner** (`backend/modelfile.py`) for `TEMPLATE`, `SYSTEM` and `MESSAGE` blocks, with line/location reporting.
- **Padding and trailing-data analysis** for local and remote GGUF files, including non-zero bytes, SHA-256, safe previews and executable/archive/script signatures.
- **Official-template comparison** against the original/base model's `tokenizer_config.json`, `chat_template.json` and `chat_template.jinja`, with structured line diffs that make hidden Unicode and line-ending changes visible.
- **Bounded remote scanning** through HTTP Range requests for GGUF metadata, alignment padding, end-of-file samples and trailing data. Remote scans never download weights and report `INCOMPLETE` rather than `CLEAN` when no finding is present.
- **Findings record** with malicious model ids, malicious templates, model created/surfaced dates, downloads, Hub author and GGUF author.
- **Clean-copy rebuild** at `GET /api/derisk/clean-copy` for local and remote GGUF files: keeps, strips or replaces templates; removes duplicate metadata keys; zeroes alignment and inter-tensor padding; drops trailing data; preserves tensor bytes and relative offsets.
- **DE-risk PDF report** at `GET /api/derisk/report.pdf` for single scans and batch scans, in the existing reportlab style, with the full scan JSON attached as `derisk.json`.
- **DE-risk frontend view** (`#/derisk`) with Hugging Face, local-file and batch forms, visible template diffs, findings tables and clean-copy downloads.
- **Synthetic DE-risk fixtures** (`quantum-7b-gguf`, `quantum-7b-base`, `instruct-modelfile`) and tests for GGUF parsing, layout/padding, template AST rules, Modelfile scanning, diffs, clean copies, remote scans, PDFs and the REST API.
- **GGUF Radar attribution**: concepts and rule families are borrowed from [GGUF Radar](https://github.com/Root0ne/gguf-radar) (MIT; rules and assets CC BY 4.0). Parsing, diffing and sanitization are implemented in this repository, with no extra runtime dependency.

## [0.2.0] - 2026-10-09

### Added

- **PDF report** for any AIBOM at `GET /api/aibom/report.pdf`. The report has a cover, eight numbered sections, a file digest table, the completeness checklist and verification notes. The CycloneDX JSON is attached inside the PDF as `aibom.cdx.json`.
- **Vercel deployment** on the Python (FastAPI) runtime, with static assets served from the CDN, function limits in `vercel.json` and a Content-Security-Policy for the frontend.
- **In-memory cache** for Hub responses, configured with `HUB_CACHE_TTL_SECONDS` and `HUB_CACHE_MAX_ENTRIES`. Cache keys hash the access token, so the token itself is never stored in them.
- **Model id parsing** that accepts `org/name`, bare names, and `huggingface.co` links with or without a scheme. Dataset and Space links are rejected with a clear message.
- **Completeness score** with twelve weighted checks, strong, partial and sparse ratings, and a visual ruler.
- **Hardware catalog** of twelve accelerators, a single-stream throughput ceiling and an explainable operational-complexity rating with reasons.
- **Interactive API documentation** at `/api/docs`, with the OpenAPI schema at `/api/openapi.json`.
- **Offline development**: a fixture-backed fake Hub (`backend/tests/fake_hub.py`), `scripts/mock_hub.py`, and `./run.sh --offline`.
- **Dark theme**, selected with a toggle or the system preference.
- **Self-hosted IBM Plex fonts** for the web UI and the PDF, under the SIL Open Font License 1.1.
- **Documentation** in `docs/`, plus `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `.editorconfig` and `.gitignore`.
- **Continuous integration** on GitHub Actions (Python 3.11 to 3.13, Node 22), issue and pull request templates, and Dependabot updates.
- **Automated tests** for the AIBOM builder, schema validation against the vendored CycloneDX 1.6 schemas, the Hub client, the capacity model, the PDF report, the API, the static frontend, the project configuration and the Node modules.

### Changed

- **The UI is redesigned** as an engineering datasheet, with numbered sections, hairline rules and an SVG icon sprite. The previous dark dashboard is gone.
- **The front page is recomposed** as an editorial sequence instead of a hero-and-card grid: a full-width statement, an opened specimen sheet with crop marks, a hairline data band, alternating instrument rows built from real document fragments, and margin notes on a sticky rail. No two sections share a template.
- **A human layer** runs through the interface: serif-italic margin notes, wavy pencil underlines, an ink stamp on the datasheet ("reads public data · nothing downloaded"), drop caps and a faint paper grain. The stamp's claim is repeated in plain prose in the form hints and the README, because the hub only reads public metadata and never downloads weights.
- **Frontend code is organised as ES modules** (`frontend/js/` with `views/` and `components/`). The previous single-file scripts (`app.js`, `aibom.js`, `dashboard.js`, `selection.js`) and `css/style.css` were removed.
- **Dependencies are declared only in `pyproject.toml`**. `backend/requirements.txt` and `backend/requirements-dev.txt` were removed.
- **`run.sh` installs the project** with `pip install -e ".[dev]"` and starts uvicorn on port 8000.
- **Capacity estimates** include the KV cache with grouped-query attention, the activation overhead and a framework overhead, as described in [docs/capacity-model.md](docs/capacity-model.md).
- **API responses** have a documented shape, described in [docs/api.md](docs/api.md). Clients written against 0.1 may need updates.

### Security

- Every non-API response carries a Content-Security-Policy that blocks inline styles and scripts and any other origin. It also sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a strict referrer policy and a restrictive Permissions-Policy.
- Text from the Hub is written with `textContent`, and the frontend tests reject `innerHTML`-style sinks.
- Access tokens are read from the environment, are never returned to clients, and never appear in cache keys in plain text.

## [0.1.0]

- First working milestone: the AIBOM generator with a completeness score, Model Selection with memory and hardware estimates, and a dark dashboard served from the backend without a build step.
