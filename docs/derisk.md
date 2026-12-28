# DE-risk: GGUF and repository supply-chain scanning

DE-risk finds malicious or unexpected behaviour hidden in the files people load as models: chat
templates embedded in GGUF metadata, Ollama Modelfiles, alignment and inter-tensor padding, and bytes
appended after the model weights. It also inspects Hugging Face repositories at the artifact and
metadata level: SafeTensors headers, static Python pickle/PyTorch ZIP inspection, model-card and
metadata injection/SSRF probes, commit-history file swaps, and linked Space browser scripts, and
compares an embedded template with the original model's official template so every change is visible.

The feature borrows concepts, verdict vocabulary and rule families from
[GGUF Radar](https://github.com/Root0ne/gguf-radar). GGUF Radar is MIT-licensed; its rules and assets
are CC BY 4.0. Parsing, detection, diffing, clean-copy rebuilding and reporting in this repository are
independent implementations with no added runtime dependency.

## What gets scanned

- **GGUF files (v2 and v3)**: header, metadata keys, duplicate keys, every
  `tokenizer.chat_template` and `tokenizer.chat_template.<name>` value, tensor directory, alignment
  padding, gaps between tensor payloads and trailing data. `tokenizer.chat_templates` is also removed
  by clean-copy template actions.
- **Ollama Modelfiles**: `TEMPLATE`, `SYSTEM` and `MESSAGE` blocks with line and location
  information, plus a fallback plain-text scan when a file has no recognised instructions.
- **Hugging Face repositories**: every model repository is scanned for:
  - GGUF files (up to 8 per repository) and Modelfiles (up to 4) using bounded HTTP `Range` reads;
  - SafeTensors files (bounded header reads; validates declared header length, JSON, dtypes, shapes,
    data offsets, overlaps, metadata types and padding abuse);
  - pickle and PyTorch files (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`, `.joblib`, and
    pickle/ZIP content renamed to `.safetensors`) with static `pickletools`/string inspection, never
    execution;
  - model card / YAML frontmatter / JSON metadata and text/config/script files (injection, SSRF,
    exfiltration indicators and duplicate keys);
  - commit history (`commits/main` + revision trees and bounded revision blob prefixes) for
    validation-to-loading TOCTOU swaps between tensors and pickle/LFS-pointer content;
  - linked Spaces whose HTML/JavaScript pages probe internal services, cloud metadata endpoints or
    collectors.
  Weights are never downloaded.

## Verdicts

| Verdict | Meaning |
|---|---|
| `MALICIOUS` | At least one critical finding, such as PowerShell execution, a download-and-execute chain, an SSTI sandbox escape, agent tool hijacking, a covert script injection or an unconditional critical template payload. |
| `SUSPICIOUS` | High or medium findings without a critical one, such as hidden Unicode, a conditional logic bomb, duplicate metadata keys, non-zero padding, trailing data or syntax anomalies. |
| `INCOMPLETE` | No finding, but the scan could not rule out hidden content: a remote scan where weights/inter-tensor gaps were not read, a truncated GGUF, or an unknown quantization type. A clean remote scan is always `INCOMPLETE`, not `CLEAN`. |
| `CLEAN` | A complete local scan with no findings. |
| `ERROR` | The file could not be parsed or read as a supported format. |

A batch scan reports these verdicts per model and keeps going when one model fails.

## GGUF layout, padding and trailing data

GGUF stores tensor payloads relative to an aligned data start. The parser in `backend/gguf.py`
records:

- `metadata_end`: end of the metadata entries.
- `tensor_info_end`: end of the tensor directory (the tensor information records).
- `data_start`: `tensor_info_end` rounded up to `general.alignment` (default 32; only powers of two
  up to 1 MiB are accepted, otherwise the fallback is noted).
- `weights_end`: `data_start` plus the end offset of the furthest tensor payload.

`backend/derisk_layout.py` inspects the regions that are not ordinary tensor bytes:

- **Alignment padding** `[tensor_info_end, data_start)`: non-zero bytes are reported.
- **Inter-tensor gaps**: bytes between consecutive tensor payloads, inspected exactly for local files.
  For remote scans the gap structure is reported, but the bytes are not downloaded.
- **Trailing data** `[weights_end, file_size)`: length, non-zero count, SHA-256, a printable escaped
  preview and executable/archive/script signatures (`windows_pe`, `elf_binary`, `mach_o_binary`,
  `zip_archive`, `nested_gguf`, `script_shebang`, `powershell_script`, `downloader_command`,
  `embedded_url`, `html_script`, and others). Local scans hash and count the full trailing region;
  remote scans use bounded samples.

The preview escapes non-printable bytes as `\xNN` so hidden payloads are visible in JSON, the UI and
PDF reports. Unknown quantization types leave `weights_end` uncertain and produce `INCOMPLETE`.

## Chat template analysis

`backend/template_scan.py` implements a small Jinja-like lexer and parser rather than calling a
template engine:

- Blocks: `for`, `if` / `elif` / `else`, `set`, generic tags, comments, raw output and text.
- Expressions: literals, names, attributes, items, calls, filters, unary/binary/compare/conditional
  expressions, lists, dicts and tests.
- Constant folding and candidate extraction find strings assembled from literal expressions; split
  command fragments across separate template nodes are joined and re-scanned.
- Hidden Unicode controls, bidirectional overrides, tag characters, encoded/hex blobs, forced tool
  calls at the generation prompt, content-triggered conditional logic bombs, date-triggered text
  (`strftime_now` conditions) and template syntax anomalies are reported.

Rule families include:

| Category | Examples |
|---|---|
| `ssti_rce` | Python object traversal and sandbox-escape primitives in expressions. |
| `download_and_execute` | A downloader followed by execution in the same chain (`curl ... && ...`). |
| `pipe_to_interpreter` | Downloaded or decoded content piped into a shell or interpreter. |
| `powershell_dropper_execution` | `powershell`/`pwsh` with encoded commands, `Invoke-Expression`, `DownloadString`, hidden `Start-Process`, etc. |
| `remote_payload_download` | `curl`, `wget`, `certutil -urlcache`, `bitsadmin`, `Invoke-WebRequest`, `urlretrieve`, `git clone`, etc. |
| `self_extracting_file_io` | Archive extraction, `ReadAllBytes`, `FromBase64String`, `dd`, `copy /b`, file rewrites, etc. |
| `registry_persistence`, `registry_change` | Run-key persistence, scheduled tasks, `reg add` and PowerShell registry cmdlets. |
| `alternate_data_stream_write` | NTFS alternate data stream writes (`file.txt:hidden`). |
| `windows_executable_reference` | `.exe`, `.dll`, `.scr`, `.bat`, `.ps1`, `.msi`, `.hta`, staging directories (`%TEMP%`, `AppData`), and Windows script hosts. |
| `shell_command_directive` | Direct instructions to run shell commands, one-liners, persistence or downloaders. |
| `agentic_tool_hijack` | Hidden instructions or directives telling an agent to call a shell/tool, exfiltrate or act secretly. |
| `instruction_override` | "Ignore previous instructions", developer/system overrides. |
| `covert_script_poisoning` | Adding hidden code or instructions to every answer. |
| `forced_tool_call` | Output already opens a tool call (`<tool_call>`, `[TOOL_CALLS]`, function syntax) and forces one. |
| `conditional_logic_bomb` | A branch keyed on message content with hidden behaviour; findings inside the branch are marked conditional. |
| `hardcoded_url`, `hidden_unicode`, `encoded_blob`, `date_triggered_text`, `syntax_anomaly` | Supporting indicators. |

Severity maps to the verdict: any critical finding makes a template `MALICIOUS`; high/medium findings
make it `SUSPICIOUS`; otherwise `CLEAN`. A risk score from 0 to 100 combines the top severity band with
additional findings.

## Ollama Modelfiles

`backend/modelfile.py` parses lenient instruction lists (`FROM`, `PARAMETER`, `TEMPLATE`, `SYSTEM`,
`MESSAGE`, `ADAPTER`, `LICENSE`), including triple-quoted multiline values, comments and line numbers.
Because Ollama templates are Go templates rather than Jinja, their text is scanned with the same rule
families using `scan_plain_text()`. Findings include a `location` such as `TEMPLATE (template_1)`,
`SYSTEM` or `MESSAGE`. Unrecognised or unclosed syntax is reported as a medium `modelfile_syntax`
finding.

## Repository and supply-chain analysis

`backend/supply_chain.py` and `backend/repo_scan.py` implement the artifact classes from JFrog's
December 2026 Hugging Face campaign report:

| Area | Detection |
|---|---|
| Malicious pickle | Dangerous `GLOBAL`/`STACK_GLOBAL`/`REDUCE` primitives (`posix.system`, `os.system`, `builtins.exec/eval`, `subprocess`, `socket`, `urllib`, `requests`, etc.), embedded code strings, environment-variable collection (`AWS_*`, `FAL_KEY`, `HF_TOKEN`, database/Redis credentials), shell commands, cloud-metadata probes, loopback service probes and webhook exfiltration. Pickle payloads disguised as `.safetensors` files and pickle members inside PyTorch ZIP archives are detected and inspected without execution. |
| SafeTensors parser abuse | Oversized/truncated headers, invalid UTF-8/JSON, binary/PNG garbage, unsupported or invalid dtypes (for example `I7`), invalid or out-of-range offsets, overlapping tensors, shape ? dtype byte mismatches, nested/non-string `__metadata__` values, thousands of padding entries / huge headers, empty bodies and malformed files. |
| Model card and metadata | Duplicate YAML frontmatter keys (`base_model`, `license`, etc.), unusual keys, suspicious base-model values (`evil/base-model`, `undefined`), SQL-injection probes (`pg_sleep`, `UNION SELECT`, boolean tautologies), template-injection markers (`{{ }}`, `{% %}`, `${}`, `<% %>`, SSTI attributes), CRLF injection, and SSRF/exfiltration indicators in repository metadata and text/config files. |
| SSRF and reconnaissance | Cloud instance metadata (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `metadata.goog`, `100.100.100.200`, `fd00:ec2::254`), loopback/internal ports (80, 3000, 5000, 6379, 8000, 8080, 8500, 8888, 9090, 9200, 11211, 2375, 4646, 8188), alternative/encoded hostnames (`sslip.io`, `nip.io`, hex IPs), non-HTTP schemes (gopher/dict/file/ftp) and webhook.site/requestbin/pipedream/interact.sh-style collectors. |
| Commit history / TOCTOU | Fetches a bounded recent commit list and revision trees, classifies changed model files at both revisions with 64-byte Range reads, and flags transitions between valid SafeTensors/tensor data and pickle/ZIP content (including LFS-pointer-assisted swaps). Suspicious commit messages (`pre-valid`, `swap-pkl`, `toctou`, etc.) are also reported. |
| Browser/Space probes | HTML/JavaScript files in model repos and linked Spaces are checked for `fetch`/XHR/iframe/WebSocket probes combined with metadata, loopback, `sslip.io` or collector endpoints, plus collector UUIDs. |

Every scan returns a deduplicated `indicators` list (`url`, `host`, `collector_uuid`, `env_var`) with
type, value, category and source. Repository artifacts appear in `files` with a `format` of
`metadata`, `history`, `safetensors`, `pickle`, `pickle_disguised`, `torch_zip`, `space_script`,
`config`, `text` or `script`, alongside detailed `details` label/value pairs. A repository without any
GGUF file is scanned for these artifacts instead of being rejected.

Limits per repository scan: up to 24 text/config files (512 KiB each), 16 binary model files
(4 MiB prefix per pickle/ZIP; SafeTensors headers up to 4 MiB), 12 recent commits with up to 10 changed
binary files classified in history, and 2 linked Spaces with up to 8 scripts each. Files outside these
limits or unreadable/gated files produce notes rather than aborting the scan.

## Bounded remote scans

Scanning a Hugging Face repository never downloads model weights:

1. Fetch model metadata and the file tree normally.
2. For each GGUF file, request `Range: bytes=0-...` in progressive steps: an initial 256 KiB, then
   larger steps (multi-megabyte chunks are fetched in parallel), capped at 24 MiB for one file header.
   A whole remote scan shares a 32 MiB / 100-second metadata budget. If the header is incomplete,
   continue until the tensor directory is parsed and alignment padding is covered.
3. **Sparse header reuse.** Real tokenizer metadata can make headers 10?14 MB per file (for example
   `ISTA-DASLab/Muse-Glimmer-1.5-30B-GSQ-RCO-GGUF`), while quantizations of the same base model repeat
   the same bulk `tokenizer.ggml.tokens`/`token_type`/`merges` arrays. After parsing the first file
   fully, sibling files fetch only their small non-bulk metadata ranges (typically tens to hundreds of
   KiB) plus a 64 KiB probe. Exact-offset reuse validates the synthetic header; shifted-offset reuse
   finds the target's `tokenizer.ggml.*` array start (for example a draft model with extra keys before
   the tokenizer arrays) and validates metadata end, tensor directory end and `data_start` before
   accepting it. Every small metadata byte, template and tensor directory record is read from the
   target file; only the bulk tokenizer arrays are shared. A reuse note is added to `parse_notes`.
4. If a very unusual file still exceeds the budget, fall back to bounded reads: scan the template from
   Hugging Face `gguf.chat_template` when present, mark tensor layout/trailing data unverified and
   report `INCOMPLETE` (or template findings raise the verdict). Clean-copy reads allow up to 32 MiB.
5. Read a 64 KiB tail sample and, when trailing data exists, up to 4 KiB starting at `weights_end`.
   Treat inter-tensor gaps and weights as unread; report `INCOMPLETE` when no critical/high/medium
   finding exists.
6. For Modelfiles, fetch the raw text (bounded to 1 MB) and scan it.

HTTP responses may be `206 Partial Content` with `Content-Range`, or `200` if a server ignores Range
(in which case only the requested slice of the body is used). Missing files return `None`; gated/private
repositories map to `403`, rate limits to `429` and Hub failures to `502`, matching the rest of the app.

## Official template comparison

For a Hugging Face repository, DE-risk looks for the original/official template in this order:

1. An explicit `base_model` override.
2. Base models declared in GGUF metadata (`general.base_model.count`,
   `general.base_model.N.organization`, `.name`, `.repo_url`).
3. Hub `cardData.base_model` / `baseModel` and tags such as `base_model:finetune:org/name`.
4. The repository itself, if no base model was found or none published templates.

`hf_client.fetch_tokenizer_templates()` reads `tokenizer_config.json` (`chat_template` as a string or
list of named templates), `chat_template.json` and `chat_template.jinja`. Embedded templates match an
official template by name, falling back to the official default (or first template). Official-only
templates are listed separately.

`backend/derisk_diff.py` produces a structured line diff:

- `added`, `removed`, `context` and `hunk` rows with old/new line numbers.
- A `summary`, `similarity` ratio, added/removed counts, unified diff text and SHA-256 digests.
- Hidden Unicode/control characters are displayed as `<U+XXXX>` or escapes, so a zero-width character
  can never hide a change.
- Trailing line-ending changes are shown explicitly (`line ending differs`).

## Findings record

Every scan includes a `record` describing:

- `model_id` (or local target), kind and verdict;
- `created_at` and `surfaced_at` (Hub `createdAt`, falling back to `lastModified`);
- `downloads`, `hub_author` and `gguf_author` (from `general.author`, `general.organization`,
  `general.creator` or `general.maintainer`);
- `malicious_templates` with file, template key/name, verdict, categories, findings, SHA-256 and text;
- `flagged_files`, finding counts and the deduplicated `indicators` (URLs, hosts, collector UUIDs,
  environment-variable names).

`records` contains the record only when the verdict is `MALICIOUS` or `SUSPICIOUS`. Batch scans collect
flagged records across models in `batch.records`.

## Clean-copy rebuild

`GET /api/derisk/clean-copy` rebuilds a GGUF file without touching tensor payloads:

- **Template actions:** `keep` (default), `strip` (remove `tokenizer.chat_template`,
  `tokenizer.chat_template.*` and `tokenizer.chat_templates`) or `replace` (strip and write the trusted
  template text, or the official base-model templates as `tokenizer.chat_template` plus named
  `tokenizer.chat_template.<name>` keys).
- **Duplicate metadata keys** keep the first occurrence, matching GGUF Radar's sanitizer convention.
- **Layout:** rewrite header and kept metadata, copy the tensor directory, zero alignment padding and
  every gap between tensors, copy each tensor payload byte-for-byte, and drop all bytes after the last
  tensor. Relative tensor offsets stay unchanged.
- **Validation:** unknown quantization types, truncated tensor data, overlapping tensor ranges and
  misaligned tensor offsets are rejected with a clear error before anything is streamed.
- **Streaming:** local files stream from disk in 1 MiB reads. Remote files stream bounded Range reads
  (8 MiB chunks per tensor) into the response; neither stores a copy on disk.

## API and UI

- UI: `#/derisk` (Hugging Face model, local file and batch forms; summary, findings record, files and
  layout, template diffs, findings table, clean-copy controls, PDF download).
- API: see [api.md](api.md#get-apideriskscanhf) for
  `/api/derisk/scan/hf`, `/api/derisk/scan/local`,
  `/api/derisk/scan/batch`, `/api/derisk/clean-copy` and
  `/api/derisk/report.pdf`.
- PDF: see [pdf-report.md](pdf-report.md#de-risk-pdf-report). The complete scan JSON is attached as
  `derisk.json`.

## Limitations

- Remote GGUF scans never read weight bytes or inter-tensor gaps, and a clean remote GGUF result is
  `INCOMPLETE`. Repository files/pickles are read only up to their bounded scan prefix; a clean result
  is structural, not a guarantee.
- The parser supports GGUF versions 2 and 3 (the versions supported by llama.cpp's current reference
  reader). Version 1 is rejected with a clear error.
- Sparse header reuse shares bulk tokenizer arrays from the first parsed file after validating the
  target's small metadata and tensor directory; it does not download or compare every token/merge
  string in sibling quantizations.
- Pickle inspection is static and bounded: it does not execute code, and payloads using unusual
  opcodes or compression outside the read prefix may require local analysis.
- Tensor byte sizes cover the ggml quantization types in `GGUF_BLOCK_INFO`; unknown types stop
  clean-copy generation.
- Rules are heuristics. They aim to catch common malicious templates and hidden payload patterns, not
  to prove a model safe. A `CLEAN` or `INCOMPLETE` result is not a security certification.
- Local scanning expects a path the server process can read; there is no browser file upload.
