# DE-risk: GGUF, chat template and Modelfile scanning

DE-risk finds malicious or unexpected behaviour hidden in the files people load as models: chat
templates embedded in GGUF metadata, Ollama Modelfiles, alignment and inter-tensor padding, and bytes
appended after the model weights. It also compares an embedded template with the original model's
official template so every change is visible.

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
- **Hugging Face repositories**: every `.gguf` file (up to 8 per repository) and Modelfile (up to 4)
  using bounded HTTP `Range` reads. Weights are never downloaded.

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

## Bounded remote scans

Scanning a Hugging Face repository never downloads model weights:

1. Fetch model metadata and the file tree normally.
2. For each GGUF file, request `Range: bytes=0-...` in progressive steps: an initial 256 KiB, then
   larger steps capped at 6 MiB for one file header. A whole remote scan shares an 8 MiB / 20-second
   metadata budget. If the header is incomplete, continue until the tensor directory is parsed and
   alignment padding is covered. When a file exceeds the budget (large tokenizer vocabularies can make
   a real GGUF header 10 MB or more), stop reading it, scan the Hub `gguf.chat_template` metadata when
   present, and report its tensor layout/trailing data as unverified (`INCOMPLETE` unless template
   findings raise the verdict). Clean-copy reads still allow up to 32 MiB.
3. Read a 64 KiB tail sample and, when trailing data exists, up to 4 KiB starting at `weights_end`.
4. Treat inter-tensor gaps and weights as unread; report `INCOMPLETE` when no critical/high/medium
   finding exists.
5. For Modelfiles, fetch the raw text (bounded to 1 MB) and scan it.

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
- `flagged_files` and finding counts.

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

- Remote scans never read weight bytes or inter-tensor gaps, and a clean remote result is `INCOMPLETE`.
- The parser supports GGUF versions 2 and 3 (the versions supported by llama.cpp's current reference
  reader). Version 1 is rejected with a clear error.
- Tensor byte sizes cover the ggml quantization types in `GGUF_BLOCK_INFO`; unknown types stop
  clean-copy generation.
- Rules are heuristics. They aim to catch common malicious templates and hidden payload patterns, not
  to prove a model safe. A `CLEAN` or `INCOMPLETE` result is not a security certification.
- Local scanning expects a path the server process can read; there is no browser file upload.
