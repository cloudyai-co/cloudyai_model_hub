# PDF report

CloudyAI Model Hub renders two report families with the same fonts, palette and layout conventions: the
AIBOM report for one model, and the DE-risk report for a GGUF/Modelfile/template scan. Each report is a
human-readable version of a machine-readable JSON document, and that JSON is attached inside the PDF.

## The AIBOM report

The AIBOM report is meant for a compliance or procurement file: you can print it, sign it, and keep it next to the model it describes. The machine-readable BOM is attached inside the same file.

## Getting the report

- **In the UI.** On the AIBOM datasheet, choose **Download PDF report**. The browser saves the file under its suggested name.
- **Through the API.** `GET /api/aibom/report.pdf?model=<id>` returns the PDF as an attachment. See [api.md](api.md#get-apiaibomreportpdf).

The report is generated from the same data as the JSON AIBOM and the completeness score. Nothing is stored on the server. Each request fetches the Hub data again, or uses the in-memory cache.

## What is in the report

| Part | Contents |
|---|---|
| **Cover** | The model name and id, the completeness score and rating with a ruler, a description of up to 420 characters (shortened with an ellipsis), the key facts, the serial number and generation time, and the list of sections. |
| **01 Identity** | The model id, publisher, commit, library, access mode, creation and last-modified dates, downloads, likes and the repository link. |
| **02 Licence** | The licence as declared (SPDX identifier or named licence), with its link where one is given. |
| **03 Architecture and data** | Task, architecture, model family, context length, parameter count, weight dtypes, base model, and the training and evaluation datasets. |
| **04 Evaluation results** | The `model-index` metrics, as published on the card. Long values are shown to four significant figures, and the embedded JSON keeps the full value. Up to 40 rows appear in the PDF. Any others are listed in the embedded JSON. |
| **05 Considerations** | Intended use, limitations and risks, ethical considerations, and intended users, as stated in the model card. |
| **06 Files and digests** | A table of repository files with the path, role, size and SHA-256 digest where the Hub publishes one. Up to 60 rows appear in the PDF. The rest are listed in the embedded JSON. |
| **07 Completeness checklist** | The twelve checks, their weights, and whether each is present. |
| **08 Verification** | How to check the report against the source repository and the embedded BOM. |

Each page's footer shows the generation date, the app version, the reminder "Verify before compliance use" and the page number. Section 08 prints the full disclaimer:

> This report summarises public metadata from Hugging Face at the time it was generated. It is not legal advice, a licence determination or a certification. Check licence terms, intended use and evaluation claims against the source repository before relying on them for compliance.

## The embedded BOM

The complete CycloneDX 1.6 JSON is attached to the PDF as `aibom.cdx.json`. PDF viewers show it in the attachments panel, and tools can read it directly. A short Python example:

```python
import json

from pypdf import PdfReader

reader = PdfReader("Qwen-Qwen2.5-7B-Instruct-aibom.pdf")
bom = json.loads(reader.attachments["aibom.cdx.json"][0])
print(bom["specVersion"], bom["metadata"]["component"]["name"])
```

`PdfReader.attachments` maps each attachment name to a list of byte strings.

## Fonts and text

- The report uses three families built from IBM Plex: **CloudySans** (regular, medium and semibold), **CloudySerif** (regular, medium and italic) and **CloudyMono** (regular and medium). They embed only the glyphs the report uses, so the file stays small.
- The families are renamed because the SIL Open Font License does not allow modified versions to use the reserved name "Plex". The PDF files are re-packaged TrueType subsets, which this project treats as modified versions, so they carry their own names. See [fonts-and-licences.md](fonts-and-licences.md).
- Characters that the bundled fonts do not contain are printed as `?`.
- Chinese text, Japanese kana and CJK punctuation use reportlab's built-in `STSong-Light` CID font. That font is not embedded in the file, so the viewer supplies the glyphs. Korean Hangul is not in that font and prints as `?`. CJK text displays correctly only in viewers that have a CJK font available.

## File name

The download name is built from the model id: `report_filename()` replaces each run of characters outside `A–Z a–z 0–9 . _ -` with a single `-`, trims stray separators, and appends `-aibom.pdf`. For example, `Qwen/Qwen2.5-7B-Instruct` becomes `Qwen-Qwen2.5-7B-Instruct-aibom.pdf`.

## Size and speed

A fully documented model (the test fixture Nimbus) renders to four pages in about 0.2 seconds, locally. Check your own deployment's timings in the Vercel logs.

## Checking a report

1. Compare the cover facts with the model page on Hugging Face. Check the commit, the licence and the date.
2. Read section 07. A missing item is a documentation gap, not a judgement about the model.
3. Use the embedded `aibom.cdx.json` for tooling. Validate it with the CycloneDX 1.6 schema if your process requires that.
4. Confirm any licence, intended-use or evaluation claim against the source repository, as the disclaimer says.

## Limitations

- The report describes public metadata. It does not check the model's behaviour, safety or training data.
- Long model cards are shortened in the PDF. The embedded JSON keeps more of the text, up to the limits in [aibom-mapping.md](aibom-mapping.md#the-model-component).
- The layout is designed for A4 paper.

## De-risk PDF report

`GET /api/derisk/report.pdf` accepts one of `model` (Hugging Face scan), `path` (local file scan) or
`models` (batch scan), plus an optional `base_model`.

| Part | Contents |
|---|---|
| **Cover** | Target name, verdict, risk score (0 to 100) and ruler, key facts (kind, files, templates, findings, downloads, GGUF author, base model), scan time, contents and attachment note. Batch reports show verdict counts and flagged records. |
| **01 Scan summary** | Target, verdict, risk, scanned time, Hub/GGUF authors, created/surfaced dates, downloads, base models, counts and scan notes. |
| **02 Files, artifacts and layout** | Per-file table (format, verdict, risk, size, SHA-256) and GGUF facts (version, alignment, tensors/metadata, quantization, author, architecture, duplicate keys, completeness); Modelfile facts; and generic detail rows for metadata, SafeTensors, pickle/ZIP, scripts, commit history and Space scripts. |
| **03 Chat templates** | Every embedded template with key, name, verdict, risk, SHA-256 and a visible text preview (up to 500 characters in the PDF; full text in JSON). |
| **04 Official template comparison** | Official model, role, source files, then per-template diffs. Added lines are marked `+` in green, removed lines `-` in red, hunks in orange, context in grey; hidden characters are already escaped by the diff. Every diff line is shown in the PDF, the web view and the embedded JSON. |
| **05 Findings** | Severity, category, file, location, description and snippet. Up to 60 findings appear in the PDF; all are in the JSON. |
| **06 Trailing data and padding** | Weights end, alignment padding and gap totals, non-zero counts, trailing length, signatures, preview and the remote-sampling caveat. |
| **07 Findings record** | Model id, target, verdict, created/surfaced date, downloads, Hub author, GGUF author, flagged files, indicators of compromise (URLs, hosts, collector UUIDs, environment-variable names), and a table of malicious/suspicious templates with captured previews. |
| **08 Clean copy and verification** | How to rebuild and re-scan a clean copy, repository SafeTensors/pickle/metadata/history/Space checks, the meaning of `INCOMPLETE`, GGUF Radar attribution (MIT code; CC BY 4.0 rules/assets) and the technical-scan disclaimer. |

- Content type: `application/pdf`; `Cache-Control: no-store`.
- Download names: single scan `<model-or-file-slug>-derisk.pdf`; batch `<count>-models-derisk.pdf`.
- The complete scan JSON is attached as `derisk.json` (also for batch reports).
- The fonts, palette, A4 geometry, numbered sections, footer pagination and footer reminder
  ("Verify before compliance use") match the AIBOM report. Only the bundled CloudyAI fonts are embedded.
- Not legal advice, a guarantee of model safety or a certification. See [derisk.md](derisk.md) for the
  full scan method and limitations.
