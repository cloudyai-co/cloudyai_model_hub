/**
 * DE-risk: scan local GGUF files or Ollama Modelfiles, or Hugging Face GGUF repositories with bounded
 * reads. Shows the verdict, layout analysis, embedded templates, official-template diffs, findings
 * records and a clean-copy download. Nothing is rendered as HTML; all text goes through text nodes.
 */

import { ApiError, downloadFile, getJson } from "../api.js";
import { clear, h, icon } from "../dom.js";
import {
  alertBox,
  button,
  chips,
  dataTable,
  emptyNote,
  externalLink,
  factList,
  field,
  handNote,
  sectionHead,
  statusLine,
  subTitle,
} from "../components/ui.js";
import {
  EMPTY,
  formatBytes,
  formatCompact,
  formatDate,
  formatInt,
  formatTimestamp,
} from "../format.js";
import { navigate, routeHref } from "../router.js";

const EXAMPLE_MODELS = ["acme-labs/quantum-7b-gguf", "acme-labs/instruct-modelfile"];
const VERDICT_CLASSES = Object.freeze({
  MALICIOUS: "badge-bad",
  SUSPICIOUS: "badge-partial",
  INCOMPLETE: "badge-partial",
  CLEAN: "badge-ok",
  ERROR: "badge-bad",
});
const SEVERITY_CLASSES = Object.freeze({
  CRITICAL: "badge-bad",
  HIGH: "badge-bad",
  MEDIUM: "badge-partial",
  LOW: "badge-partial",
  INFO: "badge-ok",
});
const DIFF_MARKERS = Object.freeze({ added: "+", removed: "-", hunk: "@", context: " " });

function errorText(error) {
  return error instanceof ApiError ? error.message : "Something unexpected went wrong. Try again in a moment.";
}

function verdictBadge(verdict) {
  const value = String(verdict || "ERROR").toUpperCase();
  return h("span", { class: `badge ${VERDICT_CLASSES[value] || "badge-partial"}` }, value);
}

function severityBadge(severity) {
  const value = String(severity || "INFO").toUpperCase();
  return h("span", { class: `badge ${SEVERITY_CLASSES[value] || "badge-partial"}` }, value);
}

function hero() {
  return h(
    "header",
    { class: "page-head" },
    h("p", { class: "eyebrow" }, h("span", { class: "dot", "aria-hidden": "true" }), "03 · DE-risk"),
    h("h1", { class: "display" }, "Check what a model hides in its template."),
    h(
      "p",
      { class: "lede" },
      "Scan local GGUF files and Ollama Modelfiles, or inspect Hugging Face GGUF repositories with bounded " +
        "range reads. DE-risk parses chat templates into a syntax tree, detects shell and PowerShell droppers, " +
        "agent hijacking and hidden Unicode, checks padding and trailing data, and compares embedded templates " +
        "with the original model's official template.",
    ),
  );
}

function modelInput(id, value, placeholder) {
  return h("input", {
    id,
    name: id,
    type: "text",
    class: "input input-mono",
    value,
    placeholder,
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: false,
    maxlength: 200,
  });
}

function baseInput(id, value) {
  return h("input", {
    id,
    name: id,
    type: "text",
    class: "input input-mono",
    value,
    placeholder: "optional base model, e.g. acme-labs/quantum-7b-base",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: false,
    maxlength: 200,
  });
}

function hfForm(options) {
  const model = modelInput("derisk-model", options.model, "org/model-name");
  const base = baseInput("derisk-hf-base", options.model ? options.base : "");
  const submit = button("Scan model", { variant: "primary", iconName: "search" });
  submit.type = "submit";
  return h(
    "section",
    { class: "section", "aria-labelledby": "sec-derisk-hf" },
    sectionHead(
      "01",
      "Scan a Hugging Face model",
      "Only the GGUF header/metadata and bounded end-of-file samples are read; weights are never downloaded.",
    ),
    h(
      "form",
      {
        class: "form",
        onsubmit: (event) => {
          event.preventDefault();
          const value = model.value.trim();
          if (!value) {
            model.focus();
            return;
          }
          navigate("derisk", { model: value, base: base.value.trim() });
        },
      },
      h(
        "div",
        { class: "form-row" },
        field({ id: "derisk-model", label: "Model id or link", control: model, className: "model-field" }),
        field({ id: "derisk-hf-base", label: "Base model override", control: base, className: "model-field" }),
        submit,
      ),
      chips("Try", EXAMPLE_MODELS, (value) => navigate("derisk", { model: value })),
    ),
  );
}

function localForm(options) {
  const path = h("input", {
    id: "derisk-path",
    name: "derisk-path",
    type: "text",
    class: "input input-mono",
    value: options.path,
    placeholder: "C:\\models\\model.gguf or /path/to/Modelfile",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: false,
    maxlength: 4096,
  });
  const base = baseInput("derisk-local-base", options.path ? options.base : "");
  const submit = button("Scan file", { variant: "primary", iconName: "file" });
  submit.type = "submit";
  return h(
    "section",
    { class: "section", "aria-labelledby": "sec-derisk-local" },
    sectionHead(
      "02",
      "Scan a local file",
      "The file must exist on the server running this app. GGUF files are parsed in place; Ollama Modelfiles are scanned as text.",
    ),
    h(
      "form",
      {
        class: "form",
        onsubmit: (event) => {
          event.preventDefault();
          const value = path.value.trim();
          if (!value) {
            path.focus();
            return;
          }
          navigate("derisk", { path: value, base: base.value.trim() });
        },
      },
      h(
        "div",
        { class: "form-row" },
        field({ id: "derisk-path", label: "Local file path", control: path, className: "model-field" }),
        field({ id: "derisk-local-base", label: "Base model for comparison", control: base, className: "model-field" }),
        submit,
      ),
    ),
  );
}

function batchForm(options) {
  const models = h("textarea", {
    id: "derisk-models",
    name: "derisk-models",
    class: "input input-mono textarea",
    rows: 3,
    value: options.models,
    placeholder: "org/model-a, org/model-b",
    spellcheck: false,
    maxlength: 5000,
  });
  const base = baseInput("derisk-batch-base", options.models ? options.base : "");
  const submit = button("Scan batch", { variant: "primary", iconName: "search" });
  submit.type = "submit";
  return h(
    "section",
    { class: "section", "aria-labelledby": "sec-derisk-batch" },
    sectionHead(
      "03",
      "Scan several models",
      "Up to 25 model ids, separated by commas or new lines. Every model is scanned with bounded reads and one failure does not stop the batch.",
    ),
    h(
      "form",
      {
        class: "form",
        onsubmit: (event) => {
          event.preventDefault();
          const value = models.value.trim();
          if (!value) {
            models.focus();
            return;
          }
          navigate("derisk", { models: value, base: base.value.trim() });
        },
      },
      field({
        id: "derisk-models",
        label: "Model ids",
        control: models,
        hint: "Examples: acme-labs/quantum-7b-gguf, acme-labs/instruct-modelfile",
      }),
      h(
        "div",
        { class: "form-row" },
        field({ id: "derisk-batch-base", label: "Base model override", control: base, className: "model-field" }),
        submit,
      ),
      chips("Try", EXAMPLE_MODELS, (value) => navigate("derisk", { models: value })),
    ),
  );
}

function idleState() {
  return h(
    "div",
    { class: "idle" },
    emptyNote(
      "Enter a model, a local path or a batch above. Scans are read-only: remote scans use Range requests for " +
        "metadata and tail samples, and nothing is stored between visits.",
    ),
    handNote(
      ["A clean remote result is reported as ", h("span", { class: "squig" }, "INCOMPLETE"), " because weight bytes were not read."],
      { small: true },
    ),
  );
}

function scanHeadline(scan) {
  return scan.model_id || scan.target || "scan";
}

function pdfParams(scan, options) {
  if (scan.kind === "hf") return { model: scan.model_id, base_model: options.base };
  return { path: scan.target, base_model: options.base };
}

function downloadAction(path, params, label, fallbackName, signal) {
  const status = h("p", { class: "field-hint derisk-download-status", role: "status" });
  const btn = button(label, { variant: "primary", iconName: "download" });
  btn.addEventListener("click", async () => {
    status.textContent = "Preparing download…";
    btn.disabled = true;
    try {
      const name = await downloadFile(path, params, { signal, fallbackName });
      status.textContent = `Downloaded ${name}`;
    } catch (error) {
      status.textContent = errorText(error);
    } finally {
      btn.disabled = false;
    }
  });
  return h("div", { class: "derisk-download" }, btn, status);
}

function topActions(scan, options, signal) {
  const action = downloadAction(
    "derisk/report.pdf",
    pdfParams(scan, options),
    "Download PDF report",
    "derisk-report.pdf",
    signal,
  );
  const link =
    scan.kind === "hf" && scan.model_id
      ? externalLink(`https://huggingface.co/${scan.model_id}`, "Open on Hugging Face")
      : null;
  return h("div", { class: "ds-actions" }, action, link);
}

function diffView(comp) {
  const diff = comp.diff;
  if (!diff) {
    return emptyNote("No official template was found to compare against.");
  }
  const meta = h(
    "p",
    { class: "derisk-diff-meta" },
    `${diff.summary} · similarity ${(Number(diff.similarity) * 100).toFixed(1)}%`,
    diff.truncated ? " · diff truncated, the embedded JSON has the raw text" : "",
  );
  if (!diff.lines?.length) {
    return h("div", { class: "derisk-diff-box" }, meta);
  }
  const rows = diff.lines.map((line) => {
    const marker = DIFF_MARKERS[line.kind] || " ";
    const number = line.kind === "added" ? line.new_line : line.old_line;
    return h(
      "li",
      { class: `diff-line diff-${line.kind}` },
      h("span", { class: "diff-marker", "aria-hidden": "true" }, marker),
      h("span", { class: "diff-num" }, number == null ? "" : String(number)),
      h("code", { class: "diff-text" }, line.text === "" ? " " : line.text),
    );
  });
  return h("div", { class: "derisk-diff-box" }, meta, h("ol", { class: "derisk-diff", "aria-label": "Template differences" }, rows));
}

function comparisonBlock(template) {
  const comp = template.comparison;
  if (!comp) return null;
  const officialName = comp.official_name ? `official ${comp.official_name}` : "official template";
  const matchLabel = comp.match_kind === "default_fallback" ? "matched to the default official template" : comp.match_kind;
  return h(
    "div",
    { class: "derisk-comparison" },
    subTitle(`Comparison with ${officialName}`),
    h(
      "p",
      { class: "derisk-meta" },
      `Official key: ${comp.official_key || EMPTY} · ${matchLabel || EMPTY} · source: ${comp.official_source || EMPTY}`,
    ),
    diffView(comp),
  );
}

function templateCard(template) {
  const findings = template.findings || [];
  const categories = [...new Set(findings.map((finding) => finding.category))];
  const parseErrors = template.parse_errors || [];
  return h(
    "article",
    { class: "derisk-template" },
    h(
      "div",
      { class: "derisk-file-head" },
      h("h4", { class: "derisk-template-title" }, `${template.key || "template"} (${template.name || "default"})`),
      h("div", { class: "derisk-badges" }, verdictBadge(template.verdict), h("span", { class: "mono small" }, `risk ${template.risk_score ?? 0}/100`)),
    ),
    h(
      "p",
      { class: "derisk-meta" },
      `SHA-256 ${template.sha256 || EMPTY} · ${formatInt(template.char_count)} chars · ${formatInt(template.line_count)} lines` +
        (template.line ? ` · line ${formatInt(template.line)}` : ""),
    ),
    categories.length
      ? h("p", { class: "derisk-meta" }, `Categories: ${categories.join(", ")}`)
      : null,
    parseErrors.length
      ? h("p", { class: "derisk-meta" }, `Parse issues: ${parseErrors.map((item) => `line ${item.line}: ${item.message}`).join("; ")}`)
      : null,
    h("pre", { class: "derisk-code" }, h("code", {}, template.text || "")),
    template.text_truncated ? h("p", { class: "field-hint" }, "Template text is truncated for display; the embedded JSON and full analysis scanned the original.") : null,
    comparisonBlock(template),
  );
}

function ggufFacts(file) {
  const info = file.gguf || {};
  return factList([
    { label: "Format", value: `${info.architecture || "GGUF"} · v${info.version ?? EMPTY}` },
    { label: "GGUF author", value: info.author || EMPTY, note: info.organization || "" },
    { label: "Tensors", value: formatInt(info.tensor_count), note: `${formatInt(info.metadata_count)} metadata entries` },
    { label: "Quantization", value: (info.quant_types || []).join(", ") || EMPTY },
    { label: "Alignment", value: `${formatInt(info.alignment)} bytes`, note: info.complete ? "layout complete" : "layout incomplete" },
    { label: "Base models", value: (info.base_models || []).join(", ") || EMPTY },
  ]);
}

function modelfileFacts(file) {
  const modelfile = file.modelfile || {};
  return factList([
    { label: "FROM", value: modelfile.from || EMPTY, mono: true },
    { label: "Adapter", value: modelfile.adapter || "none", mono: true },
    { label: "Instructions", value: formatInt(modelfile.instruction_count) },
    {
      label: "Kinds",
      value: Object.entries(modelfile.instruction_kinds || {})
        .map(([key, value]) => `${key} ×${value}`)
        .join(", ") || EMPTY,
    },
    { label: "Parameters", value: Object.keys(modelfile.parameters || {}).join(", ") || "none" },
  ]);
}

function layoutBlock(file) {
  const layout = file.layout;
  if (!layout) return null;
  if (layout.header_scanned === false) {
    return h(
      "div",
      { class: "derisk-layout" },
      subTitle("Padding and trailing data"),
      factList([
        { label: "GGUF header", value: "not parsed", note: "The metadata is larger than the bounded remote read budget." },
        { label: "Template source", value: "Hugging Face GGUF metadata", note: "Tensor layout and trailing data were not verified." },
        { label: "Verdict", value: file.verdict || "INCOMPLETE", note: "Remote scans never download weights." },
      ]),
    );
  }
  const alignment = layout.alignment_padding || {};
  const gaps = layout.inter_tensor_gaps || {};
  const trailing = layout.trailing_data || {};
  const facts = factList([
    {
      label: "Weights end",
      value: `${formatInt(layout.weights_end)} of ${formatInt(layout.file_size)} bytes`,
      note: `${formatBytes(layout.weight_bytes)} of tensor payload`,
    },
    {
      label: "Alignment padding",
      value: `${formatBytes(alignment.length)} · non-zero ${alignment.nonzero_bytes == null ? "not scanned" : formatInt(alignment.nonzero_bytes)}`,
      note: (alignment.signatures || []).join(", ") || "",
    },
    {
      label: "Inter-tensor gaps",
      value: `${formatInt(gaps.count)} gap(s) · ${formatBytes(gaps.total_bytes)} · non-zero ${gaps.nonzero_bytes == null ? "not scanned" : formatInt(gaps.nonzero_bytes)}`,
      note: (gaps.signatures || []).join(", ") || "",
    },
    {
      label: "Trailing data",
      value: trailing.present ? `${formatBytes(trailing.length)} · non-zero ${trailing.nonzero_bytes == null ? "sampled" : formatInt(trailing.nonzero_bytes)}` : "none",
      note: trailing.present ? `${(trailing.signatures || []).join(", ") || "no signature"}${trailing.complete ? "" : " · bounded sample"}` : "",
    },
    {
      label: "Remote scan",
      value: layout.remote ? "header and tail samples only" : "local file fully accounted for",
      note: layout.remote ? "weights and gaps were not downloaded" : "",
    },
  ]);
  const preview = trailing.present && trailing.preview ? h("pre", { class: "derisk-code" }, h("code", {}, trailing.preview)) : null;
  const gapRows = (gaps.gaps || []).slice(0, 20).map((gap) => ({
    cells: [
      formatInt(gap.rel_start),
      formatInt(gap.length),
      gap.nonzero_bytes == null ? "not scanned" : formatInt(gap.nonzero_bytes),
      gap.preview || EMPTY,
    ],
  }));
  const gapTable = gapRows.length
    ? dataTable({
        caption: "Inter-tensor gaps (relative to data start)",
        columns: [{ label: "Offset", numeric: true }, { label: "Length", numeric: true }, { label: "Non-zero", numeric: true }, { label: "Preview", wrap: true }],
        rows: gapRows,
      })
    : null;
  return h(
    "div",
    { class: "derisk-layout" },
    subTitle("Padding and trailing data"),
    facts,
    preview,
    gapTable,
  );
}

function cleanCopyForm(scan, file, index, options, signal) {
  const id = `derisk-clean-${index}`;
  const action = h(
    "select",
    { id: `${id}-action`, name: "template_action", class: "select" },
    h("option", { value: "keep" }, "Keep templates (clean padding and tail)"),
    h("option", { value: "strip" }, "Strip all chat templates"),
    h("option", { value: "replace" }, "Replace with official / trusted template"),
  );
  const template = h("textarea", {
    id: `${id}-template`,
    name: "template",
    class: "input input-mono textarea",
    rows: 3,
    placeholder: "Optional trusted template text when replacing without a base model",
    maxlength: 500000,
    spellcheck: false,
  });
  const status = h("p", { class: "field-hint", role: "status" });
  const submit = button("Download clean copy", { variant: "", iconName: "download" });
  submit.type = "submit";
  const form = h(
    "form",
    {
      class: "form derisk-clean-form",
      onsubmit: async (event) => {
        event.preventDefault();
        const params = { template_action: action.value };
        if (scan.kind === "hf") {
          params.model = scan.model_id;
          params.file = file.path;
        } else {
          params.path = file.path;
        }
        const base = options.base || (scan.metadata?.base_models || [])[0] || file.comparison?.official?.model_id || "";
        if (base) params.base_model = base;
        const trusted = template.value.trim();
        if (trusted) params.template = trusted;
        status.textContent = "Rebuilding clean copy…";
        submit.disabled = true;
        try {
          const name = await downloadFile("derisk/clean-copy", params, {
            signal,
            fallbackName: "model-clean.gguf",
          });
          status.textContent = `Downloaded ${name}`;
        } catch (error) {
          status.textContent = errorText(error);
        } finally {
          submit.disabled = false;
        }
      },
    },
    subTitle("Clean copy"),
    h(
      "p",
      { class: "field-hint" },
      "Rebuilds the GGUF with the selected template action, duplicate metadata removed, padding zeroed and trailing data dropped. Tensor bytes and relative offsets are preserved.",
    ),
    h(
      "div",
      { class: "form-row options-row" },
      field({ id: `${id}-action`, label: "Template action", control: h("div", { class: "select-wrap" }, action, icon("chevron-down")) }),
      submit,
    ),
    field({ id: `${id}-template`, label: "Trusted replacement template (optional)", control: template }),
    status,
  );
  return form;
}

function filesSection(scan, options, signal) {
  const files = scan.files || [];
  if (!files.length) {
    return h(
      "section",
      { class: "ds-section" },
      sectionHead("02", "Files and layout", "Nothing was scanned."),
      emptyNote(scan.error || "No files were scanned."),
    );
  }
  return h(
    "section",
    { class: "ds-section" },
    sectionHead("02", "Files, templates and layout", "Embedded templates are parsed into an AST and compared with the official template. Diffs escape invisible characters so every change is visible."),
    files.map((file, index) => {
      const notes = file.notes || [];
      const incomplete = file.incomplete_reasons || [];
      return h(
        "article",
        { class: "derisk-file" },
        h(
          "div",
          { class: "derisk-file-head" },
          h("h3", { class: "derisk-file-title" }, file.name || file.path),
          h("div", { class: "derisk-badges" }, verdictBadge(file.verdict), h("span", { class: "mono small" }, `risk ${file.risk_score ?? 0}/100`)),
        ),
        h("p", { class: "derisk-meta" }, `${file.format || "unknown"} · ${file.remote ? "remote" : "local"} · ${formatBytes(file.size)} · ${file.path || EMPTY}`),
        file.error ? alertBox("This file could not be scanned", file.error) : null,
        file.gguf ? ggufFacts(file) : null,
        file.modelfile ? modelfileFacts(file) : null,
        file.details?.length
          ? factList(file.details.map((item) => ({ label: item.label, value: item.value, mono: item.mono })))
          : null,
        file.sha256 ? h("p", { class: "derisk-meta" }, `SHA-256 ${file.sha256}`) : null,
        incomplete.length
          ? h("ul", { class: "derisk-note-list" }, incomplete.map((item) => h("li", {}, item.message)))
          : null,
        notes.length ? h("ul", { class: "derisk-note-list" }, notes.map((note) => h("li", {}, note))) : null,
        layoutBlock(file),
        (file.templates || []).length
          ? h("div", { class: "derisk-templates" }, (file.templates || []).map((template) => templateCard(template)))
          : (file.format === "gguf" ? emptyNote("No chat template keys were found in this GGUF metadata.") : null),
        file.format === "gguf" && !file.error ? cleanCopyForm(scan, file, index, options, signal) : null,
      );
    }),
  );
}

function findingsTable(findings) {
  if (!findings?.length) return emptyNote("No findings were recorded.");
  return dataTable({
    caption: `${formatInt(findings.length)} finding${findings.length === 1 ? "" : "s"}`,
    columns: [
      { label: "Severity" },
      { label: "Category" },
      { label: "Location", wrap: true },
      { label: "Description", wrap: true },
      { label: "Snippet", wrap: true },
    ],
    rows: findings.map((finding) => {
      const location = [finding.file, finding.template_name || finding.template_key, finding.line ? `line ${finding.line}` : ""].filter(Boolean).join(" · ") || EMPTY;
      return {
        cells: [
          severityBadge(finding.severity),
          h("span", { class: "mono small" }, finding.category || EMPTY),
          h("span", { class: "mono small" }, `${location}${finding.conditional ? " · conditional" : ""}`),
          finding.description || EMPTY,
          h("code", { class: "derisk-snippet" }, finding.snippet || EMPTY),
        ],
      };
    }),
  });
}

function recordSection(scan) {
  const record = scan.record || {};
  const facts = factList([
    { label: "Model id", value: record.model_id || "local file", mono: true },
    { label: "Target", value: record.target || EMPTY, mono: true },
    { label: "Created date", value: record.created_at ? formatDate(record.created_at) : "not reported" },
    { label: "Surfaced date", value: record.surfaced_at ? formatDate(record.surfaced_at) : "not reported" },
    { label: "Downloads", value: record.downloads == null ? "n/a" : formatCompact(record.downloads) },
    { label: "Hub author", value: record.hub_author || "n/a" },
    { label: "GGUF author", value: record.gguf_author || "not reported" },
    { label: "Flagged files", value: (record.flagged_files || []).join(", ") || "none" },
  ]);
  const templates = record.malicious_templates || [];
  const indicators = scan.indicators || record.indicators || [];
  const indicatorBlock = indicators.length
    ? h(
        "div",
        { class: "derisk-record-templates" },
        subTitle("Indicators of compromise"),
        dataTable({
          caption: `${formatInt(indicators.length)} extracted indicator${indicators.length === 1 ? "" : "s"}`,
          columns: [{ label: "Type" }, { label: "Value", wrap: true }, { label: "Category" }, { label: "Source", wrap: true }],
          rows: indicators.map((item) => ({
            cells: [
              h("span", { class: "mono small" }, item.type || EMPTY),
              h("code", { class: "derisk-snippet" }, item.value || EMPTY),
              item.category || EMPTY,
              item.source || EMPTY,
            ],
          })),
        }),
      )
    : null;
  return h(
    "section",
    { class: "ds-section" },
    sectionHead("01", "Findings record", "Discovered model id, created/surfaced date, downloads, GGUF author and malicious templates."),
    facts,
    indicatorBlock,
    templates.length
      ? h(
          "div",
          { class: "derisk-record-templates" },
          subTitle("Malicious or suspicious templates"),
          templates.map((template) =>
            h(
              "article",
              { class: "derisk-record-template" },
              h(
                "div",
                { class: "derisk-file-head" },
                h("h4", { class: "derisk-template-title" }, `${template.file || EMPTY} · ${template.template_key || EMPTY}`),
                verdictBadge(template.verdict),
              ),
              h("p", { class: "derisk-meta" }, `Name ${template.template_name || EMPTY} · categories ${(template.categories || []).join(", ") || EMPTY} · SHA-256 ${template.sha256 || EMPTY}`),
              h("pre", { class: "derisk-code" }, h("code", {}, template.text || "")),
              template.text_truncated ? h("p", { class: "field-hint" }, "Recorded template text is truncated; the embedded JSON has the scan details.") : null,
            ),
          ),
        )
      : emptyNote("No malicious or suspicious chat templates were recorded for this scan."),
  );
}

function notesSection(scan, number = "04") {
  const notes = scan.notes || [];
  return h(
    "section",
    { class: "ds-section" },
    sectionHead(number, "Scan notes and verification", "Read the limitations before treating a verdict as a guarantee."),
    notes.length
      ? h("ul", { class: "derisk-note-list" }, notes.map((note) => h("li", {}, note)))
      : emptyNote("No additional scan notes."),
    h(
      "p",
      { class: "legal-note" },
      "DE-risk borrows concepts and rule categories from GGUF Radar (Root0ne/gguf-radar, MIT; rules and assets CC BY 4.0). " +
        "Parsing, diffing and clean-copy generation are implemented in this repository. A MALICIOUS or SUSPICIOUS verdict is " +
        "a reason to rebuild and re-scan; a CLEAN or INCOMPLETE verdict is not a guarantee of safety.",
    ),
  );
}

function summaryAside(scan, options, signal) {
  const summary = scan.summary || {};
  return h(
    "aside",
    { class: "ds-aside", "aria-labelledby": "derisk-aside-title" },
    h("h3", { id: "derisk-aside-title", class: "aside-title" }, "Verdict"),
    verdictBadge(scan.verdict),
    h(
      "p",
      { class: "score-figure derisk-risk" },
      h("span", { class: "score-value" }, String(scan.risk_score ?? 0)),
      h("span", { class: "score-of" }, "of 100 risk"),
    ),
    factList([
      { label: "Files", value: formatInt(summary.file_count) },
      { label: "Templates", value: formatInt(summary.template_count) },
      { label: "Findings", value: formatInt(summary.finding_count) },
      { label: "Trailing data", value: formatInt(summary.trailing_data_files) },
      { label: "Malicious templates", value: formatInt(summary.malicious_templates) },
      { label: "Scanned", value: formatTimestamp(scan.scanned_at) },
    ]),
    topActions(scan, options, signal),
  );
}

function singleReport(scan, options, signal) {
  return h(
    "div",
    { class: "datasheet" },
    h(
      "div",
      { class: "ds-head" },
      h("p", { class: "eyebrow" }, h("span", { class: "dot", "aria-hidden": "true" }), `DE-risk · ${scan.kind === "hf" ? "Hugging Face" : "local file"}`),
      h("h2", { class: "ds-title" }, scanHeadline(scan)),
      h("p", { class: "ds-id" }, `${scan.kind === "hf" ? "Bounded remote scan" : "Local scan"} · ${options.base ? `base override ${options.base}` : "official template from the base model when published"}`),
    ),
    h(
      "div",
      { class: "ds-grid" },
      summaryAside(scan, options, signal),
      h(
        "div",
        { class: "ds-main" },
        recordSection(scan),
        filesSection(scan, options, signal),
        h(
          "section",
          { class: "ds-section" },
          sectionHead("03", "Findings", "All findings across templates, metadata and GGUF layout."),
          findingsTable(scan.findings),
        ),
        notesSection(scan),
      ),
    ),
  );
}

function batchRecords(batch) {
  const records = batch.records || [];
  if (!records.length) return emptyNote("No malicious or suspicious models were recorded in this batch.");
  return h(
    "div",
    { class: "derisk-batch-records" },
    dataTable({
      caption: "Flagged model records",
      columns: [
        { label: "Malicious model id", wrap: true },
        { label: "Verdict" },
        { label: "Downloads", numeric: true },
        { label: "Surfaced" },
        { label: "GGUF author" },
        { label: "Templates", numeric: true },
      ],
      rows: records.map((record) => ({
        cells: [
          record.model_id || record.target || EMPTY,
          verdictBadge(record.verdict),
          record.downloads == null ? EMPTY : formatCompact(record.downloads),
          record.surfaced_at ? formatDate(record.surfaced_at) : EMPTY,
          record.gguf_author || EMPTY,
          formatInt((record.malicious_templates || []).length),
        ],
      })),
    }),
    records.map((record) =>
      h(
        "article",
        { class: "derisk-file" },
        h(
          "div",
          { class: "derisk-file-head" },
          h("h4", { class: "derisk-template-title" }, record.model_id || record.target || EMPTY),
          verdictBadge(record.verdict),
        ),
        h(
          "p",
          { class: "derisk-meta" },
          `Created ${record.created_at ? formatDate(record.created_at) : "not reported"} · surfaced ${record.surfaced_at ? formatDate(record.surfaced_at) : "not reported"} · downloads ${record.downloads == null ? "n/a" : formatCompact(record.downloads)} · hub author ${record.hub_author || "n/a"} · GGUF author ${record.gguf_author || "not reported"}`,
        ),
        (record.malicious_templates || []).map((template) =>
          h(
            "div",
            { class: "derisk-record-template" },
            h("p", { class: "derisk-meta" }, `${template.file || EMPTY} · ${template.template_key || EMPTY} (${template.template_name || EMPTY}) · ${(template.categories || []).join(", ") || EMPTY}`),
            h("pre", { class: "derisk-code" }, h("code", {}, template.text || "")),
          ),
        ),
      ),
    ),
  );
}

function batchReport(batch, options, signal) {
  const summary = batch.summary || {};
  const scans = batch.scans || [];
  const table = dataTable({
    caption: `${formatInt(batch.count)} scanned model${batch.count === 1 ? "" : "s"}`,
    columns: [
      { label: "Model", wrap: true },
      { label: "Verdict" },
      { label: "Risk", numeric: true },
      { label: "Files", numeric: true },
      { label: "Templates", numeric: true },
      { label: "Findings", numeric: true },
      { label: "Actions", align: "end" },
    ],
    rows: scans.map((scan) => ({
      cells: [
        scan.model_id || scan.target || EMPTY,
        verdictBadge(scan.verdict),
        formatInt(scan.risk_score),
        formatInt((scan.summary || {}).file_count),
        formatInt((scan.summary || {}).template_count),
        formatInt((scan.summary || {}).finding_count),
        scan.model_id
          ? h("a", { class: "cell-id", href: routeHref("derisk", { model: scan.model_id, base: options.base }) }, "Open scan")
          : h("span", { class: "mono small" }, scan.error || EMPTY),
      ],
    })),
  });
  return h(
    "div",
    { class: "datasheet" },
    h(
      "div",
      { class: "ds-head" },
      h("p", { class: "eyebrow" }, h("span", { class: "dot", "aria-hidden": "true" }), "DE-risk · batch"),
      h("h2", { class: "ds-title" }, "Batch scan"),
      h(
        "div",
        { class: "ds-actions" },
        downloadAction(
          "derisk/report.pdf",
          { models: options.models, base_model: options.base },
          "Download batch PDF",
          "derisk-batch.pdf",
          signal,
        ),
      ),
    ),
    factList([
      { label: "Requested", value: formatInt(batch.requested) },
      { label: "Malicious", value: formatInt(summary.malicious) },
      { label: "Suspicious", value: formatInt(summary.suspicious) },
      { label: "Incomplete", value: formatInt(summary.incomplete) },
      { label: "Clean", value: formatInt(summary.clean) },
      { label: "Errors", value: formatInt(summary.error) },
      { label: "Flagged records", value: formatInt(summary.flagged_records) },
      { label: "Scanned", value: formatTimestamp(batch.scanned_at) },
    ]),
    h(
      "section",
      { class: "ds-section" },
      sectionHead("01", "Model verdicts", "Each model is scanned independently; failures are shown in the table."),
      table,
    ),
    h(
      "section",
      { class: "ds-section" },
      sectionHead("02", "Findings record", "Malicious model ids, malicious templates, surfaced dates, downloads and GGUF authors."),
      batchRecords(batch),
    ),
    notesSection({ notes: [] }, "03"),
  );
}

async function loadHf(model, base, region, options, signal) {
  region.replaceChildren(statusLine(`Scanning ${model} with bounded range reads`, { busy: true }));
  try {
    const data = await getJson("derisk/scan/hf", { model, base_model: base }, { signal });
    if (signal.aborted) return;
    region.replaceChildren(singleReport(data, options, signal));
  } catch (error) {
    if (signal.aborted) return;
    region.replaceChildren(alertBox("The scan could not be completed", errorText(error)));
  }
}

async function loadLocal(path, base, region, options, signal) {
  region.replaceChildren(statusLine(`Scanning ${path}`, { busy: true }));
  try {
    const data = await getJson("derisk/scan/local", { path, base_model: base }, { signal });
    if (signal.aborted) return;
    region.replaceChildren(singleReport(data, options, signal));
  } catch (error) {
    if (signal.aborted) return;
    region.replaceChildren(alertBox("The file could not be scanned", errorText(error)));
  }
}

async function loadBatch(models, base, region, options, signal) {
  region.replaceChildren(statusLine("Scanning the batch with bounded range reads", { busy: true }));
  try {
    const data = await getJson("derisk/scan/batch", { models, base_model: base }, { signal });
    if (signal.aborted) return;
    region.replaceChildren(batchReport(data, options, signal));
  } catch (error) {
    if (signal.aborted) return;
    region.replaceChildren(alertBox("The batch could not be scanned", errorText(error)));
  }
}

/** Route handler for #/derisk?model=...&path=...&models=...&base=... */
export function renderDerisk(root, params, { signal }) {
  const options = {
    model: (params.get("model") || "").trim(),
    path: (params.get("path") || "").trim(),
    models: (params.get("models") || "").trim(),
    base: (params.get("base") || "").trim(),
  };
  const region = h("div", { class: "result derisk-result", "aria-live": "off", "aria-label": "DE-risk scan result" });
  clear(root).append(hero(), hfForm(options), localForm(options), batchForm(options), region);
  if (options.path) {
    loadLocal(options.path, options.base, region, options, signal);
  } else if (options.models) {
    loadBatch(options.models, options.base, region, options, signal);
  } else if (options.model) {
    loadHf(options.model, options.base, region, options, signal);
  } else {
    region.append(idleState());
  }
}

export { severityBadge, verdictBadge };
