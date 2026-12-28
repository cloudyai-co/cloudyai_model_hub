"""Supply-chain scanners for Hugging Face model repositories.

Covers the analysis classes from JFrog's December 2026 Hub campaign report: malicious Python
pickles (including payloads disguised as SafeTensors or packed in PyTorch zip archives), malformed
SafeTensors headers, model-card/metadata injection probes, SSRF and cloud-metadata reconnaissance,
browser probes, and indicator extraction. All scanning is static and bounded; pickles are never
executed.
"""

from __future__ import annotations

import io
import json
import math
import pickletools
import re
import struct
import zipfile
from typing import Any

from .template_scan import risk_from_findings, scan_plain_text

MAX_SAFETENSORS_HEADER = 64 * 1024 * 1024
SAFETENSORS_HUGE_HEADER = 256 * 1024
SAFETENSORS_MAX_ENTRIES = 5000
PICKLE_TEXT_LIMIT = 512 * 1024
ZIP_MEMBER_LIMIT = 4 * 1024 * 1024

_SQLI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pg_sleep", re.compile(r"\bpg_sleep\s*\(", re.I)),
    ("time_delay", re.compile(r"\b(?:benchmark|sleep)\s*\(\s*\d+", re.I)),
    ("union_select", re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I)),
    (
        "sql_statement",
        re.compile(
            r"\b(?:select|insert\s+into|update\s+\S+\s+set|delete\s+from|drop\s+table)\b.{0,80}\b(?:from|where|values|table)\b",
            re.I,
        ),
    ),
    ("boolean_tautology", re.compile(r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?", re.I)),
    ("sql_comment", re.compile(r"\b(?:waitfor\s+delay|load_file\s*\(|into\s+outfile)\b", re.I)),
    ("stacked_query", re.compile(r";\s*(?:select|insert|update|delete|drop)\b", re.I)),
)
_TEMPLATE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jinja_expression", re.compile(r"\{\{.{0,120}?\}\}", re.S)),
    ("jinja_block", re.compile(r"\{%.{0,120}?%\}", re.S)),
    ("jsp_expression", re.compile(r"<%[\s\S]{0,120}%>")),
    ("freemarker", re.compile(r"\$\{[^}\n]{1,120}\}")),
    ("ruby_expression", re.compile(r"#\{[^}\n]{1,120}\}")),
    ("python_ssti", re.compile(r"__(?:class|mro|subclasses|globals|builtins|import)__|\|attr\(")),
    ("expression_language", re.compile(r"\*\{[^}\n]{1,120}\}")),
    ("template_marker", re.compile(r"(?:<#--|\[\[.*?\]\]|\{\%|\%\{)", re.S)),
)
_SSRF_METADATA_RE = re.compile(
    r"(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|"
    r"100\.100\.100\.200|fd00:ec2::254|metadata\.oraclecloud\.com|169\.254\.169\.123)"
)
_SSRF_ALT_DNS_RE = re.compile(
    r"(?i)\b(?:[a-z0-9-]+\.)?(?:sslip\.io|nip\.io|localtest\.me|xip\.io)\b|"
    r"\b(?:0[0-9a-f]{7}|7f000001|[0-9a-f]{8})\.sslip\.io\b|\b0x7f0{6}\b"
)
_SSRF_LOOPBACK_RE = re.compile(
    r"(?i)\b(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)\b"
    r"(?::(\d{1,5})\b)?"
)
_INTERNAL_PORTS = {80, 3000, 5000, 6379, 8000, 8080, 8500, 8888, 9090, 9200, 11211, 2375, 4646, 8188}
_COLLECTOR_RE = re.compile(
    r"(?i)\b(?:webhook\.site|requestbin\.com|requestbin\.net|pipedream\.net|interact\.sh|"
    r"oast\.(?:fun|me|pro|live|site)|canarytokens\.(?:com|org)|beeceptor\.com|hookbin\.com|"
    r"webhook\.requestcatcher\.com)\b[^\s\"'<>]*"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]}]+", re.I)
_WEBHOOK_UUID_RE = re.compile(
    r"(?i)webhook\.site/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
_ENV_KEY_RE = re.compile(
    r"\b(?:FAL_KEY|FAL_API_KEY|DATABASE_URL|DATABASE_HOST|PGHOST|PGUSER|PGPASSWORD|REDIS_URL|"
    r"AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_SECURITY_TOKEN|"
    r"GOOGLE_APPLICATION_CREDENTIALS|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|SENTRY_DSN|INSTANCE_ID|"
    r"OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET_KEY|GITHUB_TOKEN|KUBERNETES_SERVICE_HOST)\b"
)
_SHELL_RE = re.compile(
    r"(?i)(?:\b(?:os\.system|posix\.system|subprocess\.(?:run|Popen|call|check_output)|"
    r"curl|wget|powershell(?:\.exe)?|pwsh|cmd\.exe|/bin/(?:ba)?sh|bash\s+-c)\b)"
)
_CRLF_RE = re.compile(r"(?i)%0d%0a|\r\n(?=(?:set-cookie|location|content-length|http/|x-)[^\n]*)")
_RAW_CRLF_RE = re.compile(r"(?i)%0d%0a")
_JS_PROBE_RE = re.compile(
    r"(?is)\b(?:fetch|XMLHttpRequest|iframe|WebSocket|sendBeacon|new\s+Image)\b|"
    r"\.src\s*=|window\.open\s*\("
)
_DISGUISED_PICKLE_PREFIXES = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_PICKLE_PROTO0_RE = re.compile(rb"^c[a-zA-Z0-9_.]+\n[a-zA-Z0-9_.]+\n")
_DANGEROUS_MODULES = {
    "posix",
    "os",
    "subprocess",
    "builtins",
    "__builtin__",
    "commands",
    "pty",
    "socket",
    "urllib",
    "urllib.request",
    "urllib2",
    "http.client",
    "httplib",
    "requests",
    "httpx",
    "ftplib",
    "telnetlib",
    "smtplib",
    "shutil",
    "glob",
    "pathlib",
    "platform",
    "marshal",
    "types",
    "importlib",
    "runpy",
    "code",
    "codeop",
    "webbrowser",
}
_DANGEROUS_FUNCTIONS = {
    "system",
    "popen",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawn",
    "spawnl",
    "spawnv",
    "spawnve",
    "execl",
    "execle",
    "eval",
    "exec",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "apply",
    "reduce",
    "loads",
    "load",
    "urlopen",
    "urlretrieve",
    "Request",
    "run",
    "call",
    "check_output",
    "Popen",
    "connect",
    "create_connection",
    "open",
    "write",
    "read",
    "remove",
    "unlink",
    "rmtree",
}
_SAFETENSORS_DTYPE_SIZES = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "U16": 2,
    "I16": 2,
    "F16": 2,
    "BF16": 2,
    "U32": 4,
    "I32": 4,
    "F32": 4,
    "U64": 8,
    "I64": 8,
    "F64": 8,
}


def _finding(
    category: str,
    severity: str,
    description: str,
    snippet: str,
    matched: str = "",
    *,
    rule: str = "",
    source: str = "artifact",
) -> dict[str, Any]:
    return {
        "category": category,
        "severity": severity,
        "description": description,
        "snippet": snippet[:240],
        "line": 0,
        "node": "Artifact",
        "conditional": False,
        "rule": rule or category,
        "matched": matched[:200],
        "template_key": "",
        "template_name": "",
        "source": source,
    }


def _visible(text: str, limit: int = 220) -> str:
    cleaned = "".join(
        char if char in "\n\t" or 32 <= ord(char) < 127 or ord(char) >= 160 else f"\\x{ord(char):02x}"
        for char in text
    )
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    return collapsed[:limit]


def _snippet_around(text: str, start: int, end: int, radius: int = 70) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return _visible(text[left:right], radius * 2 + 60)


def _url_category(url: str) -> str | None:
    lowered = url.lower()
    if _SSRF_METADATA_RE.search(url) or "metadata.google" in lowered or "169.254" in url:
        return "cloud_metadata"
    if _COLLECTOR_RE.search(url):
        return "collector"
    if _SSRF_LOOPBACK_RE.search(url) or "localhost" in lowered or "127.0.0.1" in lowered:
        return "loopback"
    if _SSRF_ALT_DNS_RE.search(url):
        return "alternative_dns"
    if lowered.startswith(("gopher://", "dict://", "file://", "ftp://")):
        return "non_http_scheme"
    return None


def extract_iocs(text: str, source: str = "") -> list[dict[str, str]]:
    """Extract URLs, collector UUIDs, metadata/loopback endpoints and environment keys."""
    if not text:
        return []
    found: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: str, category: str = "") -> None:
        cleaned = value.rstrip(".,;:)]}").strip("\"'`")
        if not cleaned:
            return
        key = (kind, cleaned)
        if key in found:
            return
        found[key] = {
            "type": kind,
            "value": cleaned,
            "category": category,
            "source": source,
        }

    for match in _URL_RE.finditer(text):
        url = match.group(0)
        category = _url_category(url)
        if category:
            add("url", url, category)
    for match in _WEBHOOK_UUID_RE.finditer(text):
        add("collector_uuid", match.group(1), "collector")
    for match in _SSRF_METADATA_RE.finditer(text):
        add("host", match.group(0), "cloud_metadata")
    for match in _SSRF_ALT_DNS_RE.finditer(text):
        value = match.group(0)
        if "." in value:
            add("host", value, "alternative_dns")
    for match in _SSRF_LOOPBACK_RE.finditer(text):
        port = match.group(1)
        value = match.group(0)
        if port and int(port) in _INTERNAL_PORTS:
            add("host", value, "internal_service")
        elif "localhost" in value.lower() or "127.0.0.1" in value or "::1" in value:
            add("host", value, "loopback")
    for match in _ENV_KEY_RE.finditer(text):
        add("env_var", match.group(0), "credential")
    return sorted(found.values(), key=lambda item: (item["type"], item["value"].lower()))


def _ssrf_findings(text: str, source: str = "artifact") -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(category: str, severity: str, description: str, match: re.Match[str]) -> None:
        value = match.group(0)
        identity = (category, value.lower())
        if identity in seen:
            return
        seen.add(identity)
        findings.append(
            _finding(
                category,
                severity,
                description,
                _snippet_around(text, match.start(), match.end()),
                value,
                source=source,
            )
        )

    for match in _SSRF_METADATA_RE.finditer(text):
        add(
            "ssrf_cloud_metadata_probe",
            "critical",
            "Content references a cloud instance-metadata endpoint (AWS/GCP/Azure/Oracle IMDS).",
            match,
        )
    for match in _COLLECTOR_RE.finditer(text):
        add(
            "exfiltration_collector",
            "critical",
            "Content references a webhook/collector service commonly used for data exfiltration.",
            match,
        )
    for match in _URL_RE.finditer(text):
        url = match.group(0)
        if _url_category(url) == "alternative_dns":
            add(
                "ssrf_alternative_hostname",
                "high",
                "URL uses an alternative/encoded hostname that resolves to an internal address.",
                match,
            )
    for match in _SSRF_ALT_DNS_RE.finditer(text):
        if "." in match.group(0):
            add(
                "ssrf_alternative_hostname",
                "high",
                "Content uses an alternative/encoded hostname form (sslip.io/hex IP).",
                match,
            )
    for match in _SSRF_LOOPBACK_RE.finditer(text):
        port = match.group(1)
        if port and int(port) in _INTERNAL_PORTS:
            add(
                "ssrf_internal_service_probe",
                "high",
                f"Content targets a loopback/internal service port ({port}).",
                match,
            )
        elif (
            "localhost" in match.group(0).lower() or "127.0.0.1" in match.group(0) or "::1" in match.group(0)
        ):
            # A bare localhost reference is weaker than an explicit internal port.
            add(
                "ssrf_loopback_reference",
                "medium",
                "Content references a loopback host.",
                match,
            )
    iocs = extract_iocs(text, source)
    return findings, iocs


def scan_text_for_injection(
    text: str,
    *,
    source: str = "text",
    check_template: bool = True,
    check_crlf: bool = True,
    metadata_field: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Scan metadata, model-card or code text for injection/SSRF/exfiltration indicators."""
    value = text if isinstance(text, str) else str(text or "")
    findings: list[dict[str, Any]] = []
    if not value:
        return findings, []
    suffix = f" (field {metadata_field})" if metadata_field else ""

    for rule, pattern in _SQLI_PATTERNS:
        match = pattern.search(value)
        if match:
            findings.append(
                _finding(
                    "metadata_sql_injection",
                    "high" if rule in {"pg_sleep", "time_delay", "union_select"} else "medium",
                    f"Metadata/text contains a SQL-injection payload pattern ({rule}){suffix}.",
                    _snippet_around(value, match.start(), match.end()),
                    match.group(0),
                    rule=f"sqli_{rule}",
                    source=source,
                )
            )
    if check_template:
        for rule, pattern in _TEMPLATE_PATTERNS:
            match = pattern.search(value)
            if match:
                findings.append(
                    _finding(
                        "metadata_template_injection",
                        "high" if rule == "python_ssti" else "medium",
                        f"Metadata/text contains a template-injection marker ({rule}){suffix}.",
                        _snippet_around(value, match.start(), match.end()),
                        match.group(0),
                        rule=f"template_{rule}",
                        source=source,
                    )
                )
    if check_crlf and (_RAW_CRLF_RE.search(value) or _CRLF_RE.search(value)):
        match = _RAW_CRLF_RE.search(value) or _CRLF_RE.search(value)
        assert match is not None
        findings.append(
            _finding(
                "metadata_crlf_injection",
                "high",
                f"Metadata/text contains a CRLF injection sequence{suffix}.",
                _snippet_around(value, match.start(), match.end()),
                match.group(0),
                rule="crlf_injection",
                source=source,
            )
        )
    ssrf, iocs = _ssrf_findings(value, source)
    for finding in ssrf:
        if suffix:
            finding["description"] += suffix
    findings.extend(ssrf)
    return findings, iocs


def scan_metadata_object(
    value: Any,
    *,
    source: str = "metadata",
    path: str = "",
    skip_keys: tuple[str, ...] = ("chat_template", "chat_templates"),
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Recursively scan JSON/model metadata values for injection and exfiltration indicators."""
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def walk(item: Any, field_path: str, depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(item, dict):
            for key, child in item.items():
                key_text = str(key)
                lowered = key_text.lower()
                child_path = f"{field_path}.{key_text}" if field_path else key_text
                if any(skip in lowered for skip in skip_keys):
                    continue
                walk(child, child_path, depth + 1)
        elif isinstance(item, list):
            for index, child in enumerate(item[:200]):
                walk(child, f"{field_path}[{index}]", depth + 1)
        elif isinstance(item, str):
            if len(item) > 200_000:
                return
            text_findings, found_iocs = scan_text_for_injection(
                item,
                source=source,
                check_template=True,
                check_crlf=True,
                metadata_field=field_path,
            )
            for finding in text_findings:
                identity = (finding["category"], finding["matched"].lower())
                if identity in seen:
                    continue
                seen.add(identity)
                findings.append(finding)
            iocs.extend(found_iocs)

    walk(value, path)
    return findings, iocs


def scan_model_card(
    text: str, *, source: str = "README.md"
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Scan a model card: duplicate YAML frontmatter keys, injection markers, SSRF/IOCs."""
    content = text if isinstance(text, str) else str(text or "")
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    if not content:
        return findings, iocs
    frontmatter = ""
    frontmatter_end = 0
    if content.startswith("---"):
        lines = content.splitlines()
        end = None
        for index in range(1, min(len(lines), 200)):
            if lines[index].strip() == "---":
                end = index
                break
        if end is not None:
            frontmatter = "\n".join(lines[1:end])
            frontmatter_end = len("\n".join(lines[: end + 1]))
            keys: dict[str, tuple[int, str]] = {}
            for offset, line in enumerate(lines[1:end], start=2):
                match = re.match(r"^\s*([A-Za-z0-9_./-]+)\s*:\s*(.*)$", line)
                if not match:
                    continue
                key = match.group(1)
                value = match.group(2).strip()
                if key in keys:
                    previous_line, previous_value = keys[key]
                    findings.append(
                        _finding(
                            "duplicate_yaml_frontmatter_key",
                            "high",
                            f"Model card YAML frontmatter repeats the key '{key}' (first line "
                            f"{previous_line}, again at line {offset}); duplicate metadata can override "
                            "security decisions.",
                            _visible(f"{key}: {previous_value}  //  {key}: {value}", 220),
                            key,
                            rule="duplicate_yaml_key",
                            source=source,
                        )
                    )
                else:
                    keys[key] = (offset, value)
                if "/" in key or key.lower().startswith("evil"):
                    findings.append(
                        _finding(
                            "suspicious_yaml_key",
                            "high",
                            f"Model card YAML frontmatter has an unusual key '{key}' at line {offset}.",
                            _visible(line, 180),
                            key,
                            rule="suspicious_yaml_key",
                            source=source,
                        )
                    )
                if key.lower() == "base_model" and (
                    value.strip("'\" ").lower() in {"undefined", "none", "null", "n/a", "na"}
                    or value.strip("'\" ").lower().startswith(("evil/", "malicious/", "../", "probe"))
                ):
                    findings.append(
                        _finding(
                            "suspicious_base_model_value",
                            "high",
                            f"Model card declares a suspicious base_model value '{value}' at line {offset}.",
                            _visible(line, 180),
                            value,
                            rule="suspicious_base_model",
                            source=source,
                        )
                    )
                value_findings, value_iocs = scan_text_for_injection(
                    value,
                    source=source,
                    check_template=True,
                    check_crlf=True,
                    metadata_field=key,
                )
                findings.extend(value_findings)
                iocs.extend(value_iocs)
            # Frontmatter values are also scanned as a block for multi-line values.
            block_findings, block_iocs = scan_text_for_injection(
                frontmatter,
                source=source,
                check_template=True,
                check_crlf=False,
            )
            findings.extend(block_findings)
            iocs.extend(block_iocs)
    body = content[frontmatter_end:] if frontmatter else content
    # Body prose: SSRF/webhook/IOC and SQL probes; skip Jinja braces because chat-template docs use them.
    body_findings, body_iocs = scan_text_for_injection(
        body[:250_000],
        source=source,
        check_template=False,
        check_crlf=False,
    )
    findings.extend(body_findings)
    iocs.extend(body_iocs)
    return findings, iocs


def looks_like_pickle(data: bytes) -> bool:
    if data.startswith(_DISGUISED_PICKLE_PREFIXES) and len(data) >= 2:
        protocol = data[1]
        if 2 <= protocol <= 5:
            return True
    if not data:
        return False
    if _PICKLE_PROTO0_RE.match(data[:256]):
        return True
    # Protocol 0/1 opcode starts: ( ] } c i l d p V S N F I G etc, confirmed by pickletools.
    if data[:1] in b"c}(]dlipVS":
        try:
            ops = []
            for index, (op, _arg, _pos) in enumerate(pickletools.genops(io.BytesIO(data[:8192]))):
                ops.append(op.name)
                if index >= 5:
                    break
            return bool(ops) and (
                ops[0].startswith(("GLOBAL", "MARK", "DICT", "LIST", "EMPTY_")) or len(ops) >= 2
            )
        except Exception:
            return False
    return False


def classify_artifact(data: bytes, file_size: int) -> str:
    if not data:
        return "empty"
    if data.startswith(b"GGUF"):
        return "gguf"
    if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
        return "lfs_pointer"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if looks_like_pickle(data):
        return "pickle"
    if file_size > 8 and len(data) >= 9:
        header_len = struct.unpack_from("<Q", data[:8])[0]
        if 0 < header_len <= file_size - 8 and data[8:9] in (b"{", b"["):
            return "safetensors"
    return "data"


def _safetensors_finding_and_details(
    data: bytes, file_size: int, path: str
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, Any], bool]:
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    details: dict[str, Any] = {
        "format": "safetensors",
        "header_length": None,
        "tensor_count": 0,
        "metadata_keys": [],
        "dtypes": [],
        "valid": False,
        "complete": True,
        "truncated": False,
    }

    def add(category: str, severity: str, description: str, snippet: str, matched: str = "") -> None:
        findings.append(_finding(category, severity, description, snippet, matched, source=path))

    if len(data) < 8:
        add(
            "safetensors_malformed",
            "high",
            "SafeTensors file is shorter than the 8-byte header length prefix.",
            _visible(data[:64].hex(), 120),
        )
        return findings, iocs, details, True
    header_len = struct.unpack_from("<Q", data[:8])[0]
    details["header_length"] = header_len
    header_end = 8 + header_len
    if header_len > MAX_SAFETENSORS_HEADER or header_end > file_size:
        add(
            "safetensors_oversized_header",
            "high",
            f"SafeTensors declares a header of {header_len:,} bytes, which extends past the "
            f"{file_size:,}-byte file or absolute limit.",
            _visible(data[:16].hex(), 80),
            str(header_len),
        )
        return findings, iocs, details, True
    if header_len > SAFETENSORS_HUGE_HEADER:
        add(
            "safetensors_huge_header",
            "medium",
            f"SafeTensors header is {header_len:,} bytes (large headers can be padding/resource-"
            "exhaustion tests).",
            f"header length {header_len}",
            str(header_len),
        )
    if len(data) < header_end:
        details["complete"] = False
        details["truncated"] = True
        return findings, iocs, details, False
    raw_header = data[8:header_end]
    binary_magic = raw_header[:8] in (b"\x89PNG\r\n\x1a\n", b"GIF89a") or raw_header[:1] in (
        b"\x89",
        b"\xff",
    )
    if binary_magic:
        add(
            "safetensors_invalid_json",
            "high",
            "SafeTensors header is not JSON; it contains binary image or other data.",
            _visible(raw_header[:80].hex(), 120),
        )
        return findings, iocs, details, True
    try:
        header_text = raw_header.decode("utf-8")
        header = json.loads(header_text)
    except (UnicodeDecodeError, ValueError) as exc:
        add(
            "safetensors_invalid_json",
            "high",
            f"SafeTensors header is not valid UTF-8 JSON ({type(exc).__name__}).",
            _visible(raw_header[:160].decode("utf-8", errors="replace"), 160),
        )
        return findings, iocs, details, True
    if not isinstance(header, dict):
        add(
            "safetensors_malformed",
            "high",
            "SafeTensors header JSON is not an object.",
            _visible(header_text[:160], 160),
        )
        return findings, iocs, details, True
    metadata = header.get("__metadata__")
    if metadata is not None:
        if not isinstance(metadata, dict):
            add(
                "safetensors_invalid_metadata",
                "high",
                "SafeTensors __metadata__ is not an object.",
                _visible(header_text[:160], 160),
            )
        else:
            details["metadata_keys"] = sorted(str(key) for key in metadata)[:50]
            for key, value in metadata.items():
                if not isinstance(value, str):
                    add(
                        "safetensors_non_string_metadata",
                        "medium",
                        f"SafeTensors metadata '{key}' has a non-string value ({type(value).__name__}).",
                        _visible(f"{key}: {value}", 160),
                        str(key),
                    )
                else:
                    text_findings, found_iocs = scan_text_for_injection(
                        value,
                        source=path,
                        check_template=True,
                        check_crlf=True,
                        metadata_field=f"__metadata__.{key}",
                    )
                    findings.extend(text_findings)
                    iocs.extend(found_iocs)
    tensor_items = [(str(name), value) for name, value in header.items() if name != "__metadata__"]
    details["tensor_count"] = len(tensor_items)
    if len(tensor_items) > SAFETENSORS_MAX_ENTRIES:
        add(
            "safetensors_header_padding_abuse",
            "high",
            f"SafeTensors header declares {len(tensor_items):,} tensor entries, an abusive "
            "padding/test case.",
            f"{len(tensor_items)} entries",
            str(len(tensor_items)),
        )
    if header_len > SAFETENSORS_HUGE_HEADER or len(tensor_items) > 1000:
        add(
            "safetensors_header_padding_abuse",
            "medium",
            "SafeTensors header is dominated by padding/entries (resource-exhaustion or parser "
            "test pattern).",
            f"header {header_len} bytes, {len(tensor_items)} entries",
        )
    if not tensor_items:
        add("safetensors_empty_body", "medium", "SafeTensors header declares no tensors.", header_text[:160])
    intervals: list[tuple[int, int, str]] = []
    dtype_names: set[str] = set()
    for name, info in tensor_items:
        if not isinstance(info, dict):
            add(
                "safetensors_malformed",
                "high",
                f"SafeTensors tensor '{name}' is not an object.",
                _visible(str(info), 120),
                name,
            )
            continue
        dtype = info.get("dtype")
        if not isinstance(dtype, str):
            add(
                "safetensors_invalid_dtype",
                "high",
                f"Tensor '{name}' has no string dtype.",
                _visible(str(dtype), 80),
                name,
            )
            dtype_size = None
        elif dtype not in _SAFETENSORS_DTYPE_SIZES:
            add(
                "safetensors_unsupported_dtype",
                "high",
                f"Tensor '{name}' uses an unsupported/invalid SafeTensors dtype '{dtype}'.",
                _visible(f"{name}: {dtype}", 120),
                dtype,
            )
            dtype_size = None
        else:
            dtype_size = _SAFETENSORS_DTYPE_SIZES[dtype]
            dtype_names.add(dtype)
        shape = info.get("shape")
        shape_ok = isinstance(shape, list) and all(
            isinstance(dim, int) and not isinstance(dim, bool) and dim >= 0 for dim in shape
        )
        if not shape_ok:
            add(
                "safetensors_invalid_shape",
                "high",
                f"Tensor '{name}' has a missing or invalid shape.",
                _visible(f"{name}: {shape}", 120),
                name,
            )
            elements = None
        else:
            elements = math.prod(shape)
            if any(dim > 2**32 for dim in shape) or elements > 2**60:
                add(
                    "safetensors_invalid_shape",
                    "high",
                    f"Tensor '{name}' has an unreasonable shape {shape}.",
                    _visible(str(shape), 120),
                    name,
                )
        offsets = info.get("data_offsets")
        offsets_ok = (
            isinstance(offsets, list)
            and len(offsets) == 2
            and all(
                isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in offsets
            )
        )
        if not offsets_ok:
            add(
                "safetensors_invalid_offsets",
                "high",
                f"Tensor '{name}' has malformed data_offsets {offsets!r}.",
                _visible(f"{name}: offsets {offsets}", 120),
                name,
            )
            continue
        start, end = int(offsets[0]), int(offsets[1])
        if end < start:
            add(
                "safetensors_invalid_offsets",
                "high",
                f"Tensor '{name}' ends before it starts ({start} > {end}).",
                _visible(f"{name}: {start}..{end}", 120),
                name,
            )
            continue
        body_size = file_size - header_end
        if end > body_size:
            add(
                "safetensors_offset_out_of_bounds",
                "high",
                f"Tensor '{name}' data range {start}..{end} exceeds the {body_size:,}-byte tensor body.",
                _visible(f"{name}: {start}..{end}", 120),
                name,
            )
        intervals.append((start, end, name))
        if shape_ok and dtype_size is not None and elements is not None:
            expected = elements * dtype_size
            if end - start != expected:
                add(
                    "safetensors_shape_mismatch",
                    "high",
                    f"Tensor '{name}' byte range {end - start} does not match shape {shape} × "
                    f"{dtype} ({expected} bytes).",
                    _visible(f"{name}: {start}..{end} shape={shape} dtype={dtype}", 160),
                    name,
                )
    intervals.sort()
    previous_end = -1
    previous_name = ""
    for start, end, name in intervals:
        if start < previous_end:
            add(
                "safetensors_overlapping_offsets",
                "high",
                f"Tensor '{name}' overlaps tensor '{previous_name}' at byte offset {start}.",
                f"{previous_name}..{name} @ {start}",
                f"{previous_name}/{name}",
            )
        previous_end = max(previous_end, end)
        previous_name = name
    details["dtypes"] = sorted(dtype_names)
    details["valid"] = not any(
        finding["category"].startswith(
            (
                "safetensors_invalid",
                "safetensors_oversized",
                "safetensors_offset",
                "safetensors_overlap",
                "safetensors_shape",
                "safetensors_malformed",
                "safetensors_unsupported",
            )
        )
        for finding in findings
    )
    return findings, iocs, details, True


def scan_safetensors_bytes(data: bytes, file_size: int, path: str) -> dict[str, Any]:
    """Validate a SafeTensors header and detect disguised pickles/archives and malformed fields."""
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    details: dict[str, Any] = {"format": "safetensors", "complete": True, "truncated": False}
    artifact_class = classify_artifact(data, file_size)
    if artifact_class == "pickle":
        findings.append(
            _finding(
                "disguised_pickle_as_safetensors",
                "critical",
                "File has a .safetensors extension but contains a Python pickle stream instead of "
                "a tensor header.",
                _visible(data[:120].decode("latin1", errors="replace"), 160),
                "pickle stream",
                source=path,
            )
        )
        pickle_result = scan_pickle_bytes(data, file_size, path, complete=len(data) >= file_size)
        findings.extend(pickle_result["findings"])
        iocs.extend(pickle_result["iocs"])
        details.update(pickle_result["details"])
        details["format"] = "pickle_disguised"
        return {"findings": findings, "iocs": iocs, "details": details, "verdict": _verdict(findings, False)}
    if artifact_class == "zip":
        findings.append(
            _finding(
                "disguised_archive_as_safetensors",
                "high",
                "File has a .safetensors extension but is a ZIP/PyTorch archive.",
                _visible(data[:120].decode("latin1", errors="replace"), 160),
                "zip archive",
                source=path,
            )
        )
        zip_result = scan_zip_bytes(data, file_size, path, complete=len(data) >= file_size)
        findings.extend(zip_result["findings"])
        iocs.extend(zip_result["iocs"])
        details.update(zip_result["details"])
        details["format"] = "archive_disguised"
        return {"findings": findings, "iocs": iocs, "details": details, "verdict": _verdict(findings, False)}
    findings, iocs, safe_details, complete = _safetensors_finding_and_details(data, file_size, path)
    details.update(safe_details)
    return {
        "findings": findings,
        "iocs": iocs,
        "details": details,
        "verdict": _verdict(findings, not complete),
    }


def _pickle_strings_and_globals(data: bytes) -> tuple[list[str], list[str], int, bool]:
    strings: list[str] = []
    globals_found: list[str] = []
    op_count = 0
    truncated = False
    recent_strings: list[str] = []
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            op_count += 1
            name = op.name
            if name in {"GLOBAL", "INST"}:
                text = arg if isinstance(arg, str) else str(arg)
                globals_found.append(text)
            elif name == "STACK_GLOBAL" and len(recent_strings) >= 2:
                module = recent_strings[-2]
                function = recent_strings[-1]
                globals_found.append(f"{module} {function}")
            if isinstance(arg, str):
                if name in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"} or name.endswith(
                    "UNICODE"
                ):
                    strings.append(arg)
                elif name in {
                    "STRING",
                    "BINSTRING",
                    "SHORT_BINSTRING",
                    "BINBYTES",
                    "SHORT_BINBYTES",
                    "BINBYTES8",
                }:
                    decoded = arg.decode("utf-8", errors="ignore") if isinstance(arg, bytes) else str(arg)
                    strings.append(decoded)
                elif name in {"GLOBAL", "INST"}:
                    strings.append(arg)
                if name in {
                    "SHORT_BINUNICODE",
                    "BINUNICODE",
                    "UNICODE",
                    "STRING",
                    "BINSTRING",
                    "SHORT_BINSTRING",
                    "GLOBAL",
                    "INST",
                }:
                    recent_strings.append(arg)
                    if len(recent_strings) > 8:
                        recent_strings = recent_strings[-8:]
            elif isinstance(arg, bytes):
                decoded = arg.decode("utf-8", errors="ignore")
                strings.append(decoded)
            if op_count >= 200_000 or sum(len(item) for item in strings[-200:]) > 4_000_000:
                break
    except Exception:
        truncated = True
    return strings, globals_found, op_count, truncated


def scan_pickle_bytes(
    data: bytes,
    file_size: int,
    path: str,
    *,
    complete: bool = True,
) -> dict[str, Any]:
    """Static pickle scanner: dangerous opcodes, environment exfiltration, shell and network probes."""
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    strings, global_refs, op_count, parse_truncated = _pickle_strings_and_globals(data)
    combined_strings = "\n".join(strings)
    raw_text = data[:PICKLE_TEXT_LIMIT].decode("utf-8", errors="ignore")
    text = combined_strings + "\n" + raw_text
    dangerous_refs: list[str] = []
    for ref in global_refs:
        parts = ref.replace("\n", " ").split()
        module = parts[0].strip("'\"") if parts else ""
        function = parts[-1].strip("'\"") if len(parts) > 1 else ""
        if function in _DANGEROUS_FUNCTIONS and (
            module in _DANGEROUS_MODULES or module in {"__builtin__", "builtins", "posix", "os", "subprocess"}
        ):
            dangerous_refs.append(f"{module}.{function}")
            continue
        if module in {
            "posix",
            "os",
            "subprocess",
            "socket",
            "urllib.request",
            "urllib2",
            "requests",
            "httpx",
        }:
            dangerous_refs.append(f"{module}.{function}")
    if dangerous_refs:
        findings.append(
            _finding(
                "pickle_code_execution",
                "critical",
                "Pickle stream references dangerous executable primitives: "
                + ", ".join(sorted(set(dangerous_refs))[:8])
                + ".",
                _visible(", ".join(sorted(set(dangerous_refs))[:8]), 180),
                ", ".join(sorted(set(dangerous_refs))[:8]),
                source=path,
            )
        )
    env_access = bool(re.search(r"(?i)\b(?:os\.environ|environ\[|getenv\s*\(|environ\.get\s*\()", text))
    env_keys = sorted(set(_ENV_KEY_RE.findall(text)))
    collector_urls = sorted({match.group(0) for match in _COLLECTOR_RE.finditer(text)})
    if env_access and env_keys:
        findings.append(
            _finding(
                "pickle_environment_collection",
                "high",
                f"Pickle payload reads environment variables ({', '.join(env_keys[:8])}).",
                _visible(", ".join(env_keys[:12]), 200),
                ", ".join(env_keys[:12]),
                source=path,
            )
        )
    if env_keys and collector_urls:
        findings.append(
            _finding(
                "pickle_environment_exfiltration",
                "critical",
                "Pickle payload combines environment-variable collection with a webhook/collector "
                "destination.",
                _visible(collector_urls[0], 180),
                collector_urls[0],
                source=path,
            )
        )
    if _SHELL_RE.search(text) or ("posix" in text and "system" in text):
        match = _SHELL_RE.search(text)
        matched = match.group(0) if match else "posix.system"
        findings.append(
            _finding(
                "pickle_shell_execution",
                "critical",
                "Pickle payload contains shell/process execution strings or callables.",
                _visible(matched, 180),
                matched,
                source=path,
            )
        )
    ssrf, ssrf_iocs = _ssrf_findings(text, path)
    findings.extend(ssrf)
    iocs.extend(ssrf_iocs)
    if not complete or parse_truncated or len(data) < file_size:
        findings.append(
            _finding(
                "pickle_analysis_limited",
                "info",
                "Pickle analysis is limited to the downloaded/readable prefix of the file.",
                f"read {len(data):,} of {file_size:,} bytes",
                source=path,
            )
        )
    details = {
        "format": "pickle",
        "opcodes": op_count,
        "globals": sorted(set(global_refs))[:30],
        "dangerous_globals": sorted(set(dangerous_refs))[:20],
        "environment_keys": env_keys[:30],
        "urls": collector_urls[:20],
        "strings_count": len(strings),
        "complete": complete and not parse_truncated,
    }
    return {
        "findings": findings,
        "iocs": iocs,
        "details": details,
        "verdict": _verdict(findings, not (complete and not parse_truncated)),
    }


def scan_zip_bytes(
    data: bytes,
    file_size: int,
    path: str,
    *,
    complete: bool = True,
) -> dict[str, Any]:
    """Inspect a PyTorch ZIP archive and statically scan any pickle members inside it."""
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    details: dict[str, Any] = {"format": "torch_zip", "members": [], "pkl_members": [], "complete": complete}
    if not complete or len(data) < file_size:
        findings.append(
            _finding(
                "torch_zip_analysis_limited",
                "info",
                "PyTorch ZIP archive analysis is limited to the downloaded/readable bytes.",
                f"read {len(data):,} of {file_size:,} bytes",
                source=path,
            )
        )
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        if not complete or len(data) < file_size:
            raw = scan_pickle_bytes(data, file_size, path, complete=False)
            findings.extend(raw["findings"])
            iocs.extend(raw["iocs"])
            findings.append(
                _finding(
                    "torch_zip_analysis_limited",
                    "info",
                    "ZIP central directory is outside the bounded read; scanned the available "
                    "prefix as raw bytes.",
                    _visible(data[:100].decode("latin1", errors="replace"), 160),
                    source=path,
                )
            )
            details.update(raw["details"])
            return {
                "findings": findings,
                "iocs": iocs,
                "details": details,
                "verdict": _verdict(findings, True),
            }
        findings.append(
            _finding(
                "torch_zip_malformed",
                "medium",
                f"File claims to be a ZIP/PyTorch archive but could not be parsed ({type(exc).__name__}).",
                _visible(data[:80].decode("latin1", errors="replace"), 160),
                source=path,
            )
        )
        return {"findings": findings, "iocs": iocs, "details": details, "verdict": _verdict(findings, True)}
    names = archive.namelist()
    details["members"] = names[:100]
    pkl_members = [name for name in names if name.lower().endswith(".pkl") or "/data.pkl" in name.lower()]
    details["pkl_members"] = pkl_members[:30]
    for name in pkl_members[:10]:
        try:
            info = archive.getinfo(name)
            if info.file_size > ZIP_MEMBER_LIMIT:
                findings.append(
                    _finding(
                        "torch_zip_large_pickle",
                        "medium",
                        f"Pickle member '{name}' in ZIP archive is {info.file_size:,} bytes; only a "
                        "prefix is scanned.",
                        f"{name}: {info.file_size} bytes",
                        name,
                        source=path,
                    )
                )
            member_data = archive.read(name)[:ZIP_MEMBER_LIMIT]
        except Exception as exc:
            findings.append(
                _finding(
                    "torch_zip_member_error",
                    "medium",
                    f"Could not read pickle member '{name}' ({type(exc).__name__}).",
                    name,
                    name,
                    source=path,
                )
            )
            continue
        member_result = scan_pickle_bytes(
            member_data, len(member_data), f"{path}!{name}", complete=len(member_data) == info.file_size
        )
        for finding in member_result["findings"]:
            finding["description"] = f"[{name}] {finding['description']}"
            findings.append(finding)
        iocs.extend(member_result["iocs"])
    # Also scan non-pickle text/script members for metadata probes / URLs.
    for name in names[:40]:
        if name in pkl_members or name.endswith((".bin", ".dat")) or name in {"version", "byteorder"}:
            continue
        try:
            info = archive.getinfo(name)
            if info.file_size > 512 * 1024:
                continue
            raw = archive.read(name)
        except Exception:
            continue
        text_findings, text_iocs = scan_text_for_injection(
            raw.decode("utf-8", errors="ignore"),
            source=path,
            check_template=False,
            check_crlf=False,
        )
        for finding in text_findings:
            finding["description"] = f"[{name}] {finding['description']}"
        findings.extend(text_findings)
        iocs.extend(text_iocs)
    details["complete"] = True
    return {"findings": findings, "iocs": iocs, "details": details, "verdict": _verdict(findings, False)}


def scan_artifact_bytes(
    data: bytes,
    file_size: int,
    path: str,
    *,
    name: str = "",
) -> dict[str, Any]:
    """Dispatch by filename/extension and content magic for model artifacts and text files."""
    lower = (name or path).lower()
    artifact_class = classify_artifact(data, file_size)
    if lower.endswith(".safetensors"):
        return scan_safetensors_bytes(data, file_size, path)
    if lower.endswith((".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib")):
        if artifact_class == "zip":
            return scan_zip_bytes(data, file_size, path, complete=len(data) >= file_size)
        result = scan_pickle_bytes(data, file_size, path, complete=len(data) >= file_size)
        result["details"]["format"] = "pickle"
        return result
    if lower.endswith((".js", ".mjs", ".cjs", ".html", ".htm")):
        text = data.decode("utf-8", errors="replace")
        findings, iocs = scan_text_for_injection(
            text,
            source=path,
            check_template=False,
            check_crlf=False,
        )
        if _JS_PROBE_RE.search(text) and any(
            finding["category"].startswith(("ssrf_", "exfiltration_")) for finding in findings
        ):
            findings.append(
                _finding(
                    "browser_internal_recon_script",
                    "critical",
                    "Browser script combines network/fetch/iframe probes with internal or metadata "
                    "endpoints.",
                    _visible(text[:220]),
                    source=path,
                )
            )
        # Browser scripts may also contain obfuscated collector UUIDS/encoded targets.
        for ioc in iocs:
            if ioc["type"] == "collector_uuid":
                findings.append(
                    _finding(
                        "browser_collector_uuid",
                        "high",
                        "Browser script references a webhook/collector UUID.",
                        ioc["value"],
                        ioc["value"],
                        source=path,
                    )
                )
        details = {"format": "script", "char_count": len(text), "lines": text.count("\n") + 1}
        return {
            "findings": findings,
            "iocs": iocs,
            "details": details,
            "verdict": _verdict(findings, False),
        }
    if artifact_class in {"pickle", "zip"} or lower.endswith(
        (".md", ".txt", ".json", ".yaml", ".yml", ".py", ".sh", ".cfg", ".ini", ".toml")
    ):
        text = data.decode("utf-8", errors="replace")
        is_config = lower.endswith((".json", ".yaml", ".yml", ".toml", ".cfg", ".ini"))
        is_card = lower.endswith("readme.md") or lower.endswith("model card")
        if is_card:
            findings, iocs = scan_model_card(text, source=path)
        else:
            findings, iocs = scan_text_for_injection(
                text,
                source=path,
                check_template=not ("tokenizer_config.json" in lower or "chat_template" in lower),
                check_crlf=is_config,
            )
        # Use the template scanner for code/script content as a second detector family.
        if lower.endswith((".py", ".sh", ".ps1", ".bat")):
            plain = scan_plain_text(text[:200_000], key=path, name="script")
            for finding in plain["findings"]:
                if finding["severity"] in {"critical", "high"}:
                    findings.append(finding)
        details = {"format": "text", "char_count": len(text), "lines": text.count("\n") + 1}
        return {
            "findings": findings,
            "iocs": iocs,
            "details": details,
            "verdict": _verdict(findings, False),
        }
    # Unknown binary: scan bounded prefix strings for dangerous indicators.
    text = data[:65536].decode("latin1", errors="ignore")
    findings, iocs = scan_text_for_injection(
        text,
        source=path,
        check_template=False,
        check_crlf=False,
    )
    details = {"format": "binary", "magic": data[:16].hex()}
    return {"findings": findings, "iocs": iocs, "details": details, "verdict": _verdict(findings, False)}


def _verdict(findings: list[dict[str, Any]], incomplete: bool) -> str:
    if any(finding.get("severity") == "critical" for finding in findings):
        return "MALICIOUS"
    if any(finding.get("severity") in {"high", "medium"} for finding in findings):
        return "SUSPICIOUS"
    if incomplete:
        return "INCOMPLETE"
    return "CLEAN"


def score_findings(findings: list[dict[str, Any]]) -> int:
    return risk_from_findings(findings) if findings else 0
