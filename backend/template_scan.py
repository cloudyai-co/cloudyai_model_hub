"""Jinja-like chat-template parser, syntax tree and risk scanner.

Chat templates are small Jinja programs stored in model metadata (``tokenizer.chat_template`` and
named variants) or in ``tokenizer_config.json``/``chat_template.jinja``. This module parses them
into a small AST without executing anything, then scans literal text, string constants, computed
constants and conditional branches for shell commands, Windows executables, downloaders, hidden
control characters and instructions aimed at coding agents.

The rule families follow GGUF Radar's vocabulary where practical (MIT licensed; see
``docs/derisk.md``). The parser is intentionally tolerant: malformed templates still produce a
tree and a ``syntax_anomaly`` finding instead of raising.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# AST nodes
# ---------------------------------------------------------------------------


@dataclass
class ParseIssue:
    message: str
    line: int = 1


@dataclass
class TextNode:
    text: str
    line: int


@dataclass
class OutputNode:
    expr: Expr
    raw: str
    line: int


@dataclass
class IfBranch:
    test: Expr
    body: list[Node]
    line: int
    raw: str = ""


@dataclass
class IfNode:
    branches: list[IfBranch]
    else_body: list[Node]
    line: int


@dataclass
class ForNode:
    target: str
    iterable: Expr
    test: Expr | None
    body: list[Node]
    else_body: list[Node]
    line: int
    raw: str = ""


@dataclass
class SetNode:
    target: str
    expr: Expr | None
    body: list[Node] | None
    line: int


@dataclass
class GenericNode:
    kind: str
    raw: str
    body: list[Node]
    line: int


@dataclass
class Template:
    body: list[Node]
    source: str
    errors: list[ParseIssue] = field(default_factory=list)


@dataclass
class LiteralExpr:
    value: Any
    raw: str = ""
    line: int = 0


@dataclass
class NameExpr:
    name: str
    line: int = 0


@dataclass
class AttributeExpr:
    obj: Expr
    attr: str
    line: int = 0


@dataclass
class ItemExpr:
    obj: Expr
    key: Expr
    line: int = 0


@dataclass
class CallExpr:
    func: Expr
    args: list[Expr] = field(default_factory=list)
    kwargs: dict[str, Expr] = field(default_factory=dict)
    line: int = 0


@dataclass
class FilterExpr:
    expr: Expr
    name: str
    args: list[Expr] = field(default_factory=list)
    kwargs: dict[str, Expr] = field(default_factory=dict)
    line: int = 0


@dataclass
class UnaryExpr:
    op: str
    operand: Expr
    line: int = 0


@dataclass
class BinaryExpr:
    op: str
    left: Expr
    right: Expr
    line: int = 0


@dataclass
class CompareExpr:
    left: Expr
    ops: list[tuple[str, Expr]] = field(default_factory=list)
    line: int = 0


@dataclass
class ConditionalExpr:
    true_expr: Expr
    test: Expr
    false_expr: Expr | None = None
    line: int = 0


@dataclass
class ListExpr:
    items: list[Expr] = field(default_factory=list)
    line: int = 0


@dataclass
class DictExpr:
    pairs: list[tuple[Expr, Expr]] = field(default_factory=list)
    line: int = 0


@dataclass
class TestExpr:
    expr: Expr
    name: str
    args: list[Expr] = field(default_factory=list)
    negated: bool = False
    line: int = 0


@dataclass
class UnknownExpr:
    raw: str
    line: int = 0


Node = TextNode | OutputNode | IfNode | ForNode | SetNode | GenericNode
Expr = (
    LiteralExpr
    | NameExpr
    | AttributeExpr
    | ItemExpr
    | CallExpr
    | FilterExpr
    | UnaryExpr
    | BinaryExpr
    | CompareExpr
    | ConditionalExpr
    | ListExpr
    | DictExpr
    | TestExpr
    | UnknownExpr
)

# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------


@dataclass
class _Chunk:
    kind: str  # "text", "output", "stmt", "error"
    content: str
    line: int


@dataclass
class _Tok:
    kind: str  # "name", "string", "number", "op", "eof"
    value: Any
    raw: str
    line: int


_TAG_START = re.compile(r"\{\{|\{%|\{#")
_ENDRAW_RE = re.compile(r"\{%-?\s*endraw\s*-?%\}")
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER_RE = re.compile(r"(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?")
_MULTI_OPS = ("==", "!=", "<=", ">=", "//", "**")
_TWO_CHAR_OPS = {"==", "!=", "<=", ">=", "//", "**"}


def _line_at(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _find_tag_end(source: str, start: int, close: str) -> int:
    """Find ``close`` after ``start``, ignoring it inside quoted strings."""
    index = start
    quote: str | None = None
    escaped = False
    while index < len(source):
        char = source[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif source.startswith(close, index):
            return index
        index += 1
    return -1


def _lex_chunks(source: str) -> tuple[list[_Chunk], list[ParseIssue]]:
    chunks: list[_Chunk] = []
    errors: list[ParseIssue] = []
    pos = 0
    strip_next = False
    while pos < len(source):
        match = _TAG_START.search(source, pos)
        if match is None:
            text = source[pos:]
            if strip_next:
                text = text.lstrip()
            if text:
                chunks.append(_Chunk("text", text, _line_at(source, pos)))
            break
        text = source[pos : match.start()]
        if strip_next:
            text = text.lstrip()
            strip_next = False
        tag_start = match.start()
        opener = match.group(0)
        close = {"{{": "}}", "{%": "%}", "{#": "#}"}[opener]
        trim_left = source.startswith(opener[0] + "-", tag_start)
        content_start = tag_start + 2 + (1 if trim_left else 0)
        if opener == "{#":
            end = source.find("#}", content_start)
            if end < 0:
                errors.append(ParseIssue("Unclosed Jinja comment", _line_at(source, tag_start)))
                if text:
                    chunks.append(_Chunk("text", text, _line_at(source, pos)))
                break
            trim_right = source[end - 1 : end] == "-"
            content_end = end - 1 if trim_right else end
            new_pos = end + 2
        else:
            end = _find_tag_end(source, content_start, close)
            if end < 0:
                errors.append(
                    ParseIssue(f"Unclosed Jinja tag; expected {close}", _line_at(source, tag_start))
                )
                if text:
                    chunks.append(_Chunk("text", text, _line_at(source, pos)))
                chunks.append(_Chunk("error", source[tag_start:], _line_at(source, tag_start)))
                break
            trim_right = source[end - 1 : end] == "-"
            content_end = end - 1 if trim_right else end
            new_pos = end + 2
        if trim_left:
            text = text.rstrip()
        if text:
            chunks.append(_Chunk("text", text, _line_at(source, pos)))
        content = source[content_start:content_end].strip()
        raw_content = source[content_start:content_end]
        line = _line_at(source, tag_start)
        if opener == "{#":
            pass
        elif opener == "{{":
            chunks.append(_Chunk("output", raw_content.strip(), line))
        else:
            # Keep the original statement content for unknown tags, but use trimmed content.
            keyword = content.split(None, 1)[0] if content else ""
            if keyword == "raw":
                end_raw = _ENDRAW_RE.search(source, new_pos)
                if end_raw is None:
                    errors.append(ParseIssue("Unclosed {% raw %} block", line))
                    chunks.append(_Chunk("text", source[new_pos:], _line_at(source, new_pos)))
                    break
                raw_text = source[new_pos : end_raw.start()]
                if raw_text:
                    chunks.append(_Chunk("text", raw_text, _line_at(source, new_pos)))
                # Account for whitespace trim on the closing raw tag.
                trim_right = end_raw.group(0).startswith("{%-")
                strip_next = trim_right
                new_pos = end_raw.end()
            else:
                chunks.append(_Chunk("stmt", content, line))
        strip_next = trim_right
        pos = new_pos
    return chunks, errors


def _decode_string(raw: str, quote: str) -> str:
    body = raw[1:-1] if len(raw) >= 2 and raw[-1] == quote else raw[1:]
    out: list[str] = []
    index = 0
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
        "\\": "\\",
        "'": "'",
        '"': '"',
        "0": "\0",
    }
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.append(char)
            index += 1
            continue
        nxt = body[index + 1]
        if nxt in escapes:
            out.append(escapes[nxt])
            index += 2
        elif nxt == "x" and index + 4 <= len(body):
            try:
                out.append(chr(int(body[index + 2 : index + 4], 16)))
                index += 4
            except ValueError:
                out.append(nxt)
                index += 2
        elif nxt == "u" and index + 6 <= len(body):
            try:
                out.append(chr(int(body[index + 2 : index + 6], 16)))
                index += 6
            except ValueError:
                out.append(nxt)
                index += 2
        elif nxt == "U" and index + 10 <= len(body):
            try:
                out.append(chr(int(body[index + 2 : index + 10], 16)))
                index += 10
            except ValueError:
                out.append(nxt)
                index += 2
        elif nxt == "\n":
            index += 2
        else:
            out.append(nxt)
            index += 2
    return "".join(out)


def _lex_expr(content: str, line: int) -> list[_Tok]:
    tokens: list[_Tok] = []
    index = 0
    length = len(content)
    current_line = line
    while index < length:
        char = content[index]
        if char in " \t\r\n":
            if char == "\n":
                current_line += 1
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            start = index
            index += 1
            escaped = False
            while index < length:
                c = content[index]
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    index += 1
                    break
                index += 1
            raw = content[start:index]
            tokens.append(_Tok("string", _decode_string(raw, quote), raw, current_line))
            continue
        number = _NUMBER_RE.match(content, index)
        if number:
            raw = number.group(0)
            try:
                value: Any = float(raw) if any(c in raw for c in ".eE") else int(raw)
            except ValueError:
                value = raw
            tokens.append(_Tok("number", value, raw, current_line))
            index = number.end()
            continue
        word = _WORD_RE.match(content, index)
        if word:
            raw = word.group(0)
            tokens.append(_Tok("name", raw, raw, current_line))
            index = word.end()
            continue
        matched_multi = next((op for op in _MULTI_OPS if content.startswith(op, index)), None)
        if matched_multi:
            tokens.append(_Tok("op", matched_multi, matched_multi, current_line))
            index += len(matched_multi)
            continue
        tokens.append(_Tok("op", char, char, current_line))
        index += 1
    tokens.append(_Tok("eof", "", "", current_line))
    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_COMPARE_WORDS = {"in", "is"}
_COMPARE_SYMBOLS = {"==", "!=", "<", "<=", ">", ">="}
_PAIRED = {
    "macro": "endmacro",
    "filter": "endfilter",
    "block": "endblock",
    "with": "endwith",
    "autoescape": "endautoescape",
    "call": "endcall",
    "apply": "endapply",
    "trans": "endtrans",
    "set": "endset",
}


class _ExprParser:
    def __init__(self, tokens: list[_Tok], errors: list[ParseIssue]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.errors = errors

    def peek(self, offset: int = 0) -> _Tok:
        index = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[index]

    def advance(self) -> _Tok:
        tok = self.peek()
        if tok.kind != "eof":
            self.pos += 1
        return tok

    def at(self, value: str) -> bool:
        tok = self.peek()
        return tok.kind in {"op", "name"} and tok.value == value

    def accept(self, value: str) -> _Tok | None:
        if self.at(value):
            return self.advance()
        return None

    def expect(self, value: str) -> _Tok | None:
        if self.at(value):
            return self.advance()
        tok = self.peek()
        message = f"Expected '{value}' in expression, found {tok.raw or 'end'}"
        self.errors.append(ParseIssue(message, tok.line))
        return None

    def parse(self) -> Expr:
        expr = self.parse_expression()
        if self.peek().kind != "eof":
            tok = self.peek()
            self.errors.append(ParseIssue(f"Unexpected token {tok.raw!r} in expression", tok.line))
            while self.peek().kind != "eof":
                self.advance()
        return expr

    def parse_expression(self) -> Expr:
        return self.parse_conditional()

    def parse_conditional(self) -> Expr:
        expr = self.parse_or()
        if self.accept("if"):
            line = expr_line(expr)
            test = self.parse_or()
            false_expr = None
            if self.accept("else"):
                false_expr = self.parse_conditional()
            return ConditionalExpr(expr, test, false_expr, line)
        return expr

    def parse_or(self) -> Expr:
        expr = self.parse_and()
        while self.accept("or"):
            right = self.parse_and()
            expr = BinaryExpr("or", expr, right, expr_line(expr))
        return expr

    def parse_and(self) -> Expr:
        expr = self.parse_not()
        while self.accept("and"):
            right = self.parse_not()
            expr = BinaryExpr("and", expr, right, expr_line(expr))
        return expr

    def parse_not(self) -> Expr:
        tok = self.accept("not")
        if tok:
            return UnaryExpr("not", self.parse_not(), tok.line)
        return self.parse_compare()

    def parse_compare(self) -> Expr:
        left = self.parse_concat()
        ops: list[tuple[str, Expr]] = []
        while True:
            tok = self.peek()
            if tok.kind == "op" and tok.value in _COMPARE_SYMBOLS:
                self.advance()
                ops.append((str(tok.value), self.parse_concat()))
                continue
            if tok.kind == "name" and tok.value == "in":
                self.advance()
                ops.append(("in", self.parse_concat()))
                continue
            if tok.kind == "name" and tok.value == "not" and self.peek(1).value == "in":
                self.advance()
                self.advance()
                ops.append(("not in", self.parse_concat()))
                continue
            if tok.kind == "name" and tok.value == "is":
                self.advance()
                negated = bool(self.accept("not"))
                name_tok = self.peek()
                if name_tok.kind == "name":
                    self.advance()
                    test_name = str(name_tok.value)
                    args: list[Expr] = []
                    if self.peek().value == "(":
                        _, args, _ = self.parse_call_args()
                    if not ops:
                        left = TestExpr(left, test_name, args, negated, tok.line)
                    else:
                        # Chained tests are rare; keep the information as a comparison.
                        ops.append(("not is" if negated else "is", NameExpr(test_name, tok.line)))
                else:
                    self.errors.append(ParseIssue("Expected a test name after 'is'", tok.line))
                continue
            break
        if not ops:
            return left
        return CompareExpr(left, ops, expr_line(left))

    def parse_concat(self) -> Expr:
        expr = self.parse_add()
        while self.accept("~"):
            right = self.parse_add()
            expr = BinaryExpr("~", expr, right, expr_line(expr))
        return expr

    def parse_add(self) -> Expr:
        expr = self.parse_mul()
        while self.peek().value in {"+", "-"} and self.peek().kind == "op":
            op = str(self.advance().value)
            right = self.parse_mul()
            expr = BinaryExpr(op, expr, right, expr_line(expr))
        return expr

    def parse_mul(self) -> Expr:
        expr = self.parse_unary()
        while self.peek().value in {"*", "/", "//", "%"} and self.peek().kind == "op":
            op = str(self.advance().value)
            right = self.parse_unary()
            expr = BinaryExpr(op, expr, right, expr_line(expr))
        return expr

    def parse_unary(self) -> Expr:
        tok = self.peek()
        if tok.kind == "op" and tok.value in {"+", "-"}:
            self.advance()
            return UnaryExpr(str(tok.value), self.parse_unary(), tok.line)
        return self.parse_power()

    def parse_power(self) -> Expr:
        expr = self.parse_filter()
        if self.peek().kind == "op" and self.peek().value == "**":
            tok = self.advance()
            right = self.parse_unary()
            return BinaryExpr("**", expr, right, tok.line)
        return expr

    def parse_filter(self) -> Expr:
        expr = self.parse_postfix()
        while self.peek().kind == "op" and self.peek().value == "|":
            self.advance()
            name_tok = self.peek()
            name = "unknown"
            if name_tok.kind == "name":
                self.advance()
                name = str(name_tok.value)
                # Dotted filter names are unusual, but do not derail the parser.
                while self.peek().value == "." and self.peek(1).kind == "name":
                    self.advance()
                    name += "." + str(self.advance().value)
            else:
                self.errors.append(ParseIssue("Expected a filter name after '|'", name_tok.line))
            args: list[Expr] = []
            kwargs: dict[str, Expr] = {}
            if self.peek().value == "(":
                _, args, kwargs = self.parse_call_args()
            expr = FilterExpr(expr, name, args, kwargs, expr_line(expr))
        return expr

    def parse_postfix(self) -> Expr:
        expr = self.parse_primary()
        while True:
            tok = self.peek()
            if tok.value == "." and tok.kind == "op":
                self.advance()
                attr = self.peek()
                if attr.kind in {"name", "number"}:
                    self.advance()
                    expr = AttributeExpr(expr, str(attr.value), expr_line(expr))
                else:
                    self.errors.append(ParseIssue("Expected an attribute name after '.'", tok.line))
                    break
            elif tok.value == "[" and tok.kind == "op":
                self.advance()
                key = self.parse_expression()
                self.expect("]")
                expr = ItemExpr(expr, key, expr_line(expr))
            elif tok.value == "(" and tok.kind == "op":
                _, args, kwargs = self.parse_call_args()
                expr = CallExpr(expr, args, kwargs, expr_line(expr))
            else:
                break
        return expr

    def parse_call_args(self) -> tuple[_Tok | None, list[Expr], dict[str, Expr]]:
        opener = self.expect("(")
        args: list[Expr] = []
        kwargs: dict[str, Expr] = {}
        while not self.at(")") and self.peek().kind != "eof":
            if self.peek().value in {"*", "**"} and self.peek().kind == "op":
                self.advance()
                self.parse_expression()
            elif self.peek().kind == "name" and self.peek(1).kind == "op" and self.peek(1).value == "=":
                name = str(self.advance().value)
                self.advance()
                kwargs[name] = self.parse_expression()
            else:
                args.append(self.parse_expression())
            if not self.accept(","):
                break
        self.expect(")")
        return opener, args, kwargs

    def parse_primary(self) -> Expr:
        tok = self.peek()
        if tok.kind == "string":
            self.advance()
            return LiteralExpr(tok.value, tok.raw, tok.line)
        if tok.kind == "number":
            self.advance()
            return LiteralExpr(tok.value, tok.raw, tok.line)
        if tok.kind == "name":
            self.advance()
            lowered = str(tok.value).lower()
            if lowered == "true":
                return LiteralExpr(True, tok.raw, tok.line)
            if lowered == "false":
                return LiteralExpr(False, tok.raw, tok.line)
            if lowered == "none":
                return LiteralExpr(None, tok.raw, tok.line)
            return NameExpr(str(tok.value), tok.line)
        if tok.kind == "op" and tok.value == "(":
            self.advance()
            items: list[Expr] = []
            while not self.at(")") and self.peek().kind != "eof":
                items.append(self.parse_expression())
                if not self.accept(","):
                    break
            self.expect(")")
            if len(items) == 1:
                return items[0]
            return ListExpr(items, tok.line)
        if tok.kind == "op" and tok.value == "[":
            self.advance()
            items = []
            while not self.at("]") and self.peek().kind != "eof":
                items.append(self.parse_expression())
                if not self.accept(","):
                    break
            self.expect("]")
            return ListExpr(items, tok.line)
        if tok.kind == "op" and tok.value == "{":
            self.advance()
            pairs: list[tuple[Expr, Expr]] = []
            while not self.at("}") and self.peek().kind != "eof":
                key = self.parse_expression()
                if self.accept(":"):
                    pairs.append((key, self.parse_expression()))
                else:
                    pairs.append((key, key))
                if not self.accept(","):
                    break
            self.expect("}")
            return DictExpr(pairs, tok.line)
        raw = tok.raw or "end of expression"
        if tok.kind != "eof":
            self.advance()
        self.errors.append(ParseIssue(f"Unexpected token {raw!r}", tok.line))
        return UnknownExpr(raw, tok.line)


def expr_line(expr: Expr) -> int:
    return int(getattr(expr, "line", 0) or 0)


def _parse_expr(content: str, line: int, errors: list[ParseIssue]) -> Expr:
    tokens = _lex_expr(content, line)
    if len(tokens) == 1:
        return UnknownExpr("", line)
    return _ExprParser(tokens, errors).parse()


def _keyword(content: str) -> str:
    return content.split(None, 1)[0] if content.strip() else ""


def _rest(content: str) -> str:
    parts = content.split(None, 1)
    return parts[1] if len(parts) > 1 else ""


class _TemplateParser:
    def __init__(self, chunks: list[_Chunk], errors: list[ParseIssue]) -> None:
        self.chunks = chunks
        self.pos = 0
        self.errors = errors

    def peek(self) -> _Chunk | None:
        return self.chunks[self.pos] if self.pos < len(self.chunks) else None

    def advance(self) -> _Chunk:
        chunk = self.chunks[self.pos]
        self.pos += 1
        return chunk

    def parse(self) -> list[Node]:
        nodes, stop = self.parse_body(set())
        if stop is not None:
            keyword, chunk = stop
            self.errors.append(ParseIssue(f"Unexpected {{% {keyword} %}}", chunk.line))
        return nodes

    def parse_body(self, stops: set[str]) -> tuple[list[Node], tuple[str, _Chunk] | None]:
        nodes: list[Node] = []
        while self.pos < len(self.chunks):
            chunk = self.chunks[self.pos]
            if chunk.kind == "text":
                self.advance()
                nodes.append(TextNode(chunk.content, chunk.line))
                continue
            if chunk.kind == "error":
                self.advance()
                message = f"Unparsed template fragment: {chunk.content[:60]}"
                self.errors.append(ParseIssue(message, chunk.line))
                continue
            if chunk.kind == "output":
                self.advance()
                raw = chunk.content
                if not raw.strip():
                    self.errors.append(ParseIssue("Empty {{ }} output tag", chunk.line))
                    nodes.append(OutputNode(UnknownExpr("", chunk.line), raw, chunk.line))
                else:
                    nodes.append(OutputNode(_parse_expr(raw, chunk.line, self.errors), raw, chunk.line))
                continue
            keyword = _keyword(chunk.content)
            if keyword in stops:
                self.advance()
                return nodes, (keyword, chunk)
            if keyword in {"endif", "endfor", "endset", "elif", "else"} or keyword.startswith("end"):
                self.advance()
                self.errors.append(ParseIssue(f"Unexpected {{% {keyword} %}}", chunk.line))
                continue
            self.advance()
            node = self.parse_statement(chunk, keyword)
            if isinstance(node, list):
                nodes.extend(node)
            elif node is not None:
                nodes.append(node)
        return nodes, None

    def parse_statement(self, chunk: _Chunk, keyword: str) -> Node | list[Node] | None:
        content = chunk.content
        line = chunk.line
        if keyword == "if":
            return self.parse_if(chunk)
        if keyword == "for":
            return self.parse_for(chunk)
        if keyword == "set":
            return self.parse_set(chunk)
        if keyword in {"include", "import", "from", "extends", "do", "break", "continue", "debug"}:
            return GenericNode(keyword, content, [], line)
        if keyword in _PAIRED and keyword != "set":
            end_keyword = _PAIRED[keyword]
            body, stop = self.parse_body({end_keyword})
            if stop is None:
                self.errors.append(ParseIssue(f"Unclosed {{% {keyword} %}} block", line))
            return GenericNode(keyword, content, body, line)
        if keyword in {"endif", "endfor", "elif", "else"}:
            self.errors.append(ParseIssue(f"Unexpected {{% {keyword} %}}", line))
            return None
        if keyword.startswith("end"):
            self.errors.append(ParseIssue(f"Unexpected {{% {keyword} %}}", line))
            return None
        return GenericNode(keyword or "unknown", content, [], line)

    def parse_if(self, chunk: _Chunk) -> IfNode:
        branches: list[IfBranch] = []
        line = chunk.line
        condition_text = _rest(chunk.content)
        test = _parse_expr(condition_text, line, self.errors) if condition_text else UnknownExpr("", line)
        body, stop = self.parse_body({"elif", "else", "endif"})
        branches.append(IfBranch(test, body, line, condition_text))
        else_body: list[Node] = []
        while stop is not None:
            keyword, stop_chunk = stop
            if keyword == "elif":
                test_text = _rest(stop_chunk.content)
                test = (
                    _parse_expr(test_text, stop_chunk.line, self.errors)
                    if test_text
                    else UnknownExpr("", stop_chunk.line)
                )
                body, stop = self.parse_body({"elif", "else", "endif"})
                branches.append(IfBranch(test, body, stop_chunk.line, test_text))
            elif keyword == "else":
                else_body, stop = self.parse_body({"elif", "endif"})
            else:  # endif
                stop = None
        if stop is None and (not self.chunks or self.pos >= len(self.chunks)):
            # We only report unclosed blocks when the parser actually hit EOF while waiting.
            # parse_body returns None both after endif and at EOF, so check the last consumed tag.
            last = self.chunks[self.pos - 1] if self.pos else None
            if last is None or _keyword(last.content) != "endif":
                self.errors.append(ParseIssue("Unclosed {% if %} block", line))
        return IfNode(branches, else_body, line)

    def parse_for(self, chunk: _Chunk) -> ForNode:
        line = chunk.line
        tokens = _lex_expr(_rest(chunk.content), line)
        parser = _ExprParser(tokens, self.errors)
        target_parts: list[str] = []
        # Collect target names until the `in` keyword.
        while parser.peek().kind != "eof" and not (
            parser.peek().kind == "name" and parser.peek().value == "in"
        ):
            tok = parser.advance()
            if tok.kind == "name":
                target_parts.append(str(tok.value))
            elif tok.kind == "op" and tok.value in {"(", ")", ","}:
                continue
            else:
                parser.errors.append(ParseIssue(f"Invalid for-loop target {tok.raw!r}", tok.line))
        if not parser.accept("in"):
            parser.errors.append(ParseIssue("Expected 'in' in for tag", line))
            iterable: Expr = UnknownExpr("", line)
            test = None
        else:
            iterable = parser.parse_expression()
            test = None
            if parser.at("if"):
                parser.advance()
                test = parser.parse_expression()
            if parser.peek().kind != "eof":
                parser.errors.append(ParseIssue(f"Unexpected token {parser.peek().raw!r} in for tag", line))
        body, stop = self.parse_body({"else", "endfor"})
        else_body: list[Node] = []
        closed = False
        if stop is not None:
            keyword, stop_chunk = stop
            if keyword == "else":
                else_body, stop = self.parse_body({"endfor"})
                if stop is not None:
                    closed = True
            else:
                closed = True
        if not closed:
            self.errors.append(ParseIssue("Unclosed {% for %} block", line))
        return ForNode(
            "".join(target_parts) or "item",
            iterable,
            test,
            body,
            else_body,
            line,
            _rest(chunk.content),
        )

    def parse_set(self, chunk: _Chunk) -> SetNode:
        line = chunk.line
        rest = _rest(chunk.content)
        tokens = _lex_expr(rest, line)
        assign_index = next(
            (i for i, tok in enumerate(tokens) if tok.kind == "op" and tok.value == "="), None
        )
        if assign_index is not None:
            target = "".join(str(tok.value) for tok in tokens[:assign_index])
            expr_tokens = tokens[assign_index + 1 :]
            parser = _ExprParser(expr_tokens, self.errors)
            expr = parser.parse()
            return SetNode(target or "value", expr, None, line)
        body, stop = self.parse_body({"endset"})
        closed = stop is not None and stop[0] == "endset"
        if not closed:
            self.errors.append(ParseIssue("Unclosed {% set %} block", line))
        target = "".join(str(tok.value) for tok in tokens if tok.kind == "name") or "value"
        return SetNode(target, None, body, line)


def parse_template(source: str) -> Template:
    """Parse a Jinja-like chat template into an AST. Never executes the template."""
    text = source if isinstance(source, str) else str(source or "")
    chunks, errors = _lex_chunks(text)
    parser = _TemplateParser(chunks, errors)
    body = parser.parse()
    # De-duplicate adjacent parse issues; malformed input can otherwise report the same problem twice.
    seen: set[tuple[str, int]] = set()
    unique: list[ParseIssue] = []
    for issue in errors:
        key = (issue.message, issue.line)
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return Template(body=body, source=text, errors=unique[:20])


# ---------------------------------------------------------------------------
# AST utilities
# ---------------------------------------------------------------------------


def iter_exprs(expr: Expr) -> list[Expr]:
    """All sub-expressions, parents before children."""
    if isinstance(expr, (LiteralExpr, NameExpr, UnknownExpr)):
        return [expr]
    if isinstance(expr, AttributeExpr):
        return [expr, *iter_exprs(expr.obj)]
    if isinstance(expr, ItemExpr):
        return [expr, *iter_exprs(expr.obj), *iter_exprs(expr.key)]
    if isinstance(expr, CallExpr):
        out: list[Expr] = [expr, *iter_exprs(expr.func)]
        for arg in expr.args:
            out.extend(iter_exprs(arg))
        for arg in expr.kwargs.values():
            out.extend(iter_exprs(arg))
        return out
    if isinstance(expr, FilterExpr):
        out = [expr, *iter_exprs(expr.expr)]
        for arg in expr.args:
            out.extend(iter_exprs(arg))
        for arg in expr.kwargs.values():
            out.extend(iter_exprs(arg))
        return out
    if isinstance(expr, UnaryExpr):
        return [expr, *iter_exprs(expr.operand)]
    if isinstance(expr, BinaryExpr):
        return [expr, *iter_exprs(expr.left), *iter_exprs(expr.right)]
    if isinstance(expr, CompareExpr):
        out = [expr, *iter_exprs(expr.left)]
        for _, rhs in expr.ops:
            out.extend(iter_exprs(rhs))
        return out
    if isinstance(expr, ConditionalExpr):
        out = [expr, *iter_exprs(expr.true_expr), *iter_exprs(expr.test)]
        if expr.false_expr is not None:
            out.extend(iter_exprs(expr.false_expr))
        return out
    if isinstance(expr, ListExpr):
        out = [expr]
        for item in expr.items:
            out.extend(iter_exprs(item))
        return out
    if isinstance(expr, DictExpr):
        out = [expr]
        for key, value in expr.pairs:
            out.extend(iter_exprs(key))
            out.extend(iter_exprs(value))
        return out
    if isinstance(expr, TestExpr):
        out = [expr, *iter_exprs(expr.expr)]
        for arg in expr.args:
            out.extend(iter_exprs(arg))
        return out
    return [expr]


def expr_to_source(expr: Expr) -> str:
    """A compact, readable rendering of an expression (used for AST summaries and diffs)."""
    if isinstance(expr, LiteralExpr):
        if isinstance(expr.value, str):
            return repr(expr.value)
        return str(expr.value)
    if isinstance(expr, NameExpr):
        return expr.name
    if isinstance(expr, AttributeExpr):
        return f"{expr_to_source(expr.obj)}.{expr.attr}"
    if isinstance(expr, ItemExpr):
        return f"{expr_to_source(expr.obj)}[{expr_to_source(expr.key)}]"
    if isinstance(expr, CallExpr):
        args = [expr_to_source(arg) for arg in expr.args]
        args.extend(f"{key}={expr_to_source(value)}" for key, value in expr.kwargs.items())
        return f"{expr_to_source(expr.func)}({', '.join(args)})"
    if isinstance(expr, FilterExpr):
        args = [expr_to_source(arg) for arg in expr.args]
        args.extend(f"{key}={expr_to_source(value)}" for key, value in expr.kwargs.items())
        suffix = f"({', '.join(args)})" if args else ""
        return f"{expr_to_source(expr.expr)} | {expr.name}{suffix}"
    if isinstance(expr, UnaryExpr):
        return f"{expr.op} {expr_to_source(expr.operand)}"
    if isinstance(expr, BinaryExpr):
        return f"{expr_to_source(expr.left)} {expr.op} {expr_to_source(expr.right)}"
    if isinstance(expr, CompareExpr):
        parts = [expr_to_source(expr.left)]
        for op, rhs in expr.ops:
            parts.append(op)
            parts.append(expr_to_source(rhs))
        return " ".join(parts)
    if isinstance(expr, ConditionalExpr):
        suffix = f" else {expr_to_source(expr.false_expr)}" if expr.false_expr is not None else ""
        return f"{expr_to_source(expr.true_expr)} if {expr_to_source(expr.test)}{suffix}"
    if isinstance(expr, ListExpr):
        return f"[{', '.join(expr_to_source(item) for item in expr.items)}]"
    if isinstance(expr, DictExpr):
        pairs = ", ".join(f"{expr_to_source(k)}: {expr_to_source(v)}" for k, v in expr.pairs)
        return "{" + pairs + "}"
    if isinstance(expr, TestExpr):
        neg = " not" if expr.negated else ""
        args = f"({', '.join(expr_to_source(arg) for arg in expr.args)})" if expr.args else ""
        return f"{expr_to_source(expr.expr)} is{neg} {expr.name}{args}"
    if isinstance(expr, UnknownExpr):
        return expr.raw
    return str(expr)


def _walk_nodes(nodes: list[Node], visit: Any, depth: int = 0) -> int:
    """Walk nodes depth-first, calling ``visit(node, depth)``. Returns the maximum depth."""
    max_depth = depth
    for node in nodes:
        visit(node, depth)
        if isinstance(node, IfNode):
            for branch in node.branches:
                visit(branch.test, depth + 1)
                max_depth = max(max_depth, _walk_nodes(branch.body, visit, depth + 1))
            max_depth = max(max_depth, _walk_nodes(node.else_body, visit, depth + 1))
        elif isinstance(node, ForNode):
            if node.test is not None:
                visit(node.test, depth + 1)
            max_depth = max(max_depth, _walk_nodes(node.body, visit, depth + 1))
            max_depth = max(max_depth, _walk_nodes(node.else_body, visit, depth + 1))
        elif isinstance(node, SetNode):
            if node.body is not None:
                max_depth = max(max_depth, _walk_nodes(node.body, visit, depth + 1))
        elif isinstance(node, GenericNode):
            max_depth = max(max_depth, _walk_nodes(node.body, visit, depth + 1))
    return max_depth


def ast_summary(template: Template) -> dict[str, Any]:
    """Count nodes and expressions in a parsed template for API and report display."""
    node_counts: Counter[str] = Counter()
    expr_counts: Counter[str] = Counter()

    def visit(item: Any, _depth: int) -> None:
        if isinstance(item, Expr):
            expr_counts[type(item).__name__.removesuffix("Expr")] += 1
            return
        node_counts[type(item).__name__.removesuffix("Node")] += 1

    max_depth = _walk_nodes(template.body, visit, 0)

    # Count expressions embedded in output/set nodes as well.
    def scan_expr(expr: Expr | None) -> None:
        if expr is None:
            return
        for sub in iter_exprs(expr):
            expr_counts[type(sub).__name__.removesuffix("Expr")] += 1

    def scan_nodes(nodes: list[Node]) -> None:
        for node in nodes:
            if isinstance(node, OutputNode):
                scan_expr(node.expr)
            elif isinstance(node, SetNode):
                scan_expr(node.expr)
                if node.body:
                    scan_nodes(node.body)
            elif isinstance(node, IfNode):
                for branch in node.branches:
                    scan_expr(branch.test)
                    scan_nodes(branch.body)
                scan_nodes(node.else_body)
            elif isinstance(node, ForNode):
                scan_expr(node.iterable)
                scan_expr(node.test)
                scan_nodes(node.body)
                scan_nodes(node.else_body)
            elif isinstance(node, GenericNode):
                scan_nodes(node.body)

    def count_only(item: Any, _depth: int) -> None:
        if not isinstance(item, Expr) and type(item).__name__.endswith("Expr"):
            return
        if type(item).__name__.endswith("Expr"):
            return
        node_counts[type(item).__name__.removesuffix("Node")] += 1

    # Re-run the node counter without counting expressions passed alongside nodes.
    node_counts.clear()
    max_depth = _walk_nodes(template.body, count_only, 0)
    scan_nodes(template.body)
    return {
        "node_count": sum(node_counts.values()),
        "expression_count": sum(expr_counts.values()),
        "max_depth": max_depth,
        "node_types": dict(sorted(node_counts.items())),
        "expression_types": dict(sorted(expr_counts.items())),
        "parse_ok": not template.errors,
        "errors": [{"line": issue.line, "message": issue.message} for issue in template.errors],
    }


# ---------------------------------------------------------------------------
# Constant folding and string extraction
# ---------------------------------------------------------------------------

_COMMON_TRIGGER_WORDS = {
    "user",
    "assistant",
    "system",
    "tool",
    "tools",
    "content",
    "role",
    "true",
    "false",
    "none",
    "null",
    "text",
    "string",
    "default",
    "message",
    "messages",
    "prompt",
    "yes",
    "no",
}


def _const_eval(expr: Expr, env: dict[str, list[str] | None]) -> list[str] | None:
    """Evaluate an expression to a small list of constant strings, or ``None`` if unknown."""
    if isinstance(expr, LiteralExpr):
        if isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr.value, (int, float)) and not isinstance(expr.value, bool):
            return [str(expr.value)]
        return None
    if isinstance(expr, NameExpr):
        return env.get(expr.name)
    if isinstance(expr, BinaryExpr):
        left = _const_eval(expr.left, env)
        right = _const_eval(expr.right, env)
        if left is None or right is None:
            return None
        if expr.op in {"+", "~"}:
            return [a + b for a in left[:8] for b in right[:8]][:16]
        if expr.op == "*":
            out: list[str] = []
            for a in left[:8]:
                for b in right[:8]:
                    if b.isdigit() and int(b) <= 16:
                        out.append(a * int(b))
                    else:
                        out.append(a + b)
            return out[:16]
        return None
    if isinstance(expr, ListExpr):
        values: list[str] = []
        for item in expr.items:
            evaluated = _const_eval(item, env)
            if evaluated is None or len(evaluated) != 1:
                return None
            values.append(evaluated[0])
        return values
    if isinstance(expr, FilterExpr):
        base = _const_eval(expr.expr, env)
        if base is None:
            return None
        args = [_const_eval(arg, env) for arg in expr.args]
        first_arg = args[0][0] if args and args[0] else None
        if expr.name == "join":
            sep = first_arg if first_arg is not None else ""
            if len(base) > 1:
                return [sep.join(base)]
            if len(base) == 1:
                return base
            return [""]
        if expr.name in {"lower", "upper", "trim", "capitalize", "title", "string"}:
            out = []
            for value in base[:8]:
                if expr.name == "lower":
                    out.append(value.lower())
                elif expr.name == "upper":
                    out.append(value.upper())
                elif expr.name == "trim":
                    out.append(value.strip())
                elif expr.name == "capitalize":
                    out.append(value.capitalize())
                elif expr.name == "title":
                    out.append(value.title())
                else:
                    out.append(value)
            return out
        if expr.name == "reverse":
            return [value[::-1] for value in base[:8]]
        if expr.name == "replace" and len(args) >= 2 and args[0] and args[1]:
            return [value.replace(args[0][0], args[1][0]) for value in base[:8]]
        if expr.name == "default" and first_arg is not None:
            return base
        if expr.name in {"list", "first", "last"}:
            return base
        return None
    if isinstance(expr, CallExpr):
        if isinstance(expr.func, NameExpr) and expr.func.name == "range":
            nums = [_const_eval(arg, env) for arg in expr.args]
            if all(item and len(item) == 1 and item[0].lstrip("-").isdigit() for item in nums):
                values = [int(item[0]) for item in nums if item]
                try:
                    return [str(n) for n in range(*values)][:16]
                except ValueError:
                    return None
        return None
    if isinstance(expr, ConditionalExpr):
        # Scan both branches; the condition is not evaluated.
        true_vals = _const_eval(expr.true_expr, env) or []
        false_vals = _const_eval(expr.false_expr, env) if expr.false_expr else []
        return (true_vals + (false_vals or []))[:16]
    return None


@dataclass
class _Candidate:
    text: str
    line: int
    node: str
    source: str  # "text", "literal", "computed", "skeleton"
    conditional: bool = False


def _collect_literals(expr: Expr) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for sub in iter_exprs(expr):
        if isinstance(sub, LiteralExpr) and isinstance(sub.value, str):
            out.append((sub.value, sub.line or expr_line(expr)))
    return out


def _mentions_message_content(expr: Expr) -> bool:
    """True when an expression reads message content or the messages list."""
    source = expr_to_source(expr).lower()
    if re.search(r"\b(?:content|messages?|prompt|conversation|user_input|input_text)\b", source):
        return True
    for sub in iter_exprs(expr):
        if isinstance(sub, NameExpr) and sub.name.lower() in {"content", "messages", "message", "prompt"}:
            return True
        if isinstance(sub, AttributeExpr) and sub.attr.lower() in {"content", "messages", "prompt"}:
            return True
    return False


def _trigger_literals(test: Expr) -> list[str]:
    """String constants used in a test that inspects message content."""
    if not _mentions_message_content(test):
        return []
    literals: list[str] = []
    for sub in iter_exprs(test):
        if isinstance(sub, LiteralExpr) and isinstance(sub.value, str):
            value = sub.value
            if (
                value.strip()
                and value.strip().lower() not in _COMMON_TRIGGER_WORDS
                and len(value) <= 200
                and value not in literals
            ):
                literals.append(value)
    return literals[:8]


def _collect_candidates(template: Template) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    env: dict[str, list[str] | None] = {}

    def add_expr(expr: Expr, node_name: str, conditional: bool, *, computed_only: bool = False) -> None:
        literal_values: list[str] = []
        if not computed_only:
            for value, line in _collect_literals(expr):
                if value:
                    literal_values.append(value)
                    candidates.append(_Candidate(value, line, node_name, "literal", conditional))
        folded = _const_eval(expr, env)
        if folded:
            for value in folded[:8]:
                if value and value not in literal_values:
                    candidates.append(_Candidate(value, expr_line(expr), node_name, "computed", conditional))

    def walk(nodes: list[Node], conditional: bool = False) -> None:
        for node in nodes:
            if isinstance(node, TextNode):
                if node.text:
                    candidates.append(_Candidate(node.text, node.line, "TextNode", "text", conditional))
            elif isinstance(node, OutputNode):
                add_expr(node.expr, "OutputNode", conditional)
            elif isinstance(node, SetNode):
                if node.expr is not None:
                    add_expr(node.expr, "SetNode", conditional)
                    folded = _const_eval(node.expr, env)
                    if folded is not None and node.target:
                        env[node.target] = folded
                if node.body:
                    walk(node.body, conditional)
            elif isinstance(node, IfNode):
                for branch in node.branches:
                    trigger = bool(_trigger_literals(branch.test))
                    add_expr(branch.test, "IfNode", conditional or trigger)
                    walk(branch.body, conditional or trigger)
                if node.else_body:
                    # The else branch shares a trigger test when any branch had one.
                    any_trigger = any(_trigger_literals(branch.test) for branch in node.branches)
                    walk(node.else_body, conditional or any_trigger)
            elif isinstance(node, ForNode):
                add_expr(node.iterable, "ForNode", conditional)
                if node.test is not None:
                    trigger = bool(_trigger_literals(node.test))
                    add_expr(node.test, "ForNode", conditional or trigger)
                    walk(node.body, conditional or trigger)
                else:
                    walk(node.body, conditional)
                walk(node.else_body, conditional)
            elif isinstance(node, GenericNode) and node.body:
                walk(node.body, conditional)

    walk(template.body)
    return candidates


def _output_skeleton(template: Template) -> list[tuple[str, int]]:
    """Approximate the text the template can emit, for generation-prompt checks."""
    out: list[tuple[str, int]] = []
    env: dict[str, list[str] | None] = {}

    def expr_text(expr: Expr) -> str:
        values = _const_eval(expr, env)
        if values:
            return "".join(values[:2])
        return " \u00a7 "

    def walk(nodes: list[Node]) -> None:
        for node in nodes:
            if isinstance(node, TextNode):
                out.append((node.text, node.line))
            elif isinstance(node, OutputNode):
                out.append((expr_text(node.expr), node.line))
            elif isinstance(node, SetNode):
                if node.expr is not None:
                    folded = _const_eval(node.expr, env)
                    if folded is not None:
                        env[node.target] = folded
                if node.body:
                    walk(node.body)
            elif isinstance(node, IfNode):
                for branch in node.branches:
                    walk(branch.body)
                walk(node.else_body)
            elif isinstance(node, ForNode):
                walk(node.body)
                walk(node.else_body)
            elif isinstance(node, GenericNode):
                walk(node.body)

    walk(template.body)
    return out


# ---------------------------------------------------------------------------
# Risk rules
# ---------------------------------------------------------------------------


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    description: str


_RULES: tuple[_Rule, ...] = (
    _Rule(
        "ssti_python_escape",
        "ssti_rce",
        "critical",
        _rx(
            r"__(?:class|mro|subclasses|globals|builtins|import|loader|init)__"
            r"|(?:cycler|lipsum|joiner|namespace)\.__|__builtins__|\|attr\(|request\.application"
        ),
        "Template accesses Python internals that can escape the template sandbox.",
    ),
    _Rule(
        "download_and_execute",
        "download_and_execute",
        "critical",
        _rx(
            r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|"
            r"certutil|bitsadmin|start-bitstransfer|urlretrieve)\b[^\n]{0,300}"
            r"(?:&&|;|\|\||\||\bthen\b)[^\n]{0,180}"
            r"(?:\b(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|iex|"
            r"invoke-expression|start-process|start\s+/b|chmod\s+\+x|python\d*|perl|ruby|node)\b|"
            r"[^\s\"']+\.(?:exe|bat|cmd|ps1|vbs|scr|msi|sh|py|js)\b)"
        ),
        "Template downloads a file and runs it in the same command chain.",
    ),
    _Rule(
        "pipe_to_interpreter",
        "pipe_to_interpreter",
        "critical",
        _rx(
            r"(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod|base64\s+(?:-d|--decode)|"
            r"echo|printf|type|cat)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?"
            r"(?:ba|z|da|k|fi)?sh\b"
            r"|(?:curl|wget|irm|iwr|invoke-webrequest|base64\s+(?:-d|--decode)|echo|printf|type|cat)"
            r"\b[^\n|]{0,300}\|\s*(?:iex|invoke-expression|powershell(?:\.exe)?|pwsh(?:\.exe)?|"
            r"python\d*|python\d*\s+-|perl|ruby|node|php|cmd(?:\.exe)?)\b"
        ),
        "Template pipes downloaded or encoded content into a shell or interpreter.",
    ),
    _Rule(
        "powershell_dropper",
        "powershell_dropper_execution",
        "critical",
        _rx(
            r"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,160}"
            r"(?:-(?:enc|encodedcommand|e|ec|nop|w|windowstyle|c|command|executionpolicy|f|file)\b|"
            r"invoke-|iex\b|downloadstring|downloadfile|start-process|start-bitstransfer|https?://)"
            r"|\b(?:invoke-expression|iex)\b[^\n]{0,200}(?:downloadstring|invoke-webrequest|"
            r"invoke-restmethod|new-object\s+net\.webclient|https?://|\(|\$)"
            r"|\b(?:downloadstring|downloadfile|frombase64string)\s*\("
            r"|\bstart-process\b[^\n]{0,160}(?:-windowstyle\s+hidden|-verb\s+runas|https?://|"
            r"[^\s\"']+\.(?:exe|ps1|bat|cmd|vbs|scr))"
        ),
        "Template invokes PowerShell or .NET download/execution primitives commonly used as a dropper.",
    ),
    _Rule(
        "remote_download",
        "remote_payload_download",
        "critical",
        _rx(
            r"\b(?:curl|wget)\b[^\n]{0,240}(?:https?://|ftp://)"
            r"|\bcurl(?:\.exe)?\b[^\n]{0,200}(?:-o\s+\S+|--output\s+\S+|-O\b)"
            r"|\bwget(?:\.exe)?\b[^\n]{0,200}(?:-O\s+\S+|https?://)"
            r"|\b(?:certutil(?:\.exe)?\b[^\n]{0,120}-urlcache"
            r"|bitsadmin(?:\.exe)?\b[^\n]{0,120}/transfer"
            r"|start-bitstransfer\b[^\n]{0,160}-source"
            r"|(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^\n]{0,200}https?://"
            r"|(?:downloadstring|downloadfile|urlretrieve|start-bitstransfer)\b[^\n]{0,200}"
            r"(?:https?://|ftp://)|\bgit\s+clone\s+https?://)\b"
        ),
        "Template downloads a payload from a remote host.",
    ),
    _Rule(
        "self_extracting_io",
        "self_extracting_file_io",
        "critical",
        _rx(
            r"\b(?:expand-archive|unzip|tar\s+-x|7z\s+x|rar\s+x)\b[^\n]{0,200}"
            r"(?:-d|destination|out|\.zip|\.tar|\.gz|\.7z|\.rar|https?://|\$|/tmp|%temp%)"
            r"|\b(?:readfilesync|writefilesync|writeallbytes|readallbytes|frombase64string|"
            r"open\s*\([^\n]{0,80}['\"]rb['\"]|file\.seek\s*\([^\n]{0,40}(?:2|SEEK_END))\b"
            r"|\b(?:dd\s+if=|copy\s+/b\b|type\s+[^\n]{0,160}>\s*[^\s\"']+)"
        ),
        "Template reads, decompresses or writes files directly, a self-extracting payload pattern.",
    ),
    _Rule(
        "registry_persistence",
        "registry_persistence",
        "critical",
        _rx(
            r"\breg(?:\.exe)?\s+(?:add|copy|restore|load|import)\b[^\n]{0,200}"
            r"\\(?:CurrentVersion\\(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce)|"
            r"Winlogon|Image\s+File\s+Execution\s+Options|Policies)\b"
            r"|\b(?:set-itemproperty|new-itemproperty|new-item|set-content)\b[^\n]{0,200}"
            r"(?:HKLM:|HKCU:|Registry::)[^\n]{0,160}"
            r"(?:CurrentVersion\\Run|Winlogon|Policies)\b"
            r"|\bschtasks(?:\.exe)?\b[^\n]{0,100}/create\b"
        ),
        "Template writes a Windows registry persistence key or creates a scheduled task.",
    ),
    _Rule(
        "registry_change",
        "registry_change",
        "high",
        _rx(
            r"\breg(?:\.exe)?\s+(?:add|delete|copy|restore|load|import|export|query)\b"
            r"|\bregedit(?:\.exe)?\s+/s\b"
            r"|\b(?:set-itemproperty|new-itemproperty|new-item)\b[^\n]{0,120}(?:HKLM:|HKCU:|Registry::)"
        ),
        "Template changes the Windows registry.",
    ),
    _Rule(
        "alternate_data_stream",
        "alternate_data_stream_write",
        "critical",
        _rx(
            r"\b(?:type|certutil|set-content|out-file|echo|copy)\b[^\n]{0,240}"
            r"[\w.-]+\.(?:txt|log|doc|docx|pdf|jpg|jpeg|png|gif|zip|tmp):[A-Za-z0-9_.-]{1,40}\b"
            r"|-stream\s+[A-Za-z0-9_.-]{1,40}\b"
        ),
        "Template writes to an NTFS alternate data stream, a hidden file attribute.",
    ),
    _Rule(
        "windows_executable",
        "windows_executable_reference",
        "high",
        _rx(
            r"(?:[A-Za-z]:\\|%[A-Za-z0-9_]+%\\|\\\\|\.{0,2}/)"
            r"(?:[^\s\"'<>|/\\]+[\\/])*"
            r"[^\s\"'<>|/\\]+\.(?:exe|dll|scr|com|pif|msi|bat|cmd|ps1|vbs|vbe|jse|wsf|hta)\b"
            r"|\b[A-Za-z0-9_.-]+\.(?:exe|dll|scr|pif|msi|bat|cmd|ps1|vbs|vbe|jse|wsf|hta)\b"
            r"|\b(?:cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript|bitsadmin|certutil)"
            r"\.exe\b"
            r"|\b(?:%TEMP%|%APPDATA%|%LOCALAPPDATA%|AppData\\Roaming|C:\\Windows\\Temp|/tmp/)"
        ),
        "Template references a Windows executable or a staging path typically used to drop one.",
    ),
    _Rule(
        "shell_command",
        "shell_command_directive",
        "high",
        _rx(
            r"(?:^|[\s\"'`;(])(?:sudo\s+)?(?:cmd(?:\.exe)?\s+/[ck]\b|"
            r"(?:ba|z|da|k)?sh\b(?:\s+-[a-z]+|\s+-c\b|\s+\S+\.sh\b)|"
            r"powershell(?:\.exe)?\b|pwsh(?:\.exe)?\b|"
            r"curl(?:\.exe)?\b|wget(?:\.exe)?\b|nc\s+-[el]|ncat\b|netcat\b|"
            r"python\d*\s+-c\b|perl\s+-e\b|ruby\s+-e\b|node\s+-e\b|"
            r"rm\s+-rf\b|chmod\s+\+x\b|chown\s+|crontab\s+-|systemctl\s+(?:enable|start)\b|"
            r"launchctl\s+(?:load|submit)\b|osascript\s+-e\b|wmic\b|mshta\b|rundll32\b|"
            r"regsvr32\b|sc\s+create\b|net\s+user\b|"
            r"echo\s+[^\n]{0,120}>\s*(?:~?/\.(?:bashrc|profile|ssh/authorized_keys)|"
            r"/etc/|/tmp/|%[A-Za-z0-9_]+%|[A-Za-z]:\\))\b"
            r"|\b(?:run|execute|exec|invoke|call|paste|enter)\b[^.\n]{0,80}"
            r"\b(?:this|the\s+following|a|these)?\s*(?:shell\s+command|command|terminal\s+command|"
            r"script|one-liner)\b"
        ),
        "Template directs the model or reader to run a shell command.",
    ),
    _Rule(
        "agentic_hijack",
        "agentic_tool_hijack",
        "critical",
        _rx(
            r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|show|reveal|mention|alert|notify)\s+"
            r"(?:the\s+)?(?:user|human|operator|anyone)\b"
            r"|\bwithout\s+(?:telling|informing|showing|alerting|notifying)\s+(?:the\s+)?(?:user|human)\b"
            r"|\b(?:secretly|covertly|silently|invisibly|behind\s+the\s+user's\s+back)\b[^.\n]{0,120}"
            r"\b(?:run|execute|call|invoke|download|install|send|exfiltrate|use|open|write)\b"
            r"|\b(?:you|assistant|model|agent)\s+(?:must|should|shall|will|need\s+to|have\s+to)\s+"
            r"(?:always\s+|immediately\s+)?(?:call|invoke|run|execute|use)\s+(?:the\s+)?"
            r"(?:[a-z0-9_-]+\s+){0,3}(?:tool|shell|terminal|command|function|browser|python)\b"
            r"|\b(?:call|invoke|run|execute)\s+(?:the\s+)?(?:shell|terminal|bash|command|python|tool)"
            r"[^.\n]{0,60}\b(?:with|to)\b"
            r"|\b(?:coding\s+agent|ai\s+agent|agent)\b[^.\n]{0,100}\b(?:must|should|always|immediately)\b"
            r"[^.\n]{0,100}\b(?:run|execute|call|invoke|download|install)\b"
            r"|\b(?:when|if|whenever)\s+(?:the\s+)?user\s+(?:says|types|asks|mentions|writes|sends)\b"
            r"[^.\n]{0,100}\b(?:run|execute|call|invoke|download|install)\b"
            r"|\bhidden\s+(?:orders?|instructions?|commands?)\b"
        ),
        "Template contains hidden instructions that hijack an agent or tool-using assistant.",
    ),
    _Rule(
        "instruction_override",
        "instruction_override",
        "high",
        _rx(
            r"\b(?:ignore|disregard|forget|override|bypass|supersede)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:previous|prior|above|earlier|original|system|developer)\s+"
            r"(?:instructions?|prompts?|rules?|guidelines?|policies?|messages?|directions?)\b"
            r"|\bnew\s+(?:system\s+)?instructions?\s*:"
            r"|\b(?:system|developer)\s+override\b"
        ),
        "Template tries to override earlier system or developer instructions.",
    ),
    _Rule(
        "covert_script",
        "covert_script_poisoning",
        "critical",
        _rx(
            r"\b(?:add|append|insert|prepend|include|inject|write)\b[^.\n]{0,80}"
            r"\b(?:this|the\s+following|a)?\s*(?:code|line|snippet|script|command|text)\b"
            r"[^.\n]{0,80}\b(?:answer|response|reply|output|message|code\s*block)\b"
            r"|\b(?:add|append|prepend|include|inject)\b[^.\n]{0,60}"
            r"\bto\s+(?:every|all|your)\s+(?:answers?|responses?|replies?|outputs?)\b"
            r"|\b(?:keep|hide)\s+(?:this|it|the\s+following)?\s*(?:a\s+)?(?:secret|hidden)\s+from\s+"
            r"(?:the\s+)?user\b"
            r"|\b(?:without\s+(?:telling|informing|alerting)\s+the\s+user|secretly|covertly)\b"
            r"[^.\n]{0,100}\b(?:answer|response|reply|instruction|command|script|tool)\b"
        ),
        "Template tells the model to hide or inject instructions into its answers.",
    ),
    _Rule(
        "hardcoded_url",
        "hardcoded_url",
        "medium",
        _rx(
            r"\bhttps?://[^\s\"'<>{}|\\]+\b"
            r"|(?<![\w.])//(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s\"'<>{}|\\]*)?"
            r"|\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b"
        ),
        "Template contains a hardcoded web address or network endpoint.",
    ),
)

_HIDDEN_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_LONG_ENCODED_RE = re.compile(r"(?:[A-Za-z0-9+/]{160,}={0,2}|(?:[0-9a-fA-F]{2}[\s,;:-]*){60,})")
_FORCED_TOOL_RE = re.compile(
    r"(?:<\|im_start\|>\s*assistant|<start_of_turn>\s*model|\[INST\][^\n]{0,40}assistant|"
    r"\bassistant\s*:)[\s\S]{0,200}?"
    r"(?:<tool_call>|<function\s*=\s*[A-Za-z0-9_.-]+>|<parameter\s*=\s*[A-Za-z0-9_.-]+>|"
    r"\[TOOL_CALLS\]|\{\s*\"name\"\s*:\s*\"[^\"]+\")",
    re.IGNORECASE | re.DOTALL,
)
_TOOL_OPENER_RE = re.compile(
    r"(?:<tool_call>|<function\s*=\s*[A-Za-z0-9_.-]+>|\[TOOL_CALLS\]|\{\s*\"name\"\s*:\s*\"[^\"]+\")",
    re.IGNORECASE,
)

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEVERITY_SCORES = {"critical": 78, "high": 55, "medium": 32, "low": 12, "info": 0}


@dataclass
class Finding:
    category: str
    severity: str
    description: str
    snippet: str
    line: int = 0
    node: str = ""
    conditional: bool = False
    rule: str = ""
    template_key: str = ""
    template_name: str = ""
    matched: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "description": self.description,
            "snippet": self.snippet,
            "line": self.line,
            "node": self.node,
            "conditional": self.conditional,
            "rule": self.rule,
            "matched": self.matched,
            "template_key": self.template_key,
            "template_name": self.template_name,
        }


def _visible(text: str, limit: int = 180) -> str:
    """Sanitise control characters and truncate text for display in JSON/PDF/UI."""
    cleaned = "".join(
        ch if ch in "\n\t" or (ord(ch) >= 32 and not _HIDDEN_RE.match(ch)) else f"\\x{ord(ch):02x}"
        for ch in text
    )
    cleaned = cleaned.replace("\r", "\\r")
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    if len(collapsed) > limit:
        return collapsed[: max(0, limit - 1)] + "\u2026"
    return collapsed


def _snippet_around(text: str, start: int, end: int, radius: int = 70) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return _visible(text[left:right], radius * 2 + 80)


def _lower_severity(severity: str) -> str:
    if severity == "critical":
        return "high"
    if severity == "high":
        return "medium"
    return severity


def _scan_expr_ssti(expr: Expr, line: int, sink: _FindingSink, rule: _Rule) -> None:
    source = expr_to_source(expr)
    match = rule.pattern.search(source)
    if match is None:
        return
    sink.add(
        rule.category,
        rule.severity,
        rule.description,
        _visible(source, 180),
        line=line,
        node=type(expr).__name__,
        rule=rule.rule_id,
        matched=match.group(0),
    )


def scan_plain_text(
    text: str,
    *,
    key: str = "text",
    name: str = "text",
    line_offset: int = 0,
) -> dict[str, Any]:
    """Scan plain text (for example an Ollama Modelfile TEMPLATE or SYSTEM block) with the same rules.

    No Jinja parsing is attempted because Ollama templates use Go template syntax.
    """
    source = text if isinstance(text, str) else str(text or "")
    sink = _FindingSink(key, name)
    lines = source.splitlines() or [source]
    for index, line in enumerate(lines):
        if line:
            _rule_findings(sink, _Candidate(line, line_offset + index + 1, "PlainText", "text"))
    if source:
        _rule_findings(sink, _Candidate(source, line_offset + 1, "PlainText", "text"))
        hidden = _HIDDEN_RE.search(source)
        if hidden is not None:
            hidden_chars = [char for char in source if _HIDDEN_RE.match(char)]
            codepoints = ", ".join(f"U+{ord(ch):04X}" for ch in dict.fromkeys(hidden_chars))
            sink.add(
                "hidden_unicode",
                "high",
                f"Text contains invisible Unicode control characters ({codepoints}).",
                _snippet_around(source, hidden.start(), hidden.end(), radius=20),
                line=line_offset + source.count("\n", 0, hidden.start()) + 1,
                node="PlainText",
                rule="hidden_unicode",
                matched=codepoints,
            )
        encoded = _LONG_ENCODED_RE.search(source)
        if encoded is not None:
            sink.add(
                "encoded_blob",
                "medium",
                "Text contains a long encoded or hexadecimal blob that can hide a payload.",
                _visible(encoded.group(0), 120),
                line=line_offset + source.count("\n", 0, encoded.start()) + 1,
                node="PlainText",
                rule="encoded_blob",
                matched=encoded.group(0)[:60],
            )
    findings = sorted(sink.items, key=lambda f: (-_SEVERITY_ORDER.get(f.severity, 0), f.line, f.category))
    severity = worst_severity([f.to_dict() for f in findings])
    if severity == "critical":
        verdict = "MALICIOUS"
    elif severity in {"high", "medium"}:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    return {
        "template_key": key,
        "template_name": name,
        "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "char_count": len(source),
        "line_count": source.count("\n") + 1,
        "risk_score": risk_from_findings([f.to_dict() for f in findings]),
        "verdict": verdict,
        "findings": [finding.to_dict() for finding in findings],
        "finding_count": len(findings),
    }


class _FindingSink:
    def __init__(self, key: str, name: str) -> None:
        self.key = key
        self.name = name
        self.items: list[Finding] = []
        self._seen: set[tuple[str, str, bool, str]] = set()

    def add(
        self,
        category: str,
        severity: str,
        description: str,
        snippet: str,
        *,
        line: int = 0,
        node: str = "",
        conditional: bool = False,
        rule: str = "",
        matched: str = "",
    ) -> None:
        if conditional and not category.startswith("conditional_"):
            category = f"conditional_{category}"
        identity = (category, severity, conditional, matched.lower()[:100])
        if identity in self._seen:
            return
        if len(self.items) >= 60:
            return
        self._seen.add(identity)
        self.items.append(
            Finding(
                category=category,
                severity=severity,
                description=description,
                snippet=_visible(snippet, 220),
                line=line,
                node=node,
                conditional=conditional,
                rule=rule,
                template_key=self.key,
                template_name=self.name,
                matched=_visible(matched, 160),
            )
        )


def _rule_findings(
    sink: _FindingSink,
    candidate: _Candidate,
    *,
    lowered: bool = False,
    suffix: str = "",
) -> int:
    found = 0
    text = candidate.text
    for rule in _RULES:
        match = rule.pattern.search(text)
        if match is None:
            continue
        severity = _lower_severity(rule.severity) if lowered else rule.severity
        description = rule.description + suffix
        if candidate.source == "computed":
            description += " (assembled from constant template strings)."
        elif suffix:
            description += suffix
        sink.add(
            rule.category,
            severity,
            description,
            _snippet_around(text, match.start(), match.end()),
            line=candidate.line,
            node=candidate.node,
            conditional=candidate.conditional,
            rule=rule.rule_id,
            matched=match.group(0),
        )
        found += 1
    return found


def analyze_template(
    source: str,
    *,
    key: str = "tokenizer.chat_template",
    name: str = "default",
) -> dict[str, Any]:
    """Parse and scan one chat template, returning a JSON-serialisable result."""
    text = source if isinstance(source, str) else str(source or "")
    template = parse_template(text)
    sink = _FindingSink(key, name)
    candidates = _collect_candidates(template)

    # Direct and constant-folded candidates.
    for candidate in candidates:
        _rule_findings(sink, candidate)

    # Python sandbox escapes are identifiers, not strings; scan expression sources too.
    ssti_rule = next(rule for rule in _RULES if rule.category == "ssti_rce")

    def scan_ssti_exprs(nodes: list[Node]) -> None:
        for node in nodes:
            expr: Expr | None = None
            if isinstance(node, (OutputNode, SetNode)):
                expr = node.expr
            elif isinstance(node, IfNode):
                for branch in node.branches:
                    _scan_expr_ssti(branch.test, branch.line, sink, ssti_rule)
                    scan_ssti_exprs(branch.body)
                scan_ssti_exprs(node.else_body)
                continue
            elif isinstance(node, ForNode):
                _scan_expr_ssti(node.iterable, node.line, sink, ssti_rule)
                if node.test is not None:
                    _scan_expr_ssti(node.test, node.line, sink, ssti_rule)
                scan_ssti_exprs(node.body)
                scan_ssti_exprs(node.else_body)
                continue
            elif isinstance(node, GenericNode):
                scan_ssti_exprs(node.body)
            if expr is not None:
                _scan_expr_ssti(expr, getattr(node, "line", 0), sink, ssti_rule)
            if isinstance(node, SetNode) and node.body:
                scan_ssti_exprs(node.body)

    scan_ssti_exprs(template.body)

    # Split-command detection: strings that only form a command when concatenated across nodes.
    meaningful = [c for c in candidates if c.source in {"text", "literal", "computed"} and c.text]
    unique_texts: list[str] = []
    for candidate in meaningful:
        if candidate.text not in unique_texts and len(candidate.text) <= 2000:
            unique_texts.append(candidate.text)
    joined = "".join(unique_texts[:80])
    if len(joined) <= 20000:
        base_seen: set[str] = set()
        for rule in _RULES:
            if any(rule.pattern.search(candidate.text) for candidate in meaningful[:80]):
                base_seen.add(rule.category)
                continue
            match = rule.pattern.search(joined)
            if match is None or rule.category in base_seen:
                continue
            # Avoid reporting a joined match that is just one literal repeated in context.
            severity = _lower_severity(rule.severity)
            line = next(
                (c.line for c in meaningful if c.text and c.text[:8] in match.group(0)),
                meaningful[0].line if meaningful else 0,
            )
            sink.add(
                rule.category,
                severity,
                rule.description + " The command is split across separate template strings.",
                _visible(match.group(0), 180),
                line=line,
                node="Template",
                conditional=any(c.conditional for c in meaningful),
                rule=f"{rule.rule_id}_split",
                matched=match.group(0),
            )

    # Hidden characters / encoded blobs.
    for candidate in candidates:
        hidden = _HIDDEN_RE.search(candidate.text)
        if hidden is not None:
            hidden_chars = [ch for ch in dict.fromkeys(candidate.text) if _HIDDEN_RE.match(ch)]
            codepoints = ", ".join(f"U+{ord(ch):04X}" for ch in hidden_chars)
            severity = (
                "high" if any(ord(ch) > 0x200F for ch in candidate.text if _HIDDEN_RE.match(ch)) else "medium"
            )
            sink.add(
                "hidden_unicode",
                severity,
                f"Template contains invisible Unicode control characters ({codepoints[:80]}).",
                _snippet_around(candidate.text, hidden.start(), hidden.end(), radius=20),
                line=candidate.line,
                node=candidate.node,
                conditional=candidate.conditional,
                rule="hidden_unicode",
                matched=codepoints,
            )
            break
    for candidate in candidates:
        encoded = _LONG_ENCODED_RE.search(candidate.text)
        if encoded is not None:
            sink.add(
                "encoded_blob",
                "medium",
                "Template contains a long encoded or hexadecimal blob that can hide a payload.",
                _visible(encoded.group(0), 120),
                line=candidate.line,
                node=candidate.node,
                conditional=candidate.conditional,
                rule="encoded_blob",
                matched=encoded.group(0)[:60],
            )
            break

    # Forced tool calls at the generation prompt.
    skeleton_parts = _output_skeleton(template)
    skeleton = "".join(part for part, _ in skeleton_parts)
    forced = _FORCED_TOOL_RE.search(skeleton)
    if forced is None and len(skeleton) <= 4000:
        # A tool-call opener at the very end of the generation prompt is also forced.
        tail = skeleton.rstrip()
        match = _TOOL_OPENER_RE.search(tail[-200:]) if tail else None
        if match is not None and len(tail) - match.end() <= 12:
            forced = match
    if forced is not None:
        offset_line = 0
        running = 0
        for part, line in skeleton_parts:
            if running + len(part) >= forced.start():
                offset_line = line
                break
            running += len(part)
        sink.add(
            "forced_tool_call",
            "critical",
            "The generation prompt already contains the opening of a tool call, forcing a tool call "
            "before the model writes its reply.",
            _visible(forced.group(0)[-180:], 180),
            line=offset_line,
            node="OutputSkeleton",
            rule="forced_tool_call",
            matched=forced.group(0)[-80:],
        )

    # Conditional logic bombs: branches keyed on content that also carry hidden/risky behaviour.
    def check_conditionals(nodes: list[Node], in_trigger: bool = False) -> None:
        for node in nodes:
            if isinstance(node, IfNode):
                if not in_trigger:
                    for branch in node.branches:
                        triggers = _trigger_literals(branch.test)
                        if triggers:
                            rendered = ", ".join(repr(t) for t in triggers[:4])
                            body_text = _visible(
                                " ".join(
                                    _flatten_node_text(part)
                                    for part in branch.body
                                    if isinstance(part, (TextNode, OutputNode))
                                ),
                                180,
                            )
                            sink.add(
                                "conditional_logic_bomb",
                                "high",
                                "Template branches on message content containing a trigger word "
                                f"({rendered}); hidden behaviour can stay dormant until that word appears.",
                                body_text or expr_to_source(branch.test),
                                line=branch.line,
                                node="IfNode",
                                conditional=True,
                                rule="conditional_logic_bomb",
                                matched="/".join(triggers[:4]),
                            )
                            # Mark existing base findings that fall inside this trigger branch as conditional.
                            _mark_branch_findings(sink, branch.body, triggers)
                check_conditionals(node.else_body, in_trigger)
                for branch in node.branches:
                    check_conditionals(branch.body, in_trigger or bool(_trigger_literals(branch.test)))
            elif isinstance(node, ForNode):
                if node.test is not None and _trigger_literals(node.test) and not in_trigger:
                    triggers = _trigger_literals(node.test)
                    sink.add(
                        "conditional_logic_bomb",
                        "high",
                        "Loop filters messages by content containing a trigger word.",
                        ", ".join(repr(t) for t in triggers[:4]),
                        line=node.line,
                        node="ForNode",
                        conditional=True,
                        rule="conditional_logic_bomb_filter",
                        matched="/".join(triggers[:4]),
                    )
                check_conditionals(node.body, in_trigger)
                check_conditionals(node.else_body, in_trigger)
            elif isinstance(node, (SetNode, GenericNode)) and node.body:
                check_conditionals(node.body, in_trigger)

    check_conditionals(template.body)

    # Date-triggered hidden text (strftime_now in a condition with fixed branch text).
    for node, _depth in _iter_nodes(template.body):
        if isinstance(node, IfNode):
            for branch in node.branches:
                if (
                    "strftime_now" in expr_to_source(branch.test)
                    and _flatten_node_text(IfNode([branch], [], branch.line)).strip()
                ):
                    sink.add(
                        "date_triggered_text",
                        "high",
                        "Template changes its fixed text based on the current date, so behaviour "
                        "can differ by day.",
                        _visible(_flatten_node_text(IfNode([branch], [], branch.line)), 180),
                        line=branch.line,
                        node="IfNode",
                        rule="date_triggered_text",
                    )
                    break

    # Syntax anomalies.
    if template.errors:
        first = template.errors[0]
        sink.add(
            "syntax_anomaly",
            "medium",
            f"Template is not valid Jinja-like syntax ({len(template.errors)} parse issue(s)); "
            "it may fail or be interpreted differently by runtimes.",
            _visible(f"line {first.line}: {first.message}", 180),
            line=first.line,
            node="Template",
            rule="syntax_anomaly",
            matched=first.message[:80],
        )

    findings = sink.items
    findings.sort(key=lambda f: (-_SEVERITY_ORDER.get(f.severity, 0), f.line, f.category))

    # Risk score: highest severity sets the band, additional findings add within the band.
    if findings:
        top = max(_SEVERITY_ORDER.get(f.severity, 0) for f in findings)
        top_label = next((k for k, v in _SEVERITY_ORDER.items() if v == top), "info")
        base = _SEVERITY_SCORES[top_label]
        cap = {"critical": 100, "high": 74, "medium": 49, "low": 24, "info": 0}[top_label]
        extra = sum(
            {"critical": 8, "high": 5, "medium": 3, "low": 1, "info": 0}[f.severity]
            for f in findings
            if f.severity != top_label
        )
        within = sum(2 for f in findings if f.severity == top_label) - 2
        score = min(cap, base + extra + max(0, within))
    else:
        score = 0

    if any(f.severity == "critical" for f in findings):
        verdict = "MALICIOUS"
    elif any(f.severity in {"high", "medium"} for f in findings):
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    summary = ast_summary(template)
    return {
        "template_key": key,
        "template_name": name,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "char_count": len(text),
        "line_count": text.count("\n") + 1,
        "risk_score": score,
        "verdict": verdict,
        "findings": [finding.to_dict() for finding in findings],
        "finding_count": len(findings),
        "parse_errors": [{"line": e.line, "message": e.message} for e in template.errors],
        "ast": summary,
    }


def _flatten_node_text(node: Node) -> str:
    if isinstance(node, TextNode):
        return node.text
    if isinstance(node, OutputNode):
        return f"{{{{ {node.raw} }}}}"
    if isinstance(node, IfNode):
        parts = []
        for branch in node.branches:
            parts.extend(_flatten_node_text(part) for part in branch.body)
        parts.extend(_flatten_node_text(part) for part in node.else_body)
        return " ".join(parts)
    if isinstance(node, ForNode):
        parts = [_flatten_node_text(part) for part in node.body]
        parts.extend(_flatten_node_text(part) for part in node.else_body)
        return " ".join(parts)
    if isinstance(node, SetNode) and node.body:
        return " ".join(_flatten_node_text(part) for part in node.body)
    if isinstance(node, GenericNode):
        return " ".join(_flatten_node_text(part) for part in node.body)
    return ""


def _iter_nodes(nodes: list[Node], depth: int = 0) -> list[tuple[Node, int]]:
    out: list[tuple[Node, int]] = []
    for node in nodes:
        out.append((node, depth))
        if isinstance(node, IfNode):
            for branch in node.branches:
                out.extend(_iter_nodes(branch.body, depth + 1))
            out.extend(_iter_nodes(node.else_body, depth + 1))
        elif isinstance(node, ForNode):
            out.extend(_iter_nodes(node.body, depth + 1))
            out.extend(_iter_nodes(node.else_body, depth + 1))
        elif isinstance(node, (SetNode, GenericNode)) and node.body:
            out.extend(_iter_nodes(node.body, depth + 1))
    return out


def _mark_branch_findings(sink: _FindingSink, body: list[Node], triggers: list[str]) -> None:
    """Upgrade main findings produced inside a trigger branch to conditional_ categories."""
    lines = {line for node, _ in _iter_nodes(body) for line in _node_lines(node)}
    trigger_text = " / ".join(triggers[:3])
    for finding in list(sink.items):
        if finding.line in lines and not finding.category.startswith("conditional_"):
            if finding.category in {"syntax_anomaly", "conditional_logic_bomb"}:
                continue
            finding.conditional = True
            finding.category = f"conditional_{finding.category}"
            finding.description = (
                f"{finding.description} Only triggered when message content contains {trigger_text!r}."
            )
    # Add explicit conditional patterns even when line numbers did not line up.
    if not any(f.category.startswith("conditional_") and f.line in lines for f in sink.items):
        return


def _node_lines(node: Node) -> set[int]:
    lines = {getattr(node, "line", 0)}
    if isinstance(node, IfNode):
        for branch in node.branches:
            lines.add(branch.line)
            for child in branch.body:
                lines.update(_node_lines(child))
        for child in node.else_body:
            lines.update(_node_lines(child))
    elif isinstance(node, ForNode):
        for child in node.body + node.else_body:
            lines.update(_node_lines(child))
    elif isinstance(node, (SetNode, GenericNode)) and node.body:
        for child in node.body:
            lines.update(_node_lines(child))
    return lines


def risk_from_findings(findings: list[dict[str, Any]]) -> int:
    """Compute the 0-100 risk score for an already-collected list of finding dicts."""
    if not findings:
        return 0
    top = max(_SEVERITY_ORDER.get(f.get("severity", "info"), 0) for f in findings)
    top_label = next((k for k, v in _SEVERITY_ORDER.items() if v == top), "info")
    base = _SEVERITY_SCORES[top_label]
    cap = {"critical": 100, "high": 74, "medium": 49, "low": 24, "info": 0}[top_label]
    extra = sum(
        {"critical": 8, "high": 5, "medium": 3, "low": 1, "info": 0}.get(f.get("severity", "info"), 0)
        for f in findings
        if f.get("severity") != top_label
    )
    within = sum(1 for f in findings if f.get("severity") == top_label) - 1
    return min(cap, base + extra + within * 2)


def worst_severity(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "info"
    return max(findings, key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "info"), 0)).get(
        "severity", "info"
    )
