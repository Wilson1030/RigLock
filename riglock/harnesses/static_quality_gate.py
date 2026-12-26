#!/usr/bin/env python3
"""PED v6.0 Static Type & Architecture Boundary Gate (0-Token, pure Python).

Provides:
1. AST Circular Import & Layer Boundary Checker (zero external dependencies):
   - Scans Python files under --repo (ignoring .git, __pycache__, .venv,
     node_modules, and .project/03_EVIDENCE).
   - Builds a deterministic module import graph and detects circular import
     cycles (reporting exact cycle chains such as "pkg.a -> pkg.b -> pkg.a").
   - Enforces optional architecture_boundaries / forbidden_imports rules from
     --policy <json> or <repo>/.project/RISK_POLICY.json.
2. Type & Lint Toolchain Probe (--typecheck, --require-tool <name>):
   - Auto-detects applicable checkers (ruff, mypy, pyright, cargo clippy, tsc).
   - Reports explicit "SKIP" when an optional tool is unavailable (never fakes PASS).
   - Fails closed (exit 1, "FAIL") if any --require-tool is missing or fails.
   - Runs Rust Clippy in an isolated copy with an external CARGO_TARGET_DIR so
     Cargo.lock and target/ never dirty the repository worktree.
3. COMMENT_NOISE gate: syntax-aware narration/dead-code comment detection.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
import tokenize
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
}

TS_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
_JSX_EXTENSIONS = (".jsx", ".tsx")
TS_JS_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
TS_JS_IGNORED_DIRS = IGNORED_DIRS

_TS_JS_ESM_EXT_MAP: dict[str, tuple[str, ...]] = {
    ".js": (".ts", ".tsx", ".js", ".jsx"),
    ".jsx": (".tsx", ".ts", ".jsx", ".js"),
    ".mjs": (".mts", ".mjs"),
    ".cjs": (".cts", ".cjs"),
}

_TS_JS_TOKEN_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\""
)
_TS_JS_ATOM_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"|[`{}]"
)
_TS_JS_TMPL_STOP_RE = re.compile(r"\\[\s\S]|`|\$\{")
_TS_STRING_RE = re.compile(r"'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"")
_TS_IMPORT_FROM_RE = re.compile(
    r"(?:^|[;}\n])\s*(import)\s+(type\s+)?([^;{}'\"]*?(?:\{[^;{}'\"]*\}[^;{}'\"]*?)?)\s+from\s+(['\"])([^'\"\n]+)\4"
)
_TS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"(?:^|[;}\n])\s*(import)\s+(['\"])([^'\"\n]+)\2"
)
_TS_EXPORT_FROM_RE = re.compile(
    r"(?:^|[;}\n])\s*(export)\s+(type\s+)?(\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[^;{}'\"]*\})\s+from\s+(['\"])([^'\"\n]+)\4"
)
_TS_REQUIRE_RE = re.compile(
    r"(?<![.\w$])require\s*\(\s*(['\"])([^'\"\n]+)\1\s*\)"
)
_JSONC_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/')
_JSONC_COMMA_RE = re.compile(r'"(?:\\.|[^"\\])*"|,(\s*[}\]])')

TOOL_DEFS: dict[str, dict[str, Any]] = {
    "ruff": {"cmd": ["ruff", "check", "."], "kind": "python"},
    "mypy": {"cmd": ["mypy", "."], "kind": "python"},
    "pyright": {"cmd": ["pyright"], "kind": "python"},
    "cargo": {"cmd": ["cargo", "check"], "kind": "rust"},
    "tsc": {"cmd": ["tsc", "--noEmit"], "kind": "ts"},
}

BOUNDARIES_REL = ".riglock/architecture_boundaries.json"
COMMENT_NOISE_FIX_HINT = "Delete narration/dead-code comment; keep only non-obvious WHY comments."
NARRATION_KEYWORDS = (
    "CHANGED", "FIXED", "UPDATED", "ADDED", "REMOVED", "DELETED",
    "MODIFIED", "EDITED", "REFACTORED", "RENAMED",
)
_NARRATION_WORDS = "|".join(NARRATION_KEYWORDS)
_PY_NARRATION_RE = re.compile(rf"^#+\s*(?:{_NARRATION_WORDS})\b\s*(?::|-|$)")
_JS_NARRATION_RE = re.compile(rf"^//+\s*(?:{_NARRATION_WORDS})\b\s*(?::|-|$)")
CODE_EXTENSIONS = (".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".rs", ".go")
HASH_COMMENT_SUFFIXES = (".yml", ".yaml")
COMMENT_SCAN_SUFFIXES = CODE_EXTENSIONS + HASH_COMMENT_SUFFIXES
DEAD_CODE_MIN_LINES = 2
_DEAD_CODE_MAX_GAP = 2

_PY_CODE_SIGIL_RE = re.compile(
    r"^\s*(?:def|class|import|from|return|raise|yield|if|elif|else|for|while|try|except|"
    r"finally|with|assert|del|global|nonlocal|async|await|lambda|break|continue|pass|@|"
    r"[A-Za-z_]\w*[\w.\[\]'\"()]*\s*(?:[-+*/%&|^]?=(?!=)|:=)|[A-Za-z_]\w*[\w.]*\()"
)
_PY_CLOSE_ONLY_RE = re.compile(r"^\s*[\)\]\}]+[,:]?\s*$")
_PY_CONTINUATION_TAIL_RE = re.compile(r"(?:,|\+|\(|\[|\{|\\)\s*$")
_JS_KEYWORD_RE = re.compile(
    r"^\s*(?:(?:export|default|declare|public|private|protected|static|readonly|abstract|async)\s+)*"
    r"(?:function|class|interface|type|enum|const|let|var|import|export|return|throw|if|else|for|while|do|"
    r"switch|case|try|catch|finally|new|await|yield|delete|void|typeof|console\.[A-Za-z_$]|break|continue)\b"
    r"|^\s*(?:(?:pub(?:\([^)]*\))?|unsafe)\s+)*(?:fn|struct|impl|trait|mod|use|match|loop|enum)\b"
    r"|^\s*(?:func|package|go|defer|select|range|make|fallthrough)\b"
)
_JS_ASSIGN_RE = re.compile(r"^\s*[A-Za-z_$][\w$.[\]'\"]*\s*(?:[-+*/%&|^]?=(?!=)|:=)")
_JS_CALL_RE = re.compile(r"^\s*[A-Za-z_$][\w$.[\]'\"]*\s*\(.*\)\s*;?\s*$")
_JS_PUNCT_RE = re.compile(r"^\s*[{}()\[\];,\s]+$")
_JS_PROSE_RE = re.compile(r"^[A-Za-z][a-z]+(?:[ ,]+[A-Za-z][a-z]+){2,}")
_JS_REGEX_PREV_CHARS = set("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_PREV_WORDS = frozenset({
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "case", "do",
    "else", "yield", "await", "throw", "default",
})
_JS_CONTROL_KEYWORDS = frozenset({"if", "while", "for", "with"})


class SourceComment(NamedTuple):
    """One real comment token located in a full source file."""

    start: int
    end: int
    text: str
    full_line: bool
    kind: str  # "line" | "block" | "hash"


def load_boundary_rules(repo: Path, policy_path: Path | None) -> list[dict[str, Any]]:
    """Load architecture boundary rules from policy JSON and .riglock/architecture_boundaries.json."""
    rules: list[dict[str, Any]] = []
    if policy_path is not None:
        rules.extend(_rules_from_json_file(policy_path))
    else:
        rules.extend(_rules_from_json_file(repo / ".project" / "RISK_POLICY.json"))
        rules.extend(_rules_from_json_file(repo / BOUNDARIES_REL))
    seen: set[str] = set()
    merged: list[dict[str, Any]] = []
    for rule in rules:
        key = str(rule.get("rule_id") or json.dumps(rule, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        merged.append(rule)
    return merged


def _rules_from_json_file(target: Path) -> list[dict[str, Any]]:
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    raw = data.get("architecture_boundaries")
    if raw is None:
        raw = data.get("forbidden_imports", [])
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def _language_for(rel_path: str) -> str:
    suffix = PurePosixPath(rel_path).suffix.lower()
    if suffix in (".py", ".pyi"):
        return "python"
    if suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"):
        return "js"
    if suffix == ".rs":
        return "rust"
    if suffix == ".go":
        return "go"
    if suffix in HASH_COMMENT_SUFFIXES:
        return "hash"
    return "none"


def _line_prefix(source: str, pos: int) -> str:
    nl = source.rfind("\n", 0, pos)
    return source[nl + 1:pos]


def _python_source_comments(source: str) -> list[SourceComment]:
    """Return every real Python comment token (tokenizer-based, string/docstring safe)."""
    lines = source.splitlines()
    out: list[SourceComment] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return out
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        row, col = tok.start
        line = lines[row - 1] if 0 < row <= len(lines) else ""
        out.append(SourceComment(row, row, tok.string, line[:col].strip() == "", "line"))
    return out


def _skip_quoted(source: str, start: int, quote: str, *, multiline: bool) -> int:
    """Return the index just past a quoted literal starting at ``start``."""
    n = len(source)
    i = start + 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        if ch == "\n" and not multiline:
            return i
        i += 1
    return n


def _skip_regex_literal(source: str, start: int) -> int | None:
    """Return the index past a JS regex literal, or None when it is a division operator."""
    n = len(source)
    i = start + 1
    in_class = False
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "\n":
            return None
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and source[i].isalpha():
                i += 1
            return i
        i += 1
    return None


def _js_regex_allowed(prev_char: str, prev_word: str) -> bool:
    if prev_word in _JS_REGEX_PREV_WORDS:
        return True
    return prev_char == "" or prev_char in _JS_REGEX_PREV_CHARS


_JSX_TAG = re.compile(r"<(/?)([\w$][\w$.:-]*|(?=>))(?=[\s/<>])")


class _JsLexer:
    """Minimal lexical scanner for JS/TS comments.

    Tracks strings, template literals (with comments inside ``${...}``
    interpolations), regex literals, member/private identifiers (``o.return`` is
    not a keyword) and control headers (``if (...)`` is followed by a statement,
    where a regex literal may start).
    """

    def __init__(self, source: str, *, jsx: bool = False) -> None:
        self.source = source
        self.jsx = jsx
        self.n = len(source)
        self.pos = 0
        self.line = 1
        self.comments: list[SourceComment] = []

    def scan(self) -> list[SourceComment]:
        self._scan_code(stop_at_brace=False)
        return self.comments

    def _add_line_comment(self, start: int) -> None:
        end = self.source.find("\n", start)
        end = self.n if end == -1 else end
        self.comments.append(SourceComment(
            self.line, self.line, self.source[start:end],
            _line_prefix(self.source, start).strip() == "", "line",
        ))
        self.pos = end

    def _add_block_comment(self, start: int, *, jsx_expression: bool = False) -> None:
        close = self.source.find("*/", start + 2)
        end = self.n if close == -1 else close + 2
        start_line = self.line
        self.line += self.source.count("\n", start, end)
        self.comments.append(SourceComment(
            start_line, self.line, self.source[start:end],
            _line_prefix(self.source, start).strip() == "", "jsx-block" if jsx_expression else "block",
        ))
        self.pos = end

    def _scan_template(self, *, jsx_expression: bool = False) -> None:
        """Scan template literal text; comments inside `${...}` expressions are collected."""
        source = self.source
        while self.pos < self.n:
            ch = source[self.pos]
            if ch == "\\":
                self.pos += 2
                continue
            if ch == "\n":
                self.line += 1
                self.pos += 1
                continue
            if ch == "`":
                self.pos += 1
                return
            if ch == "$" and self.pos + 1 < self.n and source[self.pos + 1] == "{":
                self.pos += 2
                self._scan_code(stop_at_brace=True, jsx_expression=jsx_expression)
                continue
            self.pos += 1

    def _scan_jsx_tag_end(self) -> str:
        """Scan attributes and return the opening tag terminator."""
        depth = 0
        while self.pos < self.n:
            ch = self.source[self.pos]
            if ch in "\"'":
                end = _skip_quoted(self.source, self.pos, ch, multiline=True)
                self.line += self.source.count("\n", self.pos, end)
                self.pos = end
                continue
            if ch == "{":
                self.pos += 1
                self._scan_code(stop_at_brace=True, jsx_expression=True)
                continue
            if depth == 0 and self.source.startswith("/>", self.pos):
                self.pos += 2
                return "/>"
            self.pos += 1
            if ch == "<":
                depth += 1
            elif ch == ">":
                if depth == 0:
                    return ">"
                depth -= 1
            elif ch == "\n":
                self.line += 1
        return ""

    def _scan_jsx_element(self) -> bool:
        """Skip JSX text and scan only its embedded JS expressions."""
        start = _JSX_TAG.match(self.source, self.pos)
        if start is None or start[1]:
            return False
        self.pos = start.end()
        terminator = self._scan_jsx_tag_end()
        if terminator != ">":
            return terminator == "/>"
        while self.pos < self.n:
            ch = self.source[self.pos]
            if ch == "<":
                close = _JSX_TAG.match(self.source, self.pos)
                if close and close[1]:
                    if close[2] != start[2]:
                        return False
                    end = close.end()
                    while end < self.n and self.source[end].isspace():
                        end += 1
                    if end == self.n or self.source[end] != ">":
                        return False
                    self.line += self.source.count("\n", self.pos, end)
                    self.pos = end + 1
                    return True
                if not self._scan_jsx_element():
                    return False
                continue
            self.pos += 1
            if ch == "{":
                self._scan_code(stop_at_brace=True, jsx_expression=True)
            elif ch == "\n":
                self.line += 1
        return False

    def _scan_code(self, *, stop_at_brace: bool, jsx_expression: bool = False) -> None:
        source = self.source
        prev_char, prev_word, after_dot, pending_word = "", "", False, ""
        paren_stack: list[str] = []
        brace_depth = 0
        while self.pos < self.n:
            i = self.pos
            ch = source[i]
            nxt = source[i + 1] if i + 1 < self.n else ""
            if ch == "\n":
                self.line += 1
                self.pos += 1
                continue
            if ch in " \t\r":
                self.pos += 1
                continue
            if ch == "/" and nxt == "/":
                self._add_line_comment(i)
                continue
            if ch == "/" and nxt == "*":
                self._add_block_comment(i, jsx_expression=jsx_expression)
                continue
            if ch in "\"'":
                end = _skip_quoted(source, i, ch, multiline=False)
                self.line += source.count("\n", i, end)
                self.pos = end
                prev_char, prev_word, after_dot, pending_word = ch, "", False, ""
                continue
            if ch == "`":
                self.pos = i + 1
                self._scan_template(jsx_expression=jsx_expression)
                prev_char, prev_word, after_dot, pending_word = "`", "", False, ""
                continue
            if ch == "<" and self.jsx and _js_regex_allowed(prev_char, prev_word):
                line, comment_count = self.line, len(self.comments)
                if self._scan_jsx_element():
                    prev_char, prev_word, after_dot, pending_word = ")", "", False, ""
                    continue
                self.pos, self.line = i, line
                del self.comments[comment_count:]
            if ch == "/" and _js_regex_allowed(prev_char, prev_word):
                regex_end = _skip_regex_literal(source, i)
                if regex_end is not None:
                    self.pos = regex_end
                    prev_char, prev_word, after_dot, pending_word = "/", "", False, ""
                    continue
            if ch == "#" and i + 1 < self.n and (source[i + 1].isalpha() or source[i + 1] in "_$"):
                j = i + 1
                while j < self.n and (source[j].isalnum() or source[j] in "_$"):
                    j += 1
                self.pos = j
                # A private identifier is a property name, never a regex-preceding keyword.
                prev_char, prev_word, after_dot, pending_word = source[j - 1], "", False, ""
                continue
            if ch.isalpha() or ch in "_$":
                j = i
                while j < self.n and (source[j].isalnum() or source[j] in "_$"):
                    j += 1
                word = source[i:j]
                self.pos = j
                if after_dot:
                    prev_word, pending_word = "", ""
                else:
                    prev_word, pending_word = word, word
                prev_char = word[-1]
                after_dot = False
                continue
            if ch.isdigit():
                j = i
                while j < self.n and (source[j].isalnum() or source[j] in "._"):
                    j += 1
                self.pos = j
                prev_char, prev_word, after_dot, pending_word = "0", "", False, ""
                continue
            if ch == ".":
                self.pos = i + 1
                prev_char, prev_word, after_dot, pending_word = ".", "", True, ""
                continue
            if ch == "?" and nxt == ".":
                self.pos = i + 2
                prev_char, prev_word, after_dot, pending_word = ".", "", True, ""
                continue
            if ch == "(":
                paren_stack.append(pending_word)
                self.pos = i + 1
                prev_char, prev_word, after_dot, pending_word = "(", "", False, ""
                continue
            if ch == ")":
                control = paren_stack.pop() if paren_stack else ""
                self.pos = i + 1
                # `if (...)`/`while (...)`/`for (...)`/`with (...)` end with a statement, not an operand.
                closed = "" if control in _JS_CONTROL_KEYWORDS else ")"
                prev_char, prev_word, after_dot, pending_word = closed, "", False, ""
                continue
            if stop_at_brace and ch == "{":
                brace_depth += 1
                self.pos = i + 1
                prev_char, prev_word, after_dot, pending_word = "{", "", False, ""
                continue
            if stop_at_brace and ch == "}":
                self.pos = i + 1
                if brace_depth == 0:
                    return
                brace_depth -= 1
                prev_char, prev_word, after_dot, pending_word = "}", "", False, ""
                continue
            self.pos = i + 1
            prev_char, prev_word, after_dot, pending_word = ch, "", False, ""


def _js_source_comments(source: str, *, jsx: bool = False) -> list[SourceComment]:
    """Scan JS/TS source once, honouring strings, templates, regex literals and block comments."""
    return _JsLexer(source, jsx=jsx).scan()


def _rust_raw_string_end(source: str, start: int) -> int | None:
    """Return the index past a Rust raw string (r"..", r#".."#, br#".."#), else None."""
    n = len(source)
    i = start
    if source[i] in "bc" and i + 1 < n and source[i + 1] == "r":
        i += 1
    if i >= n or source[i] != "r":
        return None
    i += 1
    hashes = 0
    while i < n and source[i] == "#":
        hashes += 1
        i += 1
    if i >= n or source[i] != '"':
        return None
    closing = '"' + "#" * hashes
    end = source.find(closing, i + 1)
    return n if end == -1 else end + len(closing)


def _rust_char_end(source: str, start: int) -> int | None:
    """Return the index past a Rust char literal; None means a lifetime/label token."""
    n = len(source)
    i = start + 1
    if i >= n:
        return None
    if source[i] == "\\":
        closing = source.find("'", i + 1)
        return None if closing == -1 else closing + 1
    if i + 1 < n and source[i + 1] == "'":
        return i + 2
    return None


def _rust_block_comment_end(source: str, start: int) -> int:
    """Return the index past a (nestable) Rust block comment."""
    n = len(source)
    depth = 0
    i = start
    while i < n:
        if source.startswith("/*", i):
            depth += 1
            i += 2
        elif source.startswith("*/", i):
            depth -= 1
            i += 2
            if depth == 0:
                return i
        else:
            i += 1
    return n


def _rust_source_comments(source: str) -> list[SourceComment]:
    """Scan Rust source once, honouring strings, raw strings, chars/lifetimes and nested blocks."""
    comments: list[SourceComment] = []
    n = len(source)
    i = 0
    line = 1
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            end = n if end == -1 else end
            comments.append(SourceComment(
                line, line, source[i:end], _line_prefix(source, i).strip() == "", "line",
            ))
            i = end
            continue
        if ch == "/" and nxt == "*":
            end = _rust_block_comment_end(source, i)
            start_line = line
            line += source.count("\n", i, end)
            comments.append(SourceComment(
                start_line, line, source[i:end], _line_prefix(source, i).strip() == "", "block",
            ))
            i = end
            continue
        if ch in "rbc" and (raw_end := _rust_raw_string_end(source, i)) is not None:
            line += source.count("\n", i, raw_end)
            i = raw_end
            continue
        if ch == '"':
            end = _skip_quoted(source, i, '"', multiline=True)
            line += source.count("\n", i, end)
            i = end
            continue
        if ch == "'":
            char_end = _rust_char_end(source, i)
            i = i + 1 if char_end is None else char_end
            continue
        i += 1
    return comments


def _go_source_comments(source: str) -> list[SourceComment]:
    """Scan Go source once, honouring interpreted/raw strings, runes and comments."""
    comments: list[SourceComment] = []
    n = len(source)
    i = 0
    line = 1
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            end = n if end == -1 else end
            comments.append(SourceComment(
                line, line, source[i:end], _line_prefix(source, i).strip() == "", "line",
            ))
            i = end
            continue
        if ch == "/" and nxt == "*":
            close = source.find("*/", i + 2)
            end = n if close == -1 else close + 2
            start_line = line
            line += source.count("\n", i, end)
            comments.append(SourceComment(
                start_line, line, source[i:end], _line_prefix(source, i).strip() == "", "block",
            ))
            i = end
            continue
        if ch == '"':
            end = _skip_quoted(source, i, '"', multiline=False)
            line += source.count("\n", i, end)
            i = end
            continue
        if ch == "`":
            close = source.find("`", i + 1)
            end = n if close == -1 else close + 1
            line += source.count("\n", i, end)
            i = end
            continue
        if ch == "'":
            close = source.find("'", i + 1, i + 12)
            end = n if close == -1 else close + 1
            i = end
            continue
        i += 1
    return comments


def _scan_hash_comment(line: str) -> tuple[int, str] | None:
    """Locate the first YAML ``#`` comment outside quotes; return (column, text)."""
    quote: str | None = None
    escaped = False
    for index, ch in enumerate(line):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            continue
        if ch == "#":
            return index, line[index:]
    return None


def _hash_source_comments(source: str) -> list[SourceComment]:
    out: list[SourceComment] = []
    for lineno, line in enumerate(source.splitlines(), 1):
        found = _scan_hash_comment(line)
        if found is None:
            continue
        column, text = found
        out.append(SourceComment(lineno, lineno, text, line[:column].strip() == "", "hash"))
    return out


def _source_comments(rel_path: str, lang: str, source: str) -> list[SourceComment]:
    if lang == "python":
        return _python_source_comments(source)
    if lang == "js":
        return _js_source_comments(source, jsx=rel_path.lower().endswith(_JSX_EXTENSIONS))
    if lang == "rust":
        return _rust_source_comments(source)
    if lang == "go":
        return _go_source_comments(source)
    if lang == "hash":
        return _hash_source_comments(source)
    return []


def _scan_line_comment(line: str, *, js: bool) -> tuple[int, str] | None:
    """Locate the first comment marker outside quotes; return (column, comment_text)."""
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(line):
        ch = line[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            index += 1
            continue
        if ch in "'\"`":
            quote = ch
            index += 1
            continue
        if ch == "#" and not js:
            return index, line[index:]
        if js and line.startswith("//", index):
            return index, line[index:]
        index += 1
    return None


def _fallback_line_comments(lang: str, added_lines: list[tuple[int, str]]) -> list[SourceComment]:
    out: list[SourceComment] = []
    for lineno, text in added_lines:
        if lang == "hash" or lang == "python":
            found = _scan_hash_comment(text)
            kind = "hash" if lang == "hash" else "line"
        elif lang in ("js", "rust", "go"):
            found = _scan_line_comment(text, js=True)
            kind = "line"
        else:
            found = _scan_line_comment(text, js=False)
            kind = "line"
        if found is None:
            continue
        column, comment_text = found
        out.append(SourceComment(lineno, lineno, comment_text, text[:column].strip() == "", kind))
    return out


def _is_narration(comment_text: str) -> bool:
    """True when a line comment is an AI process-narration marker such as '# CHANGED: ...'."""
    text = comment_text.strip()
    if text.startswith("#"):
        return bool(_PY_NARRATION_RE.match(text))
    if text.startswith("//"):
        return bool(_JS_NARRATION_RE.match(text))
    return False


def _decomment_line(raw_line: str) -> str:
    stripped = raw_line.lstrip()
    if stripped.startswith("//"):
        body = stripped[2:]
    elif stripped.startswith("#"):
        body = stripped[1:]
    else:
        body = stripped
    return body[1:] if body.startswith(" ") else body


def _decomment_lines(raw_lines: list[str]) -> list[str]:
    """Strip the common indent and the comment markers from a block of comment lines."""
    dedented = textwrap.dedent("\n".join(raw_lines)).splitlines()
    return [_decomment_line(line) for line in dedented]


def _is_code_like_line(body: str, lang: str) -> bool:
    if lang == "python":
        return bool(
            _PY_CODE_SIGIL_RE.match(body)
            or _PY_CLOSE_ONLY_RE.match(body)
            or _PY_CONTINUATION_TAIL_RE.search(body)
        )
    if _JS_KEYWORD_RE.match(body):
        return True
    if _JS_PROSE_RE.match(body):
        return False
    return bool(
        _JS_CALL_RE.match(body) or _JS_ASSIGN_RE.match(body) or _JS_PUNCT_RE.match(body)
    )


def _code_clusters(raw_lines: list[str], lang: str) -> list[list[int]]:
    """Group code-like comment lines into clusters, tolerating short prose/directive gaps.

    Prose sentences, blank separators and lint directives are never code-like, so
    they cannot create a dead-code block on their own; a cluster needs at least
    ``DEAD_CODE_MIN_LINES`` code-like lines within ``_DEAD_CODE_MAX_GAP`` lines of
    each other.
    """
    code_indices = [
        idx for idx, raw in enumerate(raw_lines)
        if _is_code_like_line(_decomment_line(raw), lang)
    ]
    clusters: list[list[int]] = []
    for idx in code_indices:
        if clusters and idx - clusters[-1][-1] - 1 <= _DEAD_CODE_MAX_GAP:
            clusters[-1].append(idx)
        else:
            clusters.append([idx])
    return clusters


def _is_commented_out_python(bodies: list[str]) -> bool:
    try:
        tree = ast.parse("\n".join(bodies))
    except SyntaxError:
        return False
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        return True
    return False


def _is_commented_out_code(bodies: list[str], lang: str) -> bool:
    if lang == "python":
        return _is_commented_out_python(bodies)
    return any(line.rstrip().endswith((";", "{", "}", ")")) or "=>" in line for line in bodies if line.strip())


def _consecutive_runs(line_numbers: list[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    current: list[int] = []
    for lineno in line_numbers:
        if current and lineno == current[-1] + 1:
            current.append(lineno)
        else:
            if current:
                runs.append(current)
            current = [lineno]
    if current:
        runs.append(current)
    return runs


def _narration_violation(rel_path: str, lineno: int) -> dict[str, Any]:
    return {
        "rule_id": "COMMENT_NOISE",
        "file": rel_path,
        "line": lineno,
        "detail": (
            "Process-narration comment on an added line (e.g. '# CHANGED: ...'); "
            "it narrates the edit instead of explaining the code."
        ),
        "fix_hint": COMMENT_NOISE_FIX_HINT,
    }


def _dead_code_violation(rel_path: str, first_line: int, count: int, start: int, end: int) -> dict[str, Any]:
    return {
        "rule_id": "COMMENT_NOISE",
        "file": rel_path,
        "line": first_line,
        "detail": (
            f"Commented-out dead code block ({count} lines, {start}-{end}); "
            "delete it instead of keeping disabled code in comments."
        ),
        "fix_hint": COMMENT_NOISE_FIX_HINT,
    }


def detect_comment_noise(
    rel_path: str,
    added_lines: list[tuple[int, str]],
    *,
    source: str | None = None,
) -> list[dict[str, Any]]:
    """Detect narration comments and commented-out dead code on added/modified lines.

    ``added_lines`` is [(line_number, line_text)] from the diff. When the full
    ``source`` is supplied, comments are located with a syntax-aware scanner for
    that language (tokenizer for Python; string/template/regex/block-comment
    aware scanners for JS/TS, Rust and Go) before intersecting with added lines.
    """
    violations: list[dict[str, Any]] = []
    lang = _language_for(rel_path)
    added_set = {lineno for lineno, _ in added_lines}
    added_map = {lineno: text for lineno, text in added_lines}
    source_lines = source.splitlines() if source is not None else []
    if source is not None:
        comments = _source_comments(rel_path, lang, source)
    elif rel_path.lower().endswith(_JSX_EXTENSIONS):
        comments = []
        for run in _consecutive_runs(sorted(added_map)):
            fragment = "\n".join(added_map[line] for line in run)
            offset = run[0] - 1
            comments.extend(c._replace(start=c.start + offset, end=c.end + offset)
                            for c in _js_source_comments(fragment, jsx=True))
    else:
        comments = _fallback_line_comments(lang, added_lines)

    narration_lines: set[int] = set()
    for comment in comments:
        if comment.kind == "block" or comment.start not in added_set or comment.start in narration_lines:
            continue
        text = "// " + comment.text[2:-2].strip() if comment.kind == "jsx-block" else comment.text
        if not _is_narration(text):
            continue
        narration_lines.add(comment.start)
        violations.append(_narration_violation(rel_path, comment.start))

    if lang not in ("python", "js", "rust", "go"):
        return violations
    full_line = {
        c.start: c.text for c in comments
        if c.full_line and c.kind in ("line", "hash") and c.start == c.end
    }
    raw_by_line: dict[int, str] = {}
    for lineno in full_line:
        if source is not None and 0 < lineno <= len(source_lines):
            raw_by_line[lineno] = source_lines[lineno - 1]
        elif lineno in added_map:
            raw_by_line[lineno] = added_map[lineno]
    for run in _consecutive_runs(sorted(full_line)):
        raw_lines = [raw_by_line.get(lineno, full_line[lineno]) for lineno in run]
        for cluster in _code_clusters(raw_lines, lang):
            if len(cluster) < DEAD_CODE_MIN_LINES:
                continue
            cluster_lines = [run[idx] for idx in cluster]
            added_code = [lineno for lineno in cluster_lines if lineno in added_set]
            if len(added_code) < DEAD_CODE_MIN_LINES:
                continue
            bodies = _decomment_lines([raw_lines[idx] for idx in cluster])
            if not _is_commented_out_code(bodies, lang):
                continue
            violations.append(_dead_code_violation(
                rel_path, added_code[0], len(cluster_lines), cluster_lines[0], cluster_lines[-1],
            ))
    return violations



def _git_visible_files(repo: Path) -> list[Path] | None:
    """Return .gitignore-respecting file paths via git ls-files, or None if not a git repo."""
    if not (repo / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=str(repo),
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    files: list[Path] = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel_str = os.fsdecode(raw)
        rel = Path(rel_str)
        parts = rel.parts
        if any(p in IGNORED_DIRS for p in parts):
            continue
        if len(parts) >= 2 and parts[0] == ".project" and parts[1] == "03_EVIDENCE":
            continue
        full = repo / rel
        if full.is_file():
            files.append(full)
    return files


def _walk_repo_files(
    repo: Path,
    *,
    include_py: bool = True,
    include_ts_js: bool = True,
) -> tuple[list[Path], list[Path]]:
    """List repo source files respecting .gitignore when inside a git repo, with os.walk fallback."""
    py_files: list[Path] = []
    ts_js_files: list[Path] = []

    git_files = _git_visible_files(repo)
    if git_files is not None:
        for path in git_files:
            name = path.name
            if include_py and name.endswith(".py"):
                py_files.append(path)
            elif (
                include_ts_js
                and name.endswith(TS_JS_EXTENSIONS)
                and not name.endswith(TS_JS_DECLARATION_SUFFIXES)
            ):
                ts_js_files.append(path)
        py_files.sort()
        ts_js_files.sort()
        return py_files, ts_js_files

    for dirpath, dirnames, filenames in os.walk(repo):
        rel_dir = Path(dirpath).relative_to(repo)
        rel_parts = () if rel_dir == Path(".") else rel_dir.parts
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_DIRS and not (rel_parts == (".project",) and d == "03_EVIDENCE")
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            if include_py and name.endswith(".py"):
                py_files.append(path)
            elif (
                include_ts_js
                and name.endswith(TS_JS_EXTENSIONS)
                and not name.endswith(TS_JS_DECLARATION_SUFFIXES)
            ):
                ts_js_files.append(path)

    py_files.sort()
    ts_js_files.sort()
    return py_files, ts_js_files


def discover_python_files(repo: Path) -> list[Path]:
    """Return sorted Python files under repo excluding ignored directories."""
    return _walk_repo_files(repo, include_py=True, include_ts_js=False)[0]


def discover_ts_js_files(repo: Path) -> list[Path]:
    """Return sorted TS/JS source files under repo excluding declarations and ignored dirs."""
    return _walk_repo_files(repo, include_py=False, include_ts_js=True)[1]


def _module_names_for_file(rel_posix: str, has_src_pkg: bool) -> tuple[str, list[str]]:
    """Return (canonical_module_name, all_alias_names) for a relative .py path."""
    parts = list(PurePosixPath(rel_posix).parts)
    if parts[-1] == "__init__.py":
        mod_parts = parts[:-1]
    else:
        mod_parts = parts[:-1] + [parts[-1][:-3]]
    canonical = ".".join(mod_parts) if mod_parts else "__init__"
    aliases = [canonical]
    if has_src_pkg and len(mod_parts) >= 2 and mod_parts[0] == "src":
        aliases.append(".".join(mod_parts[1:]))
    return canonical, aliases


def _resolve_relative_base(canonical_mod: str, is_pkg_init: bool, level: int, module: str | None) -> str:
    """Resolve a relative import's base module name."""
    parts = canonical_mod.split(".") if canonical_mod else []
    pkg_parts = parts if is_pkg_init else parts[:-1]
    up = level - 1
    if up > 0:
        pkg_parts = pkg_parts[:-up] if up <= len(pkg_parts) else []
    if module:
        pkg_parts = pkg_parts + module.split(".")
    return ".".join(pkg_parts)


def _match_glob(rel_posix: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob pattern."""
    if fnmatch.fnmatch(rel_posix, pattern):
        return True
    if "**/" in pattern:
        collapsed = pattern.replace("**/", "")
        if fnmatch.fnmatch(rel_posix, collapsed):
            return True
    return PurePosixPath(rel_posix).match(pattern)


def _match_forbidden(imported: str, forbid: str) -> bool:
    """Return True if imported module matches a forbidden import prefix/glob."""
    if not imported or not forbid:
        return False
    if "*" in forbid or "?" in forbid:
        return fnmatch.fnmatch(imported, forbid)
    return imported == forbid or imported.startswith(forbid + ".") or imported.startswith(forbid + "/")


def _canonicalize_cycle(cycle: list[str]) -> list[str]:
    """Rotate a cycle [a, b, ..., a] so the lexicographically smallest node is first."""
    core = cycle[:-1]
    if not core:
        return cycle
    min_idx = min(range(len(core)), key=lambda idx: core[idx])
    rotated = core[min_idx:] + core[:min_idx]
    return rotated + [rotated[0]]


def _find_cycles(graph: dict[str, list[tuple[str, int]]]) -> list[tuple[list[str], int]]:
    """Find deterministic elementary cycles in a directed import graph."""
    found: dict[tuple[str, ...], tuple[list[str], int]] = {}
    nodes = sorted(graph.keys())
    visited_global: set[str] = set()

    def dfs(node: str, stack: list[str], stack_set: set[str], edge_lines: list[int]) -> None:
        visited_global.add(node)
        for neighbor, lineno in sorted(graph.get(node, []), key=lambda item: (item[0], item[1])):
            if neighbor in stack_set:
                idx = stack.index(neighbor)
                raw_cycle = stack[idx:] + [neighbor]
                canon = _canonicalize_cycle(raw_cycle)
                key = tuple(canon)
                if key not in found:
                    start_node = canon[0]
                    start_line = lineno
                    for pos, s_node in enumerate(stack[idx:]):
                        if s_node == start_node:
                            if idx + pos < len(edge_lines):
                                start_line = edge_lines[idx + pos]
                            elif pos == len(stack[idx:]) - 1:
                                start_line = lineno
                            break
                    found[key] = (canon, start_line)
            elif neighbor not in visited_global and neighbor in graph:
                stack.append(neighbor)
                stack_set.add(neighbor)
                edge_lines.append(lineno)
                dfs(neighbor, stack, stack_set, edge_lines)
                edge_lines.pop()
                stack_set.remove(neighbor)
                stack.pop()

    for start in nodes:
        if start not in visited_global:
            dfs(start, [start], {start}, [])

    return [found[k] for k in sorted(found.keys())]


def _is_type_checking_guard(test: ast.expr) -> bool:
    """Return True if an `if` condition is `TYPE_CHECKING` or `<mod>.TYPE_CHECKING`."""
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _collect_imports(
    tree: ast.AST,
    canonical: str,
    is_init: bool,
) -> list[tuple[str, int, bool]]:
    """Collect (module_name, lineno, is_runtime) from AST, marking local/TYPE_CHECKING deferred."""
    entries: list[tuple[str, int, bool]] = []

    def visit(node: ast.AST, is_runtime: bool) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                entries.append((alias.name, node.lineno, is_runtime))
            return
        if isinstance(node, ast.ImportFrom):
            base = (
                _resolve_relative_base(canonical, is_init, node.level, node.module)
                if node.level > 0
                else (node.module or "")
            )
            if base:
                entries.append((base, node.lineno, is_runtime))
            for alias in node.names:
                if alias.name != "*":
                    candidate = f"{base}.{alias.name}" if base else alias.name
                    entries.append((candidate, node.lineno, is_runtime))
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                visit(child, False)
            return
        if isinstance(node, ast.If) and _is_type_checking_guard(node.test):
            for child in node.body:
                visit(child, False)
            for child in node.orelse:
                visit(child, is_runtime)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, is_runtime)

    visit(tree, True)
    return entries


def _mask_non_newlines(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _strip_ts_js_comments(source: str) -> str:
    """Strip TS/JS comments and mask template text while preserving ${...} code and newlines."""
    if "`" not in source:
        return _TS_JS_TOKEN_RE.sub(
            lambda m: m.group(0) if m.group(0).startswith(("'", '"')) else _mask_non_newlines(m.group(0)),
            source,
        )

    out: list[str] = []
    mode_stack: list[str | int] = []
    i = 0
    n = len(source)
    while i < n:
        if mode_stack and mode_stack[-1] == "tmpl":
            m = _TS_JS_TMPL_STOP_RE.search(source, i)
            stop = m.start() if m else n
            out.append(_mask_non_newlines(source[i:stop]))
            if not m:
                break
            tok = m.group(0)
            if tok.startswith("\\"):
                out.append(_mask_non_newlines(tok))
            elif tok == "`":
                out.append("`")
                mode_stack.pop()
            else:
                out.append("  ")
                mode_stack.append(1)
            i = m.end()
            continue

        m = _TS_JS_ATOM_RE.search(source, i)
        stop = m.start() if m else n
        out.append(source[i:stop])
        if not m:
            break
        tok = m.group(0)
        if tok.startswith(("'", '"')):
            out.append(tok)
        elif tok.startswith("/"):
            out.append(_mask_non_newlines(tok))
        elif tok == "`":
            out.append("`")
            mode_stack.append("tmpl")
        elif tok == "{":
            out.append("{")
            if mode_stack:
                mode_stack[-1] = int(mode_stack[-1]) + 1
        elif mode_stack:
            depth = int(mode_stack[-1]) - 1
            if depth == 0:
                mode_stack.pop()
                out.append(" ")
            else:
                mode_stack[-1] = depth
                out.append("}")
        else:
            out.append("}")
        i = m.end()

    return "".join(out)


def _is_all_inline_type_clause(clause: str) -> bool:
    """Return True if a `{ type A, type B }` import/export clause only imports types."""
    stripped = clause.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return False
    inner = stripped[1:-1].strip()
    if not inner:
        return False
    items = [item.strip() for item in inner.split(",") if item.strip()]
    return bool(items) and all(re.match(r"^type\s+", item) is not None for item in items)


def _in_string_span(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def _extract_ts_js_imports(source: str) -> list[tuple[str, int, bool]]:
    """Extract deterministic static TS/JS imports as (specifier, lineno, is_type_only)."""
    cleaned = _strip_ts_js_comments(source)
    string_spans = [m.span() for m in _TS_STRING_RE.finditer(cleaned)]
    matches: list[tuple[int, str, int, bool]] = []

    for match in _TS_IMPORT_FROM_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        is_type = bool(match.group(2)) or _is_all_inline_type_clause(match.group(3))
        spec = match.group(5)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, is_type))

    for match in _TS_SIDE_EFFECT_IMPORT_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        spec = match.group(3)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, False))

    for match in _TS_EXPORT_FROM_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        is_type = bool(match.group(2)) or _is_all_inline_type_clause(match.group(3))
        spec = match.group(5)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, is_type))

    for match in _TS_REQUIRE_RE.finditer(cleaned):
        pos = match.start()
        if _in_string_span(pos, string_spans):
            continue
        spec = match.group(2)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, False))

    matches.sort(key=lambda item: (item[2], item[0]))
    return [(spec, lineno, is_type) for _, spec, lineno, is_type in matches]


def _strip_jsonc(text: str) -> str:
    """Strip JSONC comments and trailing commas outside string literals."""
    no_comments = _JSONC_COMMENT_RE.sub(
        lambda m: m.group(0) if m.group(0).startswith('"') else "",
        text,
    )
    return _JSONC_COMMA_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else m.group(0),
        no_comments,
    )


def _load_tsconfig_paths(repo: Path) -> tuple[str | None, dict[str, list[str]]]:
    """Read compilerOptions.baseUrl and compilerOptions.paths from tsconfig/jsconfig."""
    for name in ("tsconfig.json", "jsconfig.json"):
        cfg_path = repo / name
        if not cfg_path.is_file():
            continue
        try:
            data = json.loads(_strip_jsonc(cfg_path.read_text(encoding="utf-8", errors="replace")))
        except (OSError, json.JSONDecodeError):
            return None, {}
        if not isinstance(data, dict):
            return None, {}
        opts = data.get("compilerOptions")
        if not isinstance(opts, dict):
            return None, {}
        base_url = opts.get("baseUrl") if isinstance(opts.get("baseUrl"), str) else None
        raw_paths = opts.get("paths")
        paths: dict[str, list[str]] = {}
        if isinstance(raw_paths, dict):
            for pat, targets in raw_paths.items():
                if isinstance(pat, str) and isinstance(targets, list):
                    clean_targets = [t for t in targets if isinstance(t, str)]
                    if clean_targets:
                        paths[pat] = clean_targets
        return base_url, paths
    return None, {}


def _probe_ts_js_candidates(base_posix: str, ts_js_set: set[str]) -> str | None:
    """Resolve a normalized repo-relative POSIX path to an existing discovered TS/JS file."""
    cleaned = base_posix.strip("/")
    if cleaned not in ("", "."):
        if cleaned in ts_js_set:
            return cleaned

        for esm_ext, target_exts in _TS_JS_ESM_EXT_MAP.items():
            if cleaned.endswith(esm_ext):
                stem = cleaned[: -len(esm_ext)]
                for target_ext in target_exts:
                    candidate = f"{stem}{target_ext}"
                    if candidate in ts_js_set:
                        return candidate

        for ext in TS_JS_EXTENSIONS:
            candidate = f"{cleaned}{ext}"
            if candidate in ts_js_set:
                return candidate

    prefix = "" if cleaned in ("", ".") else f"{cleaned}/"
    for ext in TS_JS_EXTENSIONS:
        idx_candidate = f"{prefix}index{ext}"
        if idx_candidate in ts_js_set:
            return idx_candidate

    return None


def _normalize_repo_path(base_dir: str, target: str) -> str | None:
    """Normalize a POSIX path relative to base_dir; return None if it escapes repo root."""
    joined = f"{base_dir}/{target}" if base_dir and base_dir != "." else target
    norm = posixpath.normpath(joined)
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def _resolve_ts_js_specifier(
    specifier: str,
    importer_rel_posix: str,
    ts_js_set: set[str],
    base_url: str | None,
    paths: dict[str, list[str]],
) -> str | None:
    """Resolve a TS/JS import specifier to a discovered repo-relative POSIX path, or None."""
    if not specifier:
        return None

    if specifier.startswith("./") or specifier.startswith("../") or specifier in (".", ".."):
        importer_dir = PurePosixPath(importer_rel_posix).parent.as_posix()
        norm = _normalize_repo_path(importer_dir, specifier)
        if norm is None:
            return None
        return _probe_ts_js_candidates(norm, ts_js_set)

    base_dir = base_url.strip("/") if base_url else ""
    if base_dir == ".":
        base_dir = ""

    matched_candidates: list[str] = []
    for pattern, targets in paths.items():
        if "*" in pattern:
            prefix, suffix = pattern.split("*", 1)
            if (
                specifier.startswith(prefix)
                and specifier.endswith(suffix)
                and len(specifier) >= len(prefix) + len(suffix)
            ):
                matched = specifier[len(prefix) : len(specifier) - len(suffix) if suffix else None]
                matched_candidates.extend(target_pat.replace("*", matched) for target_pat in targets)
        elif specifier == pattern:
            matched_candidates.extend(targets)

    for candidate in matched_candidates:
        norm = _normalize_repo_path(base_dir, candidate)
        if norm is not None:
            resolved = _probe_ts_js_candidates(norm, ts_js_set)
            if resolved is not None:
                return resolved

    if base_url is not None:
        norm = _normalize_repo_path(base_dir, specifier)
        if norm is not None:
            return _probe_ts_js_candidates(norm, ts_js_set)

    return None


def _check_boundary_rules(
    rel_posix: str,
    raw_import: str,
    match_candidates: list[str],
    lineno: int,
    rules: list[dict[str, Any]],
    violations: list[dict[str, Any]],
) -> None:
    """Append architecture boundary violations for a single import entry."""
    for rule in rules:
        from_globs: list[str] = []
        if isinstance(rule.get("from_globs"), list):
            from_globs.extend(str(g) for g in rule["from_globs"] if g)
        if rule.get("from_glob"):
            from_globs.append(str(rule["from_glob"]))
        matched_glob = next((g for g in from_globs if _match_glob(rel_posix, g)), "")
        if not matched_glob:
            continue
        forbid_list: list[str] = []
        if "forbid_import" in rule and rule["forbid_import"]:
            forbid_list.append(str(rule["forbid_import"]))
        if isinstance(rule.get("forbid_imports"), list):
            forbid_list.extend(str(x) for x in rule["forbid_imports"] if x)
        for forbid in forbid_list:
            if any(_match_forbidden(cand, forbid) for cand in match_candidates):
                violations.append(
                    {
                        "rule_id": str(rule.get("rule_id") or "ARCHITECTURE_BOUNDARY"),
                        "file": rel_posix,
                        "line": lineno,
                        "detail": (
                            f"Forbidden import {raw_import!r} in {rel_posix} "
                            f"(from_glob={matched_glob!r}, forbid_import={forbid!r})"
                        ),
                        "fix_hint": str(rule.get("fix_hint") or (
                            f"Remove dependency on {forbid!r} from {rel_posix}; "
                            "extract a shared interface or move logic to an allowed layer."
                        )),
                    }
                )


def check_ast_and_boundaries(
    repo: Path,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Scan Python and TS/JS files, detect circular imports, and enforce boundary rules."""
    py_files, ts_js_files = _walk_repo_files(repo, include_py=True, include_ts_js=True)
    has_src_pkg = (repo / "src").is_dir() and not (repo / "src" / "__init__.py").exists()

    alias_to_canonical: dict[str, str] = {}
    canonical_to_rel: dict[str, str] = {}
    file_records: list[tuple[Path, str, str, bool]] = []

    for path in py_files:
        rel_posix = path.relative_to(repo).as_posix()
        canonical, aliases = _module_names_for_file(rel_posix, has_src_pkg)
        is_init = path.name == "__init__.py"
        canonical_to_rel[canonical] = rel_posix
        for alias in aliases:
            alias_to_canonical[alias] = canonical
        file_records.append((path, rel_posix, canonical, is_init))

    ts_js_records: list[tuple[Path, str]] = []
    ts_js_set: set[str] = set()
    for path in ts_js_files:
        rel_posix = path.relative_to(repo).as_posix()
        ts_js_set.add(rel_posix)
        canonical_to_rel[rel_posix] = rel_posix
        ts_js_records.append((path, rel_posix))

    graph: dict[str, list[tuple[str, int]]] = {canon: [] for _, _, canon, _ in file_records}
    for _, rel_posix in ts_js_records:
        graph[rel_posix] = []
    violations: list[dict[str, Any]] = []

    for path, rel_posix, canonical, is_init in file_records:
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=rel_posix)
        except SyntaxError as exc:
            violations.append(
                {
                    "rule_id": "SYNTAX_ERROR",
                    "file": rel_posix,
                    "line": exc.lineno or 1,
                    "detail": f"Python syntax error: {exc.msg}",
                    "fix_hint": "Fix syntax error before running static quality gate.",
                }
            )
            continue

        imported_entries = _collect_imports(tree, canonical, is_init)

        seen_edges: set[tuple[str, int]] = set()
        for mod_name, lineno, is_runtime in imported_entries:
            target = alias_to_canonical.get(mod_name)
            if is_runtime and target is not None and target != canonical and (target, lineno) not in seen_edges:
                seen_edges.add((target, lineno))
                graph[canonical].append((target, lineno))

            candidates = [mod_name] if target is None else [mod_name, target]
            _check_boundary_rules(rel_posix, mod_name, candidates, lineno, rules, violations)

    if ts_js_records:
        base_url, tsconfig_paths = _load_tsconfig_paths(repo)
        for path, rel_posix in ts_js_records:
            source = path.read_text(encoding="utf-8", errors="replace")
            seen_ts_edges: set[tuple[str, int]] = set()
            for spec, lineno, is_type_only in _extract_ts_js_imports(source):
                resolved = _resolve_ts_js_specifier(spec, rel_posix, ts_js_set, base_url, tsconfig_paths)
                if (
                    not is_type_only
                    and resolved is not None
                    and resolved != rel_posix
                    and (resolved, lineno) not in seen_ts_edges
                ):
                    seen_ts_edges.add((resolved, lineno))
                    graph[rel_posix].append((resolved, lineno))

                candidates = [spec]
                if resolved is not None:
                    candidates.append(resolved)
                    no_ext = os.path.splitext(resolved)[0]
                    if no_ext != resolved:
                        candidates.append(no_ext)
                _check_boundary_rules(rel_posix, spec, candidates, lineno, rules, violations)

    cycles = _find_cycles(graph)
    cycle_chains: list[str] = []
    for cycle_nodes, lineno in cycles:
        chain = " -> ".join(cycle_nodes)
        cycle_chains.append(chain)
        first_file = canonical_to_rel.get(cycle_nodes[0], cycle_nodes[0])
        violations.append(
            {
                "rule_id": "CIRCULAR_IMPORT",
                "file": first_file,
                "line": lineno,
                "cycle": chain,
                "detail": f"Circular import detected: {chain}",
                "fix_hint": (
                    "Break the circular dependency by extracting shared symbols into "
                    "a lower-layer module or using local imports."
                ),
            }
        )

    deduped: list[dict[str, Any]] = []
    seen_violations: set[tuple[Any, ...]] = set()
    for v in violations:
        key = (v.get("rule_id"), v.get("file"), v.get("line"))
        if key in seen_violations:
            continue
        seen_violations.add(key)
        deduped.append(v)
    return {
        "files_scanned": len(py_files) + len(ts_js_files),
        "has_py": len(py_files) > 0,
        "cycles": cycle_chains,
        "violations": deduped,
    }


def _detect_applicable_tools(repo: Path, has_py: bool) -> list[str]:
    tools: list[str] = []
    if has_py:
        tools.extend(["ruff", "mypy", "pyright"])
    if (repo / "Cargo.toml").exists():
        tools.append("cargo")
    if (repo / "tsconfig.json").exists():
        tools.append("tsc")
    return tools


def _resolve_tool_executable(tool: str, repo: Path, local_root: Path | None = None) -> str | None:
    """Resolve a tool on PATH or from `<root>/node_modules/.bin` (repo-local shims included)."""
    exe = shutil.which(tool)
    if exe is not None:
        return exe
    names = (f"{tool}.cmd", tool) if os.name == "nt" else (tool,)
    roots = [root for root in (local_root, repo) if root is not None]
    for root in roots:
        bin_dir = root / "node_modules" / ".bin"
        for name in names:
            candidate = bin_dir / name
            if candidate.is_file():
                return str(candidate)
    return None


_CARGO_COPY_IGNORE = (".git", "target", "node_modules", "dist", "dist-release", ".venv", "venv",
                      ".mypy_cache", ".ruff_cache", ".pytest_cache", "__pycache__")


def _run_cargo_probe(cargo_exe: str, repo: Path) -> dict[str, Any]:
    """Run Clippy (or cargo check) on an isolated copy so the worktree stays byte-clean."""
    with tempfile.TemporaryDirectory(prefix="riglock-cargo-") as tmp:
        tmp_path = Path(tmp)
        source = tmp_path / "workspace"
        target_dir = tmp_path / "target"
        shutil.copytree(repo, source, ignore=shutil.ignore_patterns(*_CARGO_COPY_IGNORE), symlinks=False)
        env = {**os.environ, "CARGO_TARGET_DIR": str(target_dir), "CARGO_NET_OFFLINE": "true"}
        clippy_version = subprocess.run(
            [cargo_exe, "clippy", "--version"], cwd=str(source), capture_output=True, text=True,
            encoding="utf-8", errors="replace", env=env,
        )
        if clippy_version.returncode == 0:
            command = [cargo_exe, "clippy", "--all-targets", "--offline", "--", "-D", "warnings"]
        else:
            command = [cargo_exe, "check", "--all-targets", "--offline"]
        proc = subprocess.run(
            command, cwd=str(source), capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
        )
    return {
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "exit_code": proc.returncode,
        "reason": "" if proc.returncode == 0 else f"cargo exited with code {proc.returncode}",
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-4000:],
    }


def _link_node_modules(snapshot: Path, local_root: Path | None) -> tuple[Path, str] | None:
    """Best-effort link of `<local_root>/node_modules` into a snapshot (symlink or Windows junction)."""
    if local_root is None:
        return None
    source = (local_root / "node_modules").resolve()
    target = snapshot / "node_modules"
    if not source.is_dir() or target.exists() or snapshot.resolve() == local_root.resolve():
        return None
    try:
        if os.name == "nt":
            created = subprocess.run(
                [os.environ.get("COMSPEC", "cmd.exe"), "/c", "mklink", "/J", str(target), str(source)],
                capture_output=True, text=True, check=False,
            )
            if created.returncode != 0:
                return None
            return target, "junction"
        os.symlink(source, target, target_is_directory=True)
        return target, "symlink"
    except OSError:
        return None


def _unlink_node_modules(link: tuple[Path, str] | None) -> None:
    """Remove only the link/junction created by ``_link_node_modules`` (never its target)."""
    if link is None:
        return
    target, kind = link
    try:
        if kind == "junction":
            os.rmdir(target)
        else:
            os.unlink(target)
    except OSError:
        pass


def run_toolchain_probe(
    repo: Path,
    has_py: bool,
    run_typecheck: bool,
    required_tools: list[str],
    *,
    local_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Probe installed lint/typecheck tools without ever faking PASS on missing tools.

    ``repo`` is the tree the tools analyse (may be a snapshot); ``local_root`` is
    the checkout whose ``node_modules/.bin`` supplies repo-local shims when the
    analysed tree is a snapshot that does not include untracked dependencies.
    """
    if not run_typecheck and not required_tools:
        return []

    tools_to_check: list[str] = []
    if run_typecheck:
        for t in _detect_applicable_tools(repo, has_py):
            if t not in tools_to_check:
                tools_to_check.append(t)
    for req in required_tools:
        if req not in tools_to_check:
            tools_to_check.append(req)

    required_set = set(required_tools)
    results: list[dict[str, Any]] = []
    dependency_link = _link_node_modules(repo, local_root)
    try:
        for tool in tools_to_check:
            exe = _resolve_tool_executable(tool, repo, local_root)
            if exe is None:
                is_req = tool in required_set
                results.append({
                    "tool": tool, "required": is_req, "status": "FAIL" if is_req else "SKIP",
                    "exit_code": 1 if is_req else None, "reason": f"Tool {tool!r} not found on PATH",
                    "stdout": "", "stderr": "",
                })
                continue

            if tool == "cargo":
                outcome = _run_cargo_probe(exe, repo)
            else:
                cmd = TOOL_DEFS.get(tool, {}).get("cmd", [tool])
                proc = subprocess.run(
                    [exe, *cmd[1:]], cwd=str(repo), capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                )
                outcome = {
                    "status": "PASS" if proc.returncode == 0 else "FAIL",
                    "exit_code": proc.returncode,
                    "reason": "" if proc.returncode == 0 else f"{tool} exited with code {proc.returncode}",
                    "stdout": proc.stdout[-4000:],
                    "stderr": proc.stderr[-4000:],
                }
            results.append({"tool": tool, "required": tool in required_set, **outcome})
    finally:
        _unlink_node_modules(dependency_link)

    return results


def policy_schema_errors(policy: Any) -> list[str]:
    """Validate the RISK_POLICY keys this gate consumes; return human-readable errors."""
    if not isinstance(policy, dict):
        return ["policy must be a JSON object"]

    def is_str_list(value: Any) -> bool:
        return isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value)

    errors: list[str] = []
    if "toolchain" in policy:
        raw = policy["toolchain"]
        if isinstance(raw, bool):
            pass
        elif isinstance(raw, dict):
            if "enabled" in raw and not isinstance(raw["enabled"], bool):
                errors.append("toolchain.enabled must be a boolean")
            if "typecheck" in raw and not isinstance(raw["typecheck"], bool):
                errors.append("toolchain.typecheck must be a boolean")
            if "require_tools" in raw and not is_str_list(raw["require_tools"]):
                errors.append("toolchain.require_tools must be a list of non-empty strings")
        else:
            errors.append("toolchain must be a boolean or an object")
    if "typecheck" in policy and not isinstance(policy["typecheck"], bool):
        errors.append("typecheck must be a boolean")
    for key in ("required_tools", "require_tools"):
        if key in policy and not is_str_list(policy[key]):
            errors.append(f"{key} must be a list of non-empty strings")
    if "comment_noise" in policy and not isinstance(policy["comment_noise"], bool):
        errors.append("comment_noise must be a boolean")
    for key in ("architecture_boundaries", "forbidden_imports", "custom_diff_rules"):
        if key in policy and not isinstance(policy[key], list):
            errors.append(f"{key} must be a list")
    for key in ("max_files_changed", "max_lines_changed"):
        if key in policy and (isinstance(policy[key], bool) or not isinstance(policy[key], int)):
            errors.append(f"{key} must be an integer")
    for key in ("test_paths", "protected_paths"):
        if key in policy and not is_str_list(policy[key]):
            errors.append(f"{key} must be a list of non-empty strings")
    return errors


def toolchain_settings(policy: dict[str, Any] | None) -> dict[str, Any]:
    """Resolve {typecheck, require_tools} from RISK_POLICY toolchain keys (opt-in, fail-closed).

    Raises ValueError when the toolchain keys do not match the schema so callers
    fail closed instead of silently probing zero tools.
    """
    settings: dict[str, Any] = {"typecheck": False, "require_tools": []}
    if policy is None:
        return settings
    errors = policy_schema_errors(policy)
    if errors:
        raise ValueError("; ".join(errors))
    if not isinstance(policy, dict):
        return settings
    raw_toolchain = policy.get("toolchain")
    if isinstance(raw_toolchain, bool):
        settings["typecheck"] = raw_toolchain
    elif isinstance(raw_toolchain, dict):
        enabled = raw_toolchain.get("enabled", True)
        settings["typecheck"] = bool(raw_toolchain.get("typecheck", enabled))
        if isinstance(raw_toolchain.get("require_tools"), list):
            settings["require_tools"].extend(str(t) for t in raw_toolchain["require_tools"] if t)
    if policy.get("typecheck") is True:
        settings["typecheck"] = True
    for key in ("required_tools", "require_tools"):
        if isinstance(policy.get(key), list):
            settings["require_tools"].extend(str(t) for t in policy[key] if t)
    settings["require_tools"] = list(dict.fromkeys(settings["require_tools"]))
    return settings


def toolchain_violations(tool_checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert failing toolchain probe results into structured violations."""
    violations: list[dict[str, Any]] = []
    for tc in tool_checks:
        if tc.get("status") != "FAIL":
            continue
        tool = str(tc.get("tool", ""))
        missing_required = tc.get("required") and "not found" in str(tc.get("reason", ""))
        rule_id = "REQUIRED_TOOL_MISSING" if missing_required else "TOOLCHAIN_PROBE_FAILED"
        detail = (
            f"Required toolchain {tool!r} is missing: {tc.get('reason', '')}" if missing_required
            else f"Toolchain {tool!r} failed: {tc.get('reason', '')}"
        )
        violations.append({
            "rule_id": rule_id,
            "file": ".",
            "line": 0,
            "detail": detail,
            "fix_hint": (
                f"Fix the findings reported by {tool!r} (or install/pin it in CI) instead of skipping the check."
            ),
        })
    return violations


def load_policy_strict(target: Path) -> tuple[dict[str, Any], list[str]]:
    """Read and validate a policy file; return (policy, errors) without silently defaulting."""
    if not target.is_file():
        return {}, []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"invalid JSON in {target.name}: {exc}"]
    if not isinstance(data, dict):
        return {}, [f"{target.name} must be a JSON object"]
    errors = policy_schema_errors(data)
    return (data if not errors else {}), errors


def policy_errors_violations(errors: list[str], label: str) -> list[dict[str, Any]]:
    """Convert policy schema errors into structured fail-closed violations."""
    return [
        {
            "rule_id": "POLICY_INVALID",
            "file": label,
            "line": 0,
            "detail": f"Invalid policy: {error}",
            "fix_hint": "Fix RISK_POLICY.json so gates fail closed on a valid policy.",
        }
        for error in errors
    ]


def evaluate_repo(
    repo: Path,
    policy_path: Path | None = None,
    typecheck: bool | None = None,
    require_tools: list[str] | None = None,
    policy: dict[str, Any] | None = None,
    local_root: Path | None = None,
) -> dict[str, Any]:
    """Run all static quality checks on repo and return structured report.

    ``typecheck``/``require_tools`` default to None, meaning "use the policy
    settings"; explicit values are ORed in so a CLI opt-in always wins.
    """
    t0 = time.monotonic()
    repo = repo.resolve()
    rules = load_boundary_rules(repo, policy_path)
    ast_report = check_ast_and_boundaries(repo, rules)
    policy_source = policy_path if policy_path is not None else repo / ".project" / "RISK_POLICY.json"
    if isinstance(policy, dict):
        effective_policy = dict(policy)
        policy_errors = policy_schema_errors(effective_policy)
        policy_label = ".project/RISK_POLICY.json"
    else:
        effective_policy, policy_errors = load_policy_strict(policy_source)
        policy_label = policy_source.name
    violations = [*ast_report["violations"], *policy_errors_violations(policy_errors, policy_label)]
    tool_checks: list[dict[str, Any]] = []
    if not policy_errors:
        settings = toolchain_settings(effective_policy)
        run_typecheck = settings["typecheck"] if typecheck is None else bool(typecheck or settings["typecheck"])
        required = list(dict.fromkeys([*settings["require_tools"], *(require_tools or [])]))
        tool_checks = run_toolchain_probe(
            repo=repo,
            has_py=bool(ast_report.get("has_py", False)),
            run_typecheck=run_typecheck,
            required_tools=required,
            local_root=local_root,
        )
        violations.extend(toolchain_violations(tool_checks))
    passed = not violations

    return {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "repo": str(repo),
        "files_scanned": ast_report["files_scanned"],
        "cycles": ast_report["cycles"],
        "violations": violations,
        "tool_checks": tool_checks,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="PED v6.0 Static Type & Architecture Boundary Gate (0-Token)."
    )
    ap.add_argument("--repo", default=".", help="Target repository path (default: .)")
    ap.add_argument("--policy", default=None, help="Optional policy JSON path")
    ap.add_argument("--typecheck", action="store_true", help="Run type/lint toolchain probe")
    ap.add_argument(
        "--require-tool",
        action="append",
        default=[],
        help="Require named tool to be installed and pass (fail closed if missing)",
    )
    args = ap.parse_args(argv)

    repo = Path(args.repo)
    if not repo.is_dir():
        print(json.dumps({"status": "FAIL", "passed": False, "error": f"Repo not found: {repo}"}))
        return 1

    policy_path = Path(args.policy) if args.policy else None
    report = evaluate_repo(
        repo=repo,
        policy_path=policy_path,
        typecheck=args.typecheck,
        require_tools=args.require_tool,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
