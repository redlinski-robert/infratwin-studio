#!/usr/bin/env python3
"""Minimal strict YAML 1.2 subset loader using Python 3.12 stdlib only.

Supports mappings, sequences, nested block structures, inline JSON-like lists/dicts,
single/double-quoted strings, booleans, integers, floats, null, and '#' comments.
Equivalence with PyYAML (`yaml.safe_load`) is verified by unit tests.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+$")


class YamlParseError(ValueError):
    """Raised when a YAML contract file contains invalid or unsupported syntax."""


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_inline(inner):
            key, sep, item_val = _split_key_value(part)
            if not sep:
                raise YamlParseError(f"Invalid inline mapping entry: {part!r}")
            out[str(_parse_scalar(key))] = _parse_scalar(item_val)
        return out
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise YamlParseError(f"Invalid double-quoted YAML string {val!r}: {exc}") from exc
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if _INT_RE.fullmatch(val):
        return int(val)
    if _FLOAT_RE.fullmatch(val):
        return float(val)
    return val


def _split_inline(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _split_key_value(text: str) -> tuple[str, bool, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), True, text[idx + 1 :].strip()
    return text, False, ""


def _tokenize(text: str) -> list[tuple[int, int, str]]:
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise YamlParseError(f"Line {lineno}: tabs are not allowed for YAML indentation")
        cleaned = _strip_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((lineno, indent, cleaned.strip()))
    return tokens


def _parse_block(tokens: list[tuple[int, int, str]], pos: int, expected_indent: int) -> tuple[Any, int]:
    if pos >= len(tokens):
        return None, pos
    lineno, indent, content = tokens[pos]
    if indent < expected_indent:
        return None, pos
    if content == "-" or content.startswith("- "):
        return _parse_list(tokens, pos, indent)
    _, has_colon, _ = _split_key_value(content)
    if has_colon:
        return _parse_dict(tokens, pos, indent)
    return _parse_scalar(content), pos + 1


def _parse_list(tokens: list[tuple[int, int, str]], pos: int, list_indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while pos < len(tokens):
        lineno, indent, content = tokens[pos]
        if indent < list_indent:
            break
        if indent > list_indent:
            raise YamlParseError(f"Line {lineno}: unexpected indentation in list ({indent} > {list_indent})")
        if content != "-" and not content.startswith("- "):
            break
        rest = content[1:].strip() if content.startswith("- ") else ""
        pos += 1
        if not rest:
            if pos < len(tokens) and tokens[pos][1] > list_indent:
                val, pos = _parse_block(tokens, pos, tokens[pos][1])
                items.append(val)
            else:
                items.append(None)
            continue

        key, has_colon, val_str = _split_key_value(rest)
        if has_colon:
            entry: dict[str, Any] = {}
            item_indent = list_indent + 2
            k = str(_parse_scalar(key))
            if val_str:
                entry[k] = _parse_scalar(val_str)
            elif pos < len(tokens) and tokens[pos][1] > item_indent:
                entry[k], pos = _parse_block(tokens, pos, tokens[pos][1])
            else:
                entry[k] = None
            if pos < len(tokens) and tokens[pos][1] == item_indent and not tokens[pos][2].startswith("- "):
                extra, pos = _parse_dict(tokens, pos, item_indent)
                entry.update(extra)
            items.append(entry)
        else:
            items.append(_parse_scalar(rest))
    return items, pos


def _parse_dict(tokens: list[tuple[int, int, str]], pos: int, dict_indent: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while pos < len(tokens):
        lineno, indent, content = tokens[pos]
        if indent < dict_indent:
            break
        if indent > dict_indent:
            raise YamlParseError(f"Line {lineno}: unexpected indentation in mapping ({indent} > {dict_indent})")
        if content == "-" or content.startswith("- "):
            break
        key_raw, has_colon, val_str = _split_key_value(content)
        if not has_colon:
            raise YamlParseError(f"Line {lineno}: expected 'key: value' mapping entry, got {content!r}")
        key = str(_parse_scalar(key_raw))
        pos += 1
        if val_str:
            mapping[key] = _parse_scalar(val_str)
        elif pos < len(tokens) and tokens[pos][1] > dict_indent:
            val, pos = _parse_block(tokens, pos, tokens[pos][1])
            mapping[key] = val
        elif pos < len(tokens) and tokens[pos][1] == dict_indent and (
            tokens[pos][2] == "-" or tokens[pos][2].startswith("- ")
        ):
            val, pos = _parse_list(tokens, pos, dict_indent)
            mapping[key] = val
        else:
            mapping[key] = None
    return mapping, pos


def load_yaml_text(text: str) -> Any:
    """Parse a strict YAML 1.2 subset string into Python primitives."""
    tokens = _tokenize(text)
    if not tokens:
        return {}
    result, pos = _parse_block(tokens, 0, tokens[0][1])
    if pos != len(tokens):
        lineno, _, content = tokens[pos]
        raise YamlParseError(f"Line {lineno}: trailing unparsed YAML content {content!r}")
    return result


def load_yaml_file(path: Path) -> Any:
    """Read and parse a UTF-8 YAML file using Python stdlib only."""
    return load_yaml_text(path.read_text(encoding="utf-8"))
