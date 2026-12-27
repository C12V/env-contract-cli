from __future__ import annotations

import re
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
}


def _parse_quoted(text: str, start: int, quote: str) -> tuple[str, int]:
    idx = start + 1
    out: list[str] = []
    length = len(text)

    while idx < length:
        ch = text[idx]
        if quote == '"' and ch == "\\" and idx + 1 < length:
            nxt = text[idx + 1]
            out.append(_ESCAPES.get(nxt, "\\" + nxt))
            idx += 2
            continue
        if ch == quote:
            return "".join(out), idx + 1
        out.append(ch)
        idx += 1

    raise ValueError(f"Unterminated {quote} quote in .env file")


def _strip_unquoted_comment(raw: str) -> str:
    for idx, ch in enumerate(raw):
        if ch == "#" and idx > 0 and raw[idx - 1].isspace():
            return raw[:idx].rstrip()
        if ch == "#" and idx == 0:
            return ""
    return raw.strip()


def parse_dotenv(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    idx = 0
    length = len(text)

    while idx < length:
        while idx < length and text[idx] in " \t\r\n":
            idx += 1
        if idx >= length:
            break

        if text[idx] == "#":
            while idx < length and text[idx] != "\n":
                idx += 1
            continue

        line_end = text.find("\n", idx)
        if line_end == -1:
            line_end = length
        eq_pos = text.find("=", idx, line_end)
        if eq_pos == -1:
            bad_line = text[idx:line_end].strip()
            raise ValueError(f"Invalid .env line (missing '='): {bad_line}")

        raw_key = text[idx:eq_pos].strip()
        if raw_key.startswith("export ") or raw_key.startswith("export\t"):
            raw_key = raw_key[6:].strip()
        if not _KEY_RE.match(raw_key):
            raise ValueError(f"Invalid environment variable name: {raw_key!r}")

        val_start = eq_pos + 1
        while val_start < line_end and text[val_start] in " \t":
            val_start += 1

        if val_start < length and text[val_start] in ('"', "'"):
            quote = text[val_start]
            value, after_quote = _parse_quoted(text, val_start, quote)
            rest_end = text.find("\n", after_quote)
            if rest_end == -1:
                rest_end = length
            trailing = text[after_quote:rest_end].strip()
            if trailing and not trailing.startswith("#"):
                raise ValueError(f"Unexpected trailing characters after quoted value for {raw_key}")
            idx = rest_end + 1
        else:
            raw_value = text[val_start:line_end]
            value = _strip_unquoted_comment(raw_value)
            idx = line_end + 1

        result[raw_key] = value

    return result


def parse_dotenv_file(path: Path) -> dict[str, str]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f".env file not found: {path}")
    return parse_dotenv(resolved.read_text(encoding="utf-8"))
