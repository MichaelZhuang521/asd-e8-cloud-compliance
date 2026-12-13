"""A small, dependency-free HCL parser for Terraform ``.tf`` files.

This is intentionally a *subset* of HCL: it parses ``resource`` blocks, nested
blocks (``ingress { ... }``), attribute assignments, strings, heredocs, lists,
maps, and common function-call/reference expressions (kept as opaque strings).
It does not evaluate expressions.  For full fidelity use
``terraform show -json`` and feed the resulting JSON to
:func:`~asde8.providers.static.terraform_json.load_terraform_json`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .. import cloud_from_type
from ...models import Resource


class HclParseError(RuntimeError):
    """Raised when a ``.tf`` file cannot be parsed."""


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

def _read_string(text: str, i: int) -> Tuple[str, int]:
    """Read a double-quoted string starting at ``text[i] == '"'``."""

    n = len(text)
    j = i + 1
    out: List[str] = []
    escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
    while j < n:
        c = text[j]
        if c == "\\" and j + 1 < n:
            nxt = text[j + 1]
            out.append(escapes.get(nxt, nxt))
            j += 2
            continue
        if c == '"':
            j += 1
            break
        out.append(c)
        j += 1
    return "".join(out), j


def _read_paren_group(text: str, i: int) -> Tuple[str, int]:
    """Read a balanced ``(...)`` group starting at ``text[i] == '('``."""

    n = len(text)
    depth = 0
    j = i
    while j < n:
        c = text[j]
        if c == '"':
            _, j = _read_string(text, j)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                j += 1
                break
        j += 1
    return text[i:j], j


def _read_heredoc(text: str, i: int) -> Tuple[str, int]:
    """Read a ``<<EOF`` or ``<<-EOF`` heredoc starting at ``text[i:i+2] == '<<'``."""

    n = len(text)
    j = i + 2
    if j < n and text[j] == "-":
        j += 1
    start = j
    while j < n and text[j] not in "\r\n":
        j += 1
    marker = text[start:j].strip()
    if j < n and text[j] == "\r":
        j += 1
    if j < n and text[j] == "\n":
        j += 1
    content: List[str] = []
    while j < n:
        line_start = j
        while j < n and text[j] != "\n":
            j += 1
        line = text[line_start:j].rstrip("\r")
        if j < n and text[j] == "\n":
            j += 1
        if line.strip() == marker:
            break
        content.append(line)
    return "\n".join(content), j


def _read_bare(text: str, i: int) -> Tuple[str, int]:
    """Read a bare token (identifier, number, reference, or function call)."""

    n = len(text)
    j = i
    while j < n:
        c = text[j]
        if c in " \t\r\n{}[]=,(":
            break
        if c == "#":
            break
        if c == "/" and j + 1 < n and text[j + 1] in "/*":
            break
        j += 1
    raw = text[i:j]
    k = j
    while k < n and text[k] in " \t":
        k += 1
    if k < n and text[k] == "(":
        call_text, k = _read_paren_group(text, k)
        return raw + call_text, k
    return raw, j


def _classify_bare(raw: str) -> Tuple[str, Any]:
    if raw in ("true", "false", "null"):
        return ("ident", raw)
    if re.fullmatch(r"[+-]?\d+", raw):
        return ("number", int(raw))
    if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?", raw):
        return ("number", float(raw))
    return ("ident", raw)


def tokenize(text: str) -> List[Tuple[str, Any]]:
    tokens: List[Tuple[str, Any]] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if c in "{}[]=,":
            tokens.append(("punct", c))
            i += 1
            continue
        if c == '"':
            s, i = _read_string(text, i)
            tokens.append(("string", s))
            continue
        if c == "<" and i + 1 < n and text[i + 1] == "<":
            s, i = _read_heredoc(text, i)
            tokens.append(("heredoc", s))
            continue
        raw, i = _read_bare(text, i)
        tokens.append(_classify_bare(raw))
    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class _Parser:
    def __init__(self, tokens: List[Tuple[str, Any]]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> Tuple[str, Any] | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def next(self) -> Tuple[str, Any]:
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def expect_punct(self, char: str) -> None:
        tok = self.next()
        if tok != ("punct", char):
            raise HclParseError(f"expected '{char}' but got {tok!r}")


def _parse_body(p: _Parser) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    while True:
        tok = p.peek()
        if tok is None:
            raise HclParseError("unterminated block")
        if tok == ("punct", "}"):
            p.next()
            break
        if tok[0] not in ("ident", "string"):
            raise HclParseError(f"unexpected token {tok!r}")
        key = tok[1]
        p.next()
        nxt = p.peek()
        if nxt == ("punct", "="):
            p.next()
            obj[key] = _parse_value(p)
        elif nxt == ("punct", "{"):
            p.next()
            value = _parse_body(p)
            if key in obj:
                if isinstance(obj[key], list):
                    obj[key].append(value)
                else:
                    obj[key] = [obj[key], value]
            else:
                obj[key] = value
        else:
            raise HclParseError(f"expected '=' or '{{' after {key!r}, got {nxt!r}")
    return obj


def _parse_value(p: _Parser) -> Any:
    tok = p.peek()
    if tok is None:
        raise HclParseError("unexpected end of file in value")
    if tok[0] in ("string", "heredoc", "number"):
        p.next()
        return tok[1]
    if tok[0] == "ident":
        p.next()
        val = tok[1]
        if val == "true":
            return True
        if val == "false":
            return False
        if val == "null":
            return None
        return val  # reference or function call, kept opaque
    if tok == ("punct", "["):
        p.next()
        items: List[Any] = []
        while True:
            nxt = p.peek()
            if nxt is None:
                raise HclParseError("unterminated list")
            if nxt == ("punct", "]"):
                p.next()
                break
            items.append(_parse_value(p))
            if p.peek() == ("punct", ","):
                p.next()
        return items
    if tok == ("punct", "{"):
        p.next()
        return _parse_body(p)
    raise HclParseError(f"unexpected value token {tok!r}")


def _skip_block(p: _Parser) -> None:
    depth = 0
    while True:
        tok = p.peek()
        if tok is None:
            break
        if tok == ("punct", "{"):
            depth += 1
        elif tok == ("punct", "}"):
            depth -= 1
            if depth == 0:
                p.next()
                break
        p.next()


def parse_hcl(text: str) -> List[Resource]:
    """Parse Terraform HCL source and return normalised ``Resource`` objects."""

    p = _Parser(tokenize(text))
    resources: List[Resource] = []
    while p.peek() is not None:
        tok = p.next()
        if tok[0] != "ident":
            continue
        ident = tok[1]
        if ident in ("resource", "data"):
            label1 = p.next()
            label2 = p.next()
            p.expect_punct("{")
            body = _parse_body(p)
            if ident == "resource" and label1[0] == "string" and label2[0] == "string":
                rtype, rname = label1[1], label2[1]
                resources.append(
                    Resource(
                        cloud=cloud_from_type(rtype),
                        type=rtype,
                        name=rname,
                        address=f"{rtype}.{rname}",
                        attributes=body,
                    )
                )
        else:
            _skip_block(p)
    return resources

