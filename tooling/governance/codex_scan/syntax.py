from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
from array import array
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import NamedTuple


def _load_codex_sys(governance_dir: Path) -> ModuleType:
    """Load _codex_sys.py via O_NOFOLLOW without mutating sys.path."""
    parent_pkg = __package__.rpartition(".")[0] if __package__ else ""
    name = f"{parent_pkg}._codex_sys" if parent_pkg else "_codex_sys"
    target = governance_dir / "_codex_sys.py"
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(target):
        return existing
    dir_fd = os.open(governance_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    file_fd: int | None = None
    try:
        file_fd = os.open("_codex_sys.py", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ImportError("_codex_sys.py must be a regular file")
        spec = importlib.util.spec_from_file_location(name, target)
        if spec is None or spec.loader is None:
            raise ImportError("Unable to load _codex_sys module spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(dir_fd)


def _load_patterns() -> ModuleType:
    """Load sibling patterns module safely under python3 -I or package import."""
    anchor = Path(__file__).resolve()
    mod_name = f"{__package__}.patterns" if __package__ else "_codex_scan_patterns"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(anchor.parent / "patterns.py"):
        return existing
    return _load_codex_sys(anchor.parents[1]).load_sibling_module(anchor, ("patterns.py",), mod_name)


_patterns = _load_patterns()
_OPERATORS = (
    b"??=", b"||=", b"&&=", b"**=", b"<<=", b">>=", b"+=", b"-=",
    b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b":=", b"=",
)
_CLOSERS = {b"(": b")", b"[": b"]", b"{": b"}"}
_IGNORED_TARGET_WORDS = frozenset({b"const", b"export", b"let", b"nil", b"none", b"null", b"string", b"var"})


class AssignmentMatch(NamedTuple):
    field: bytes
    value_start: int
    value_override: bytes | None = None


class CompositeTarget(NamedTuple):
    key: bytes | None
    fields: tuple[bytes, ...]


def step_quote(
    ch: bytes, quote: bytes, escaped: bool, *, allow_escape: bool = True
) -> tuple[bytes | None, bool]:
    """Advance single-byte quote state for an active string literal."""
    if escaped:
        return quote, False
    if allow_escape and ch == b"\\":
        return quote, True
    return (None, False) if ch == quote else (quote, False)


def split_top_level(value: bytes, delimiter: bytes = b",") -> tuple[bytes, ...]:
    """Split value on top-level delimiter outside quotes and bracket nesting."""
    parts: list[bytes] = []
    start, quote, escaped, index, nesting = 0, None, False, 0, []
    while index < len(value):
        ch = value[index : index + 1]
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch in _CLOSERS:
            nesting.append(ch)
        elif nesting and ch == _CLOSERS[nesting[-1]]:
            nesting.pop()
        elif not nesting and value.startswith(delimiter, index):
            parts.append(value[start:index].strip())
            index += len(delimiter)
            start = index
            continue
        index += 1
    parts.append(value[start:].strip())
    return tuple(parts)


def mask_comments(value: bytes) -> bytes:
    """Replace #, //, and /* ... */ comments outside strings with spaces."""
    masked = bytearray(value)
    quote: bytes | None = None
    escaped = block_comment = False
    index = 0
    while index < len(value):
        ch = value[index : index + 1]
        if block_comment:
            if value.startswith(b"*/", index):
                masked[index : index + 2], index, block_comment = b"  ", index + 2, False
            else:
                if ch not in {b"\r", b"\n"}:
                    masked[index] = 32
                index += 1
            continue
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif value.startswith(b"/*", index):
            masked[index : index + 2], index, block_comment = b"  ", index + 2, True
            continue
        elif ch == b"#" or value.startswith(b"//", index):
            end = index
            while end < len(value) and value[end : end + 1] not in {b"\r", b"\n"}:
                masked[end] = 32
                end += 1
            index = end
            continue
        index += 1
    return bytes(masked)


def _ascii_identifier_escape(match: re.Match[bytes]) -> bytes:
    """Decode ASCII identifier escape sequences such as \\u005f."""
    codepoint = int(match.group(1) or match.group(2), 16)
    if codepoint > 127:
        return match.group(0)
    decoded = bytes((codepoint,))
    return decoded if re.fullmatch(rb"[A-Za-z0-9_$]", decoded) is not None else match.group(0)


def semantic_assignment_view(payload: bytes) -> bytes:
    """Mask comments, decode ASCII escapes, and normalize assignment spacing."""
    semantic = re.sub(
        rb"\\u(?:\{([0-9A-Fa-f]{1,6})\}|([0-9A-Fa-f]{4}))",
        _ascii_identifier_escape,
        mask_comments(payload),
    )
    semantic = re.sub(
        rb"([A-Za-z0-9_\"'\]])[ \t\r\n]+(" + _patterns.ASSIGNMENT_OPERATOR + rb"|:)",
        rb"\1 \2",
        semantic,
    )
    return re.sub(rb"(" + _patterns.ASSIGNMENT_OPERATOR + rb")[ \t\r\n]+", rb"\1 ", semantic)


def outer_group_close_index(value: bytes) -> int | None:
    """Return index of the matching closing bracket for an outer group, if any."""
    stripped = value.strip()
    if len(stripped) < 2 or stripped[:1] not in _CLOSERS:
        return None
    closer, quote, escaped, depth = _CLOSERS[stripped[:1]], None, False, 0
    for index, ch_int in enumerate(stripped):
        ch = bytes((ch_int,))
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch == stripped[:1]:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return index
    return None


def strip_outer_group(value: bytes) -> tuple[bytes, bytes | None]:
    """Strip matching outer (), [], or {} delimiters and return (inner, opener)."""
    stripped = value.strip()
    if outer_group_close_index(stripped) == len(stripped) - 1:
        return stripped[1:-1].strip(), stripped[:1]
    return stripped, None


def top_level_key_value(value: bytes) -> tuple[bytes, bytes] | None:
    """Split a single top-level key: value pair."""
    parts = split_top_level(value, b":")
    return (parts[0], parts[1]) if len(parts) == 2 else None


def strip_yaml_inline_comment(value: bytes) -> bytes:
    """Remove trailing YAML inline # comment outside quotes."""
    quote, escaped = None, False
    for index, ch_int in enumerate(value):
        ch = bytes((ch_int,))
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped, allow_escape=(quote == b'"'))
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch == b"#" and (index == 0 or value[index - 1 : index].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def decode_structured_scalar(value: bytes) -> bytes:
    """Decode a YAML/JSON structured scalar token to raw bytes."""
    stripped = strip_yaml_inline_comment(value.strip().rstrip(b",}"))
    if len(stripped) >= 2 and stripped[:1] == stripped[-1:] == b'"':
        try:
            decoded = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return stripped[1:-1]
        if isinstance(decoded, str):
            return decoded.encode("utf-8")
    if len(stripped) >= 2 and stripped[:1] == stripped[-1:] == b"'":
        return stripped[1:-1].replace(b"''", b"'")
    return stripped


def flow_mapping(value: bytes) -> dict[bytes, bytes] | None:
    """Parse a JSON/YAML flow mapping {k: v, ...} into lowercase-keyed dict."""
    inner, opener = strip_outer_group(value.rstrip(b";,"))
    if opener != b"{":
        return None
    mapping: dict[bytes, bytes] = {}
    for item in split_top_level(inner):
        pair = top_level_key_value(item)
        if pair is None:
            return None
        key = decode_structured_scalar(pair[0])
        if not re.fullmatch(_patterns.ASSIGNMENT_FIELD, key, re.IGNORECASE):
            return None
        mapping[key.lower()] = pair[1].strip()
    return mapping


def _match_operator_at(value: bytes, index: int) -> tuple[int, int] | None:
    """Match a top-level assignment operator at index, excluding comparisons."""
    for operator in _OPERATORS:
        if not value.startswith(operator, index):
            continue
        prev = value[index - 1 : index] if index else b""
        nxt = value[index + len(operator) : index + len(operator) + 1]
        if operator == b"=" and (prev in {b"!", b"<", b">", b"="} or nxt in {b"=", b">"}):
            continue
        return index, index + len(operator)
    return None


def assignment_operator_span(value: bytes) -> tuple[int, int] | None:
    """Find the first top-level assignment operator span in value."""
    quote, escaped, index, nesting = None, False, 0, []
    while index < len(value):
        ch = value[index : index + 1]
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch in _CLOSERS:
            nesting.append(ch)
        elif nesting and ch == _CLOSERS[nesting[-1]]:
            nesting.pop()
        elif not nesting:
            span = _match_operator_at(value, index)
            if span is not None:
                return span
        index += 1
    return None


def _statement_nesting_delta(value: bytes) -> int:
    """Return net bracket depth delta for a comment-masked line."""
    quote, escaped, depth = None, False, 0
    for ch_int in value:
        ch = bytes((ch_int,))
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch in _CLOSERS:
            depth += 1
        elif ch in {b")", b"]", b"}"}:
            depth -= 1
    return depth


def normalized_lines_with_offsets(
    payload: bytes, *, strip_deletions: bool = False
) -> tuple[tuple[bytes, range], ...]:
    """Normalize diff +/- markers and preserve byte offsets per line."""
    lines: list[tuple[bytes, range]] = []
    offset = 0
    for raw_line in payload.splitlines(keepends=True):
        content = raw_line.rstrip(b"\r\n")
        marker = int(
            (content.startswith(b"+") and not content.startswith(b"+++"))
            or (strip_deletions and content.startswith(b"-") and not content.startswith(b"---"))
        )
        normalized = content[marker:]
        lines.append((normalized, range(offset + marker, offset + marker + len(normalized))))
        offset += len(raw_line)
    return tuple(lines)


def _multiline_identifier_assignment_ahead(
    lines: tuple[tuple[bytes, range], ...], line_index: int
) -> bool:
    """Check whether subsequent non-empty lines complete a multiline target list."""
    continuation_lines = 0
    for candidate, _ in lines[line_index + 1 :]:
        semantic = mask_comments(candidate).strip()
        if not semantic:
            continue
        if re.fullmatch(_patterns.ASSIGNMENT_FIELD + rb"[ \t]*,", semantic, re.IGNORECASE):
            continuation_lines += 1
            if continuation_lines >= _patterns.MAX_FLOW_NESTING:
                raise ValueError("multiline assignment lookahead exceeds bound")
            continue
        return (
            re.match(
                _patterns.ASSIGNMENT_FIELD + rb"[ \t]*(?:" + _patterns.ASSIGNMENT_OPERATOR + rb")",
                semantic,
                re.IGNORECASE,
            )
            is not None
        )
    return False


def _is_go_comma_continuation(
    semantic_current: bytes, lines: tuple[tuple[bytes, range], ...], line_index: int
) -> bool:
    """Detect Go/multi-target comma-terminated assignment continuations at depth 0."""
    operator = assignment_operator_span(semantic_current)
    decl_comma = semantic_current.startswith((b"var ", b"const "))
    comp_comma = operator is not None and bool(composite_targets(semantic_current[: operator[0]]))
    prefix_comma = (
        operator is None
        and re.fullmatch(
            rb"(?:" + _patterns.ASSIGNMENT_FIELD + rb"[ \t\r\n]*,[ \t\r\n]*)+",
            semantic_current.strip(),
            re.IGNORECASE,
        )
        is not None
        and _multiline_identifier_assignment_ahead(lines, line_index)
    )
    return decl_comma or comp_comma or prefix_comma


def _line_continues_statement(
    sem_line: bytes,
    sem_buf: bytearray,
    depth: int,
    lines: tuple[tuple[bytes, range], ...],
    idx: int,
) -> bool:
    """Determine if a logical statement continues onto the next line."""
    trailing = sem_line.rstrip().endswith(b"\\") or (
        re.search(_patterns.ASSIGNMENT_OPERATOR + rb"[ \t]*$", sem_line) is not None
    )
    go_comma = (
        depth == 0
        and sem_line.rstrip().endswith(b",")
        and _is_go_comma_continuation(bytes(sem_buf).lstrip(), lines, idx)
    )
    return depth > 0 or trailing or go_comma


def logical_statements(
    payload: bytes, *, strip_deletions: bool = False
) -> tuple[tuple[bytes, array[int]], ...]:
    """Assemble multi-line logical statements with bounded buffer sizes."""
    statements: list[tuple[bytes, array[int]]] = []
    current, sem_buf, mapping, depth = bytearray(), bytearray(), array("I"), 0
    lines = normalized_lines_with_offsets(payload, strip_deletions=strip_deletions)
    for idx, (line, line_map) in enumerate(lines):
        if not current and (not line.strip() or line.startswith((b"diff ", b"@@", b"index "))):
            continue
        if current:
            current.extend(b"\n")
            sem_buf.extend(b"\n")
            mapping.append(line_map[0] - 1 if line_map else mapping[-1] + 1)
        current.extend(line)
        mapping.extend(line_map)
        sem_line = mask_comments(line)
        sem_buf.extend(sem_line)
        depth += _statement_nesting_delta(sem_line)
        continues = _line_continues_statement(sem_line, sem_buf, depth, lines, idx)
        if len(current) > _patterns.MAX_LOGICAL_STATEMENT_BYTES and continues:
            raise ValueError("logical statement exceeds bounded parser size")
        if not continues:
            statements.append((bytes(current), array("I", mapping)))
            current.clear()
            sem_buf.clear()
            del mapping[:]
            depth = 0
    if current:
        if len(current) > _patterns.MAX_LOGICAL_STATEMENT_BYTES:
            raise ValueError("logical statement exceeds bounded parser size")
        statements.append((bytes(current), array("I", mapping)))
    return tuple(statements)


def logical_statement_segments(
    statement: bytes, mapping: Sequence[int]
) -> tuple[tuple[bytes, Sequence[int]], ...]:
    """Split semicolon-delimited logical statements while keeping source offsets."""
    semantic = mask_comments(statement)
    parts = split_top_level(semantic, b";")
    if len(parts) == 1:
        return ((statement, mapping),)
    segments: list[tuple[bytes, Sequence[int]]] = []
    cursor = 0
    for part in parts:
        if not part:
            continue
        start = semantic.find(part, cursor)
        if start < 0:
            raise ValueError("comment-masked statement segment cannot be mapped")
        segments.append((statement[start : start + len(part)], mapping[start : start + len(part)]))
        cursor = start + len(part) + 1
    return tuple(segments)


def target_fields(value: bytes) -> tuple[bytes, ...]:
    """Extract identifier components from a single assignment target expression."""
    stripped = value.strip()
    if _patterns.TARGET_EXPRESSION.fullmatch(stripped) is None:
        return ()
    fields: list[bytes] = []
    for field in re.findall(_patterns.ASSIGNMENT_FIELD, stripped, re.IGNORECASE):
        if field.lower() not in _IGNORED_TARGET_WORDS and field not in fields:
            fields.append(field)
    return tuple(fields)


def nested_target_fields(value: bytes, *, depth: int = 0) -> tuple[bytes, ...]:
    """Recursively flatten nested tuple/array/object destructuring target names."""
    if depth > _patterns.MAX_FLOW_NESTING:
        raise ValueError("composite target exceeds nesting bound")
    direct = target_fields(value)
    if direct:
        return direct
    inner, opener = strip_outer_group(value)
    if opener not in {b"(", b"[", b"{"}:
        return ()
    fields: list[bytes] = []
    for part in split_top_level(inner):
        if not part:
            if opener == b"[":
                fields.append(b"")
                continue
            return ()
        nested = nested_target_fields(part, depth=depth + 1)
        if not nested:
            return ()
        fields.extend(nested)
    return tuple(fields)


def nested_composite_values(value: bytes, *, depth: int = 0) -> tuple[bytes, ...]:
    """Recursively flatten nested tuple/array RHS values."""
    if depth > _patterns.MAX_FLOW_NESTING:
        raise ValueError("composite value exceeds nesting bound")
    inner, opener = strip_outer_group(value)
    if opener not in {b"(", b"["}:
        return (value,)
    values: list[bytes] = []
    for part in split_top_level(inner):
        values.extend(nested_composite_values(part, depth=depth + 1) if part else (b"",))
    return tuple(values)


def _parse_composite_part(part: bytes, opener: bytes | None) -> CompositeTarget | None:
    """Parse one element of a composite assignment LHS."""
    if not part:
        return CompositeTarget(None, ()) if opener == b"[" else None
    key, target = None, part
    pair = top_level_key_value(part)
    if pair is not None:
        key, target = (pair[0].strip(b" \t\r\n\"'").lower(), pair[1]) if opener == b"{" else (None, pair[0])
    fields = target_fields(target)
    if not fields:
        nested = nested_target_fields(target)
        return CompositeTarget(None, nested) if nested else None
    if opener == b"{" and key is None and len(fields) == 1:
        key = fields[0].lower()
    return CompositeTarget(key, fields)


def composite_targets(lhs: bytes) -> tuple[CompositeTarget, ...]:
    """Parse multi-target or destructuring assignment LHS into CompositeTargets."""
    stripped = re.sub(
        rb"\A[ \t]*(?:(?:export)[ \t]+)?(?:(?:const|let|var)[ \t]+)?", b"", lhs.strip(), flags=re.IGNORECASE
    )
    close_index = outer_group_close_index(stripped)
    if close_index is not None and stripped[close_index + 1 :].lstrip().startswith(b":"):
        stripped = stripped[: close_index + 1]
    inner, opener = strip_outer_group(stripped)
    parts = list(split_top_level(inner))
    if parts and not parts[-1]:
        parts.pop()
    if len(parts) < 2 and opener not in {b"(", b"[", b"{"}:
        return ()
    targets: list[CompositeTarget] = []
    for part in parts:
        parsed = _parse_composite_part(part, opener)
        if parsed is None:
            return ()
        targets.append(parsed)
    return tuple(targets)


def flow_mappings_in(value: bytes) -> tuple[dict[bytes, bytes], ...]:
    """Extract all valid flow mappings {...} inside value within nesting bounds."""
    mappings: list[dict[bytes, bytes]] = []
    stack: list[int] = []
    quote, escaped = None, False
    for index, ch_int in enumerate(value):
        ch = bytes((ch_int,))
        if quote is not None:
            quote, escaped = step_quote(ch, quote, escaped)
        elif ch in {b'"', b"'"}:
            quote = ch
        elif ch == b"{":
            stack.append(index)
            if len(stack) > _patterns.MAX_FLOW_NESTING:
                raise ValueError("structured mapping nesting exceeds parser bound")
        elif ch == b"}" and stack:
            mapping = flow_mapping(value[stack.pop() : index + 1])
            if mapping is not None:
                mappings.append(mapping)
    return tuple(mappings)
