from __future__ import annotations

import re
import sys
from functools import lru_cache

if __package__:
    from . import patterns as _patterns, syntax as _syntax
else:
    _patterns = sys.modules["_codex_scan_patterns"]
    _syntax = sys.modules["_codex_scan_syntax"]
_CLOSERS = {b"(": b")", b"[": b"]", b"{": b"}"}
_COLLAPSED_PROVIDER_ID_NAMES = frozenset(
    prefix + marker + suffix
    for marker in _patterns.COLLAPSED_PROVIDER_IDENTIFIER_MARKERS
    for prefix in _patterns.COLLAPSED_DATA_PREFIXES
    for suffix in _patterns.COLLAPSED_DATA_SUFFIXES
)
_COLLAPSED_RAW_SENSITIVE_NAMES = frozenset(
    prefix + marker + suffix
    for marker in _patterns.COLLAPSED_RAW_SENSITIVE_MARKERS
    for prefix in _patterns.COLLAPSED_DATA_PREFIXES
    for suffix in _patterns.COLLAPSED_DATA_SUFFIXES
)


def field_components(raw_field: bytes) -> tuple[str, ...]:
    """Split an ASCII field identifier into lowercase snake/kebab/camel components."""
    try:
        field = raw_field.decode("ascii")
    except UnicodeDecodeError:
        return ()
    components: list[str] = []
    for separated in re.split(r"[._-]+", field):
        components.extend(
            component.lower() for component in _patterns.CAMEL_COMPONENT.findall(separated)
        )
    return tuple(components)


def collapsed_field(raw_field: bytes) -> str:
    """Normalize an ASCII field identifier by removing all non-alphanumerics."""
    try:
        return re.sub(r"[^a-z0-9]", "", raw_field.decode("ascii").lower())
    except UnicodeDecodeError:
        return ""


def valid_cpf(match: re.Match[bytes]) -> bool:
    """Validate Brazilian CPF modulo-11 check digits and reject repeated digits."""
    digits = [ch - 48 for group in match.groups() for ch in group]
    if len(set(digits)) == 1:
        return False
    first = (sum(v * w for v, w in zip(digits[:9], range(10, 1, -1))) * 10) % 11
    second = (sum(v * w for v, w in zip(digits[:10], range(11, 1, -1))) * 10) % 11
    return (0 if first == 10 else first) == digits[9] and (
        0 if second == 10 else second
    ) == digits[10]


def _cnpj_check_digit(values: list[int], weights: tuple[int, ...]) -> int:
    """Compute a single modulo-11 CNPJ check digit."""
    remainder = sum(value * weight for value, weight in zip(values, weights)) % 11
    return 0 if remainder < 2 else 11 - remainder


def valid_cnpj(match: re.Match[bytes]) -> bool:
    """Validate Brazilian CNPJ modulo-11 check digits and reject repeated digits."""
    digits = [ch - 48 for group in match.groups() for ch in group]
    if len(set(digits)) == 1:
        return False
    first = _cnpj_check_digit(digits[:12], (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))
    second = _cnpj_check_digit(digits[:12] + [first], (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))
    return first == digits[12] and second == digits[13]


def is_safe_structured_reference_key(raw_key: bytes) -> bool:
    """Allow only bounded non-sensitive label keys inside env-ref containers."""
    if not 1 <= len(raw_key) <= 32:
        return False
    if re.fullmatch(rb"[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*", raw_key) is None:
        return False
    return collapsed_field(raw_key) in _patterns.SAFE_STRUCTURED_REFERENCE_LABELS and not (
        is_sensitive_assignment_field(raw_key)
        or is_provider_identifier_field(raw_key)
        or is_raw_sensitive_field(raw_key)
    )


def _unquoted_candidates(candidate: bytes) -> list[bytes]:
    """Return candidate plus unquoted interior when wrapped in matching quotes."""
    candidates = [candidate]
    if (
        len(candidate) >= 6
        and candidate[:3] == candidate[-3:]
        and candidate[:3] in {b'"""', b"'''"}
    ):
        candidates.append(candidate[3:-3])
    elif (
        len(candidate) >= 2
        and candidate[:1] == candidate[-1:]
        and candidate[:1] in {b'"', b"'"}
    ):
        candidates.append(candidate[1:-1])
    return candidates


def _is_safe_structured_env_expr(normalized: bytes) -> bool:
    """Check whether an expression containing ENV_REFERENCE has only safe syntax around it."""
    structured = _patterns.ENV_REFERENCE.sub(b"", normalized)
    key_matches = tuple(_patterns.STRUCTURED_ENV_KEY_PATTERN.finditer(structured))
    if any(not is_safe_structured_reference_key(m.group(1)) for m in key_matches):
        return False
    structured = _patterns.STRUCTURED_ENV_KEY_PATTERN.sub(b"", structured)
    structured = re.sub(rb"\b(?:None|false|nil|null|true)\b", b"", structured)
    structured = re.sub(rb"[ \t\r\n()\[\]{},:]", b"", structured)
    return not structured


def _is_allowed_single_candidate(normalized: bytes) -> bool:
    """Check whether a single unquoted/quoted candidate value is a safe placeholder or ref."""
    if (
        _patterns.PLACEHOLDER_VALUE.fullmatch(normalized) is not None
        or _patterns.PLACEHOLDER_MASK.fullmatch(normalized) is not None
        or _patterns.ENV_REFERENCE.fullmatch(normalized) is not None
        or _patterns.WRAPPED_ENV_REFERENCE.fullmatch(normalized) is not None
    ):
        return True
    if _patterns.ENV_REFERENCE.search(normalized) is not None:
        return _is_safe_structured_env_expr(normalized)
    return False


def is_allowed_assignment_value(stripped: bytes) -> bool:
    """Return True iff stripped is a complete safe placeholder, mask, or env ref."""
    candidate = stripped
    while candidate:
        if any(_is_allowed_single_candidate(item) for item in _unquoted_candidates(candidate)):
            return True
        trimmed = candidate.rstrip(b",;:")
        if trimmed != candidate:
            candidate = trimmed
            continue
        if candidate[-1:] in {b")", b"]", b"}"}:
            candidate = candidate[:-1].rstrip()
            continue
        break
    return False


def _collapsed_sensitive_marker_matches(collapsed: str, marker: str) -> bool:
    """Match a collapsed sensitive marker followed only by approved value suffixes."""
    start = collapsed.find(marker)
    while start >= 0:
        suffix = collapsed[start + len(marker) :]
        if not suffix or suffix in _patterns.SAFE_SENSITIVE_COLLAPSED_SUFFIXES:
            return True
        start = collapsed.find(marker, start + 1)
    return False


def _contains_component_sequence(
    components: tuple[str, ...], sequences: set[tuple[str, ...]]
) -> bool:
    """Return True if any contiguous tuple in sequences appears in components."""
    return any(
        components[index : index + len(sequence)] == sequence
        for sequence in sequences
        for index in range(max(0, len(components) - len(sequence) + 1))
    )


@lru_cache(maxsize=4096)
def is_sensitive_assignment_field(raw_field: bytes) -> bool:
    """Classify credential-family field names across camelCase, snake_case, and collapsed forms."""
    components = field_components(raw_field)
    collapsed = collapsed_field(raw_field)
    if not any(m in collapsed for m in _patterns.COLLAPSED_BENIGN_MARKERS) and any(
        _collapsed_sensitive_marker_matches(collapsed, m)
        for m in _patterns.COLLAPSED_SENSITIVE_MARKERS
    ):
        return True
    for component in components:
        cleaned = component
        for benign in _patterns.COLLAPSED_BENIGN_MARKERS:
            cleaned = cleaned.replace(benign, "")
        if any(m in cleaned for m in _patterns.COLLAPSED_SENSITIVE_MARKERS):
            return True
    if any(c in _patterns.SINGLE_SENSITIVE_COMPONENTS for c in components):
        return True
    for idx, component in enumerate(components):
        if component == "authorization" and (
            idx == len(components) - 1
            or components[idx + 1] in {"code", "credential", "data", "header", "token", "value"}
        ):
            return True
    return _contains_component_sequence(components, _patterns.SENSITIVE_COMPONENT_SEQUENCES)


@lru_cache(maxsize=4096)
def is_provider_identifier_field(raw_field: bytes) -> bool:
    """Classify provider-identifier field names."""
    components = field_components(raw_field)
    collapsed = collapsed_field(raw_field)
    return (
        _contains_component_sequence(components, _patterns.PROVIDER_IDENTIFIER_COMPONENT_SEQUENCES)
        or collapsed in _COLLAPSED_PROVIDER_ID_NAMES
    )


@lru_cache(maxsize=4096)
def is_raw_sensitive_field(raw_field: bytes) -> bool:
    """Classify raw lead/search sensitive field names."""
    components = field_components(raw_field)
    collapsed = collapsed_field(raw_field)
    return (
        _contains_component_sequence(components, _patterns.RAW_SENSITIVE_COMPONENT_SEQUENCES)
        or collapsed in _COLLAPSED_RAW_SENSITIVE_NAMES
        or (collapsed.startswith("raw") and collapsed.endswith(("lead", "leads")))
    )


@lru_cache(maxsize=4096)
def is_safe_reference_container_field(raw_field: bytes) -> bool:
    """Identify Kubernetes Secret/ConfigMap reference container fields."""
    components = field_components(raw_field)
    return (
        any(components == seq for seq in _patterns.SAFE_REFERENCE_CONTAINER_SEQUENCES)
        or collapsed_field(raw_field) in _patterns.SAFE_REFERENCE_CONTAINER_MARKERS
    )


def _top_level_comma_ends_assignment(payload: bytes, comma_index: int) -> bool:
    """Return True if a top-level comma is immediately followed by another key assignment."""
    line_end = len(payload)
    for nl in (payload.find(b"\r", comma_index + 1), payload.find(b"\n", comma_index + 1)):
        if nl >= 0:
            line_end = min(line_end, nl)
    return re.match(
        rb"[ \t]*[\"']?" + _patterns.ASSIGNMENT_FIELD + rb"[\"']?[ \t]*(?::|" + _patterns.ASSIGNMENT_OPERATOR + rb")",
        payload[comma_index + 1 : line_end],
        re.IGNORECASE,
    ) is not None


def _skip_blank_and_comment_lines(payload: bytes, newline_index: int) -> tuple[int, int]:
    """Advance past newlines, diff markers, blank lines, and comment lines."""
    is_git_diff = payload.startswith(b"diff --git ") or b"\ndiff --git " in payload
    next_idx = line_content_start = newline_index
    while True:
        if payload.startswith(b"\r\n", next_idx):
            next_idx += 2
        elif next_idx < len(payload) and payload[next_idx : next_idx + 1] in {b"\r", b"\n"}:
            next_idx += 1
        else:
            break
        if next_idx < len(payload) and payload[next_idx : next_idx + 1] in {b"+", b"-"}:
            if is_git_diff or payload[next_idx + 1 :].lstrip(b" \t").startswith((b"#", b"//", b")", b"]", b"}")):
                next_idx += 1
        line_content_start = next_idx
        while next_idx < len(payload) and payload[next_idx : next_idx + 1] in {b" ", b"\t"}:
            next_idx += 1
        line_end = next_idx
        while line_end < len(payload) and payload[line_end : line_end + 1] not in {b"\r", b"\n"}:
            line_end += 1
        content = payload[next_idx:line_end].strip()
        if content and not content.startswith((b"#", b"//")):
            break
        next_idx = line_end
    return next_idx, line_content_start


def _line_continues_assignment(payload: bytes, newline_index: int, value_start: int) -> bool:
    """Return True if an assignment RHS continues across newline_index."""
    if payload[value_start:newline_index].rstrip().endswith(_patterns.TRAILING_CONTINUATION):
        return True
    next_idx, line_content_start = _skip_blank_and_comment_lines(payload, newline_index)
    if next_idx >= len(payload) or payload[next_idx : next_idx + 1] in {b"\r", b"\n"}:
        return False
    if any(payload.startswith(op, next_idx) for op in _patterns.LEADING_CONTINUATION):
        return True
    line_start = payload.rfind(b"\n", 0, value_start) + 1
    if line_start < len(payload) and payload[line_start : line_start + 1] in {b"+", b"-"}:
        line_start += 1
    cur_start = line_start
    while cur_start < len(payload) and payload[cur_start : cur_start + 1] in {b" ", b"\t"}:
        cur_start += 1
    return payload[line_start:value_start].rstrip().endswith(b":") and (next_idx - line_content_start) > (cur_start - line_start)


def assignment_value(payload: bytes, start: int) -> bytes | None:
    """Extract the full assignment RHS span from start to its logical terminator."""
    if start >= len(payload) or payload[start : start + 1] in {b"\r", b"\n"}:
        return None
    index, quote, triple, escaped, nesting = start, None, False, False, []
    while index < len(payload):
        ch = payload[index : index + 1]
        if quote is not None:
            if triple and payload.startswith(quote * 3, index):
                index, quote, triple = index + 3, None, False
                continue
            if not triple:
                quote, escaped = _syntax.step_quote(ch, quote, escaped)
            index += 1
            continue
        if ch in {b"\r", b"\n"}:
            if nesting or _line_continues_assignment(payload, index, start):
                index += 2 if payload.startswith(b"\r\n", index) else 1
                continue
            break
        if payload.startswith(b'"""', index) or payload.startswith(b"'''", index):
            quote, triple, index = ch, True, index + 3
            continue
        if ch in {b'"', b"'"}:
            quote = ch
        elif ch in _CLOSERS:
            nesting.append(ch)
        elif nesting and ch == _CLOSERS[nesting[-1]]:
            nesting.pop()
        elif not nesting and ((ch == b"," and _top_level_comma_ends_assignment(payload, index)) or ch == b";"):
            break
        index += 1
    return payload[start:index]
