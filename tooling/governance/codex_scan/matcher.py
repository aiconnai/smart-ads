from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any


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


def _load_sibling(name: str) -> ModuleType:
    """Load a codex_scan sibling module safely under python3 -I or package import."""
    anchor = Path(__file__).resolve()
    mod_name = f"{__package__}.{name}" if __package__ else f"_codex_scan_{name}"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(anchor.parent / f"{name}.py"):
        return existing
    return _load_codex_sys(anchor.parents[1]).load_sibling_module(anchor, (f"{name}.py",), mod_name)


_patterns, _syntax, _classifiers = _load_sibling("patterns"), _load_sibling("syntax"), _load_sibling("classifiers")
AssignmentMatch, _CLOSERS = _syntax.AssignmentMatch, {b"(": b")", b"[": b"]", b"{": b"}"}


def _read_regular_bytes_nofollow(path: Path, max_bytes: int, label: str) -> bytes:
    """Read up to max_bytes from a regular non-symlink file via O_NOFOLLOW | O_NONBLOCK."""
    try:
        file_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError(f"invalid {label}") from exc
    try:
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise ValueError(f"invalid {label}")
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(file_fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise ValueError(f"invalid {label}") from exc
    finally:
        os.close(file_fd)


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    """Load and validate a bounded JSON review manifest without following symlinks."""
    raw = _read_regular_bytes_nofollow(
        manifest_path, _patterns.MAX_PAYLOAD_BYTES + 1, "manifest"
    )
    if len(raw) > _patterns.MAX_PAYLOAD_BYTES:
        raise ValueError("invalid manifest")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid manifest") from exc
    if not isinstance(value, dict) or not isinstance(value.get("paths"), list):
        raise ValueError("invalid manifest")
    return value


def _bind_composite_targets(
    targets: tuple[Any, ...], values: list[bytes], object_values: dict[bytes, bytes] | None, rhs: bytes, src_start: int
) -> list[AssignmentMatch]:
    """Map composite targets onto positional or object-keyed RHS values."""
    matches: list[AssignmentMatch] = []
    for index, target in enumerate(targets):
        value = object_values.get(target.key, rhs) if (target.key is not None and object_values is not None) else (
            values[index] if len(values) == len(targets) else rhs
        )
        nested = _syntax.nested_composite_values(value)
        if len(target.fields) > 1 and len(nested) == len(target.fields):
            matches.extend(AssignmentMatch(f, src_start, nested[i]) for i, f in enumerate(target.fields))
        else:
            matches.extend(AssignmentMatch(f, src_start, value) for f in target.fields)
    return matches


def _resolve_composite_statement(statement: bytes, mapping: Sequence[int]) -> list[AssignmentMatch]:
    """Extract AssignmentMatch items from a single composite/destructuring statement."""
    semantic = _syntax.mask_comments(statement)
    operator = _syntax.assignment_operator_span(semantic)
    if operator is None:
        return []
    targets = _syntax.composite_targets(semantic[: operator[0]])
    if not targets:
        return []
    rhs = semantic[operator[1] :].strip().rstrip(b";")
    rhs_inner, rhs_opener = _syntax.strip_outer_group(rhs)
    values = list(_syntax.split_top_level(rhs_inner))
    if values and not values[-1]:
        values.pop()
    object_values = _syntax.flow_mapping(rhs) if rhs_opener == b"{" else None
    rhs_start = operator[1]
    while rhs_start < len(statement) and statement[rhs_start : rhs_start + 1] in {b" ", b"\t"}:
        rhs_start += 1
    src_start = mapping[rhs_start] if rhs_start < len(mapping) else (mapping[-1] + 1 if mapping else 0)
    return _bind_composite_targets(targets, values, object_values, rhs, src_start)


def _composite_assignment_matches(payload: bytes) -> tuple[AssignmentMatch, ...]:
    """Collect deduplicated composite assignment matches across added and deleted lines."""
    if b"=" not in payload:
        return ()
    raw = _syntax.logical_statements(payload) + _syntax.logical_statements(payload, strip_deletions=True)
    return tuple(dict.fromkeys(
        m
        for stmt, mp in raw
        if b"=" in stmt
        for s, sm in _syntax.logical_statement_segments(stmt, mp)
        if b"=" in s
        for m in _resolve_composite_statement(s, sm)
    ))


def _is_classified_field(field: bytes) -> bool:
    """Return True if field is sensitive, a provider ID, or raw sensitive data."""
    return _classifiers.is_sensitive_assignment_field(field) or _classifiers.is_provider_identifier_field(field) or _classifiers.is_raw_sensitive_field(field)


def _kubernetes_entry_match(mapping: dict[bytes, bytes]) -> AssignmentMatch | None:
    """Extract Kubernetes env {name: ..., value: ...} entry if name is classified."""
    name = _syntax.decode_structured_scalar(mapping.get(b"name", b""))
    return AssignmentMatch(name, 0, _syntax.decode_structured_scalar(mapping[b"value"])) if name and b"value" in mapping and _is_classified_field(name) else None


def _structured_mapping_matches(mapping: dict[bytes, bytes]) -> tuple[AssignmentMatch, ...]:
    """Extract classified key-value entries from a structured mapping."""
    return tuple(AssignmentMatch(f, 0, v) for f, v in mapping.items() if not _classifiers.is_safe_reference_container_field(f) and _is_classified_field(f))


def _collect_flow_matches(text: bytes) -> list[AssignmentMatch]:
    """Collect structured and Kubernetes env matches from flow mappings in text."""
    found: list[AssignmentMatch] = []
    for flow in _syntax.flow_mappings_in(text):
        found.extend(_structured_mapping_matches(flow))
        entry = _kubernetes_entry_match(flow)
        if entry is not None:
            found.append(entry)
    return found


def _collect_indented_scalar_lines(
    lines: Sequence[bytes], base_indent: int, *, skip_comments: bool, strip_diff_markers: bool
) -> bytes:
    """Collect indented lines for a folded/literal YAML scalar until dedent."""
    scalar_lines: list[bytes] = []
    for raw_line in lines:
        cand = raw_line[1:] if (strip_diff_markers and raw_line.startswith((b"+", b"-"))) else raw_line
        stripped = cand.strip()
        if not stripped or (skip_comments and stripped.startswith((b"#", b"//"))):
            continue
        if len(cand) - len(cand.lstrip(b" \t")) <= base_indent:
            break
        scalar_lines.append(stripped)
    return b" ".join(scalar_lines)


def _flush_k8s_frame(frame: list[Any], matches: list[AssignmentMatch]) -> None:
    """Finalize any open folded scalar in frame and append extracted K8s matches."""
    if frame[2] is not None:
        frame[1][frame[2]] = b" ".join(frame[4])
        frame[2] = None
    mapping = frame[1]
    matches.extend(_structured_mapping_matches(mapping))
    entry = _kubernetes_entry_match(mapping)
    if entry is not None:
        matches.append(entry)


def _apply_yaml_mapping_line(frame: list[Any], content: bytes, indent: int) -> None:
    """Parse one key: value line into an active YAML list item mapping frame."""
    field = re.match(
        rb"[\"']?([A-Za-z_][A-Za-z0-9_.-]*)[\"']?[ \t]*:[ \t]*(.*)$",
        content,
        re.IGNORECASE,
    )
    if field is None:
        return
    field_name = _syntax.decode_structured_scalar(field.group(1)).lower()
    field_value = field.group(2).strip()
    if field_value in _patterns.FOLDED_SCALAR_MARKERS:
        frame[2], frame[3], frame[4] = field_name, indent, []
        return
    frame[1][field_name] = field_value


def _kubernetes_matches_from_lines(lines: tuple[bytes, ...]) -> tuple[AssignmentMatch, ...]:
    """Extract flow and YAML block matches in a single linear pass over normalized lines."""
    joined = b"\n".join(lines)
    matches = _collect_flow_matches(joined) if b"{" in joined else []
    stack: list[list[Any]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith((b"#", b"//")):
            continue
        indent = len(line) - len(line.lstrip(b" \t"))
        if stack and stack[-1][2] is not None:
            if indent > stack[-1][3]:
                stack[-1][4].append(stripped)
                continue
            stack[-1][1][stack[-1][2]] = b" ".join(stack[-1][4])
            stack[-1][2] = None
        list_item = re.match(rb"^([ \t]*)-[ \t]*(.*)$", line)
        if list_item is not None:
            dash_indent = len(list_item.group(1))
            while stack and stack[-1][0] >= dash_indent:
                _flush_k8s_frame(stack.pop(), matches)
            first = list_item.group(2).strip()
            flow_matches = _collect_flow_matches(first) if b"{" in first else []
            if flow_matches:
                matches.extend(flow_matches)
                continue
            stack.append([dash_indent, {}, None, 0, []])
            if first:
                _apply_yaml_mapping_line(stack[-1], first, dash_indent)
            continue
        while stack and stack[-1][0] >= indent:
            _flush_k8s_frame(stack.pop(), matches)
        if b"{" in stripped:
            matches.extend(_collect_flow_matches(stripped))
        if stack:
            _apply_yaml_mapping_line(stack[-1], line.lstrip(), indent)
    while stack:
        _flush_k8s_frame(stack.pop(), matches)
    return tuple(dict.fromkeys(matches))


def _yaml_block_flag_matches(lines: tuple[bytes, ...]) -> tuple[AssignmentMatch, ...]:
    """Extract CLI flag-argument pairs from YAML args/command sequences."""
    matches: list[AssignmentMatch] = []
    for index, line in enumerate(lines):
        header = re.match(rb"^([ \t]*)(?:args|command)[ \t]*:[ \t]*(.*)$", line, re.IGNORECASE)
        if header is None:
            continue
        base_indent = len(header.group(1))
        inline_inner, inline_opener = _syntax.strip_outer_group(_syntax.strip_yaml_inline_comment(header.group(2)).strip())
        items = [_syntax.decode_structured_scalar(x) for x in _syntax.split_top_level(inline_inner) if x] if inline_opener == b"[" else []
        for candidate in lines[index + 1 :] if inline_opener != b"[" else ():
            stripped = candidate.strip()
            if not stripped or stripped.startswith((b"#", b"//")):
                continue
            if len(candidate) - len(candidate.lstrip(b" \t")) <= base_indent:
                break
            item = re.match(rb"^[ \t]*-[ \t]+(.+?)[ \t]*$", candidate)
            if item is not None:
                items.append(_syntax.decode_structured_scalar(_syntax.strip_yaml_inline_comment(item.group(1)).strip()))
        for idx, item in enumerate(items[:-1]):
            flag = re.fullmatch(rb"-{1,2}(" + _patterns.ASSIGNMENT_FIELD + rb")", item, re.IGNORECASE)
            if flag is not None:
                matches.append(AssignmentMatch(flag.group(1), 0, items[idx + 1]))
    return tuple(matches)


def _kubernetes_assignment_matches(payload: bytes) -> tuple[AssignmentMatch, ...]:
    """Extract K8s/YAML flow, block, and CLI-flag assignments on added and deleted lines."""
    lines = tuple(line for line, _ in _syntax.normalized_lines_with_offsets(payload))
    deleted = tuple(line[1:] if line.startswith(b"-") and not line.startswith(b"---") else line for line in lines)
    return tuple(dict.fromkeys(
        _kubernetes_matches_from_lines(lines) + _kubernetes_matches_from_lines(deleted)
        + _yaml_block_flag_matches(lines) + _yaml_block_flag_matches(deleted)
    ))


def _next_argument_start(payload: bytes, start: int) -> int:
    """Advance past whitespace, diff markers, and comments to the next argument token."""
    index, line_start = start, payload.rfind(b"\n", 0, start) + 1
    while index < len(payload):
        ch = payload[index : index + 1]
        if ch in {b" ", b"\t", b"\r", b"\n"}:
            line_start = index + 1 if ch == b"\n" else line_start
            index += 1
        elif index == line_start and ch in {b"+", b"-"}:
            index, line_start = index + 1, index + 1
        elif ch == b"#" or payload.startswith(b"//", index):
            end = payload.find(b"\n", index)
            if end < 0:
                return len(payload)
            index = line_start = end + 1
        elif payload.startswith(b"/*", index):
            end = payload.find(b"*/", index + 2)
            if end < 0:
                return len(payload)
            index = end + 2
        else:
            break
    return index


def _flag_argument_matches(payload: bytes) -> tuple[AssignmentMatch, ...]:
    """Detect CLI flag array arguments like [\"--api-key\", value] excluding click.option."""
    matches: list[AssignmentMatch] = []
    for match in _patterns.FLAG_ARGUMENT_START.finditer(payload):
        if re.search(rb"(?:@?click\.)option\([^)]*$", payload[max(0, match.start() - 96) : match.start()]):
            continue
        value_start = _next_argument_start(payload, match.end())
        following = payload[value_start : value_start + 256]
        if re.match(_patterns.ASSIGNMENT_FIELD + rb"[ \t]*[:=]", following, re.IGNORECASE):
            continue
        if re.match(rb"[\"']-{1,2}" + _patterns.ASSIGNMENT_FIELD + rb"[\"']", following):
            continue
        matches.append(AssignmentMatch(match.group(1), value_start))
    return tuple(matches)


def _equal_assignment_matches(
    payload: bytes, shadowed: set[tuple[bytes, int]]
) -> list[AssignmentMatch]:
    """Scan payload for operator-based and lookahead assignment starts using fast prechecks."""
    if b"=" not in payload:
        return []
    has_bracket = b"[" in payload
    has_dot = b"." in payload
    patterns: list[re.Pattern[bytes]] = [
        _patterns.EQUAL_ASSIGNMENT_START,
        _patterns.GO_DECLARATION_START,
    ]
    if has_bracket:
        patterns.extend((
            _patterns.BRACKET_ASSIGNMENT_START,
            _patterns.CONTAINER_ASSIGNMENT_START,
            _patterns.BRACKET_COMPONENT_ASSIGNMENT_START,
        ))
    if has_dot:
        patterns.append(_patterns.DOT_COMPONENT_ASSIGNMENT_START)
    matches = [
        AssignmentMatch(m.group(1), m.end())
        for pattern in patterns
        for m in pattern.finditer(payload)
        if (m.group(1).lower(), m.end()) not in shadowed
    ]
    if has_bracket:
        matches.extend(
            AssignmentMatch(m.group(1), m.end(2))
            for pattern in _patterns.LOOKAHEAD_ASSIGNMENT_START_PATTERNS
            for m in pattern.finditer(payload)
            if (m.group(1).lower(), m.end(2)) not in shadowed
        )
    return matches


def assignment_matches(payload: bytes) -> list[AssignmentMatch]:
    """Collect all simple, composite, K8s/YAML, and CLI-flag assignment matches."""
    composite = _composite_assignment_matches(payload)
    shadowed = {(m.field.lower(), m.value_start) for m in composite if m.value_override is not None}
    matches = [
        AssignmentMatch(m.group(1), m.end())
        for pattern in _patterns.NON_EQUAL_ASSIGNMENT_START_PATTERNS
        for m in pattern.finditer(payload)
        if (m.group(1).lower(), m.end()) not in shadowed
    ]
    matches.extend(_equal_assignment_matches(payload, shadowed))
    matches.extend((*composite, *_kubernetes_assignment_matches(payload), *_flag_argument_matches(payload)))
    return matches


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


def _assignment_value(payload: bytes, start: int) -> bytes | None:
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


def _folded_yaml_assignment_value(payload: bytes, start: int) -> bytes | None:
    """Extract folded/literal YAML block scalar text starting at start."""
    line_start = payload.rfind(b"\n", 0, start) + 1
    line_prefix = payload[line_start:start]
    if line_prefix.startswith((b"+", b"-")):
        line_prefix = line_prefix[1:]
    base_indent = len(line_prefix) - len(line_prefix.lstrip(b" \t"))
    line_end = payload.find(b"\n", start)
    if line_end < 0 or payload[start:line_end].strip() not in _patterns.FOLDED_SCALAR_MARKERS:
        return None
    return _collect_indented_scalar_lines(payload[line_end + 1 :].splitlines(), base_indent, skip_comments=False, strip_diff_markers=True) or None


def _is_safe_k8s_reference_container(payload: bytes, match: AssignmentMatch) -> bool:
    """Allow Kubernetes secretKeyRef/configMapKeyRef/secretName/configMapName containers."""
    delim = match.value_start - 1
    while delim >= 0 and payload[delim : delim + 1] in {b" ", b"\t"}:
        delim -= 1
    if delim < 0 or payload[delim : delim + 1] != b":":
        return False
    if _classifiers.field_components(match.field) in {("secret", "name"), ("config", "map", "name")}:
        return True
    ref_val = _assignment_value(payload, match.value_start)
    if ref_val is None or not ref_val.strip():
        return True
    return any(b"name" in m and set(m) <= _patterns.SAFE_K8S_REFERENCE_KEYS for m in _syntax.flow_mappings_in(ref_val))


def sensitive_assignment_contains_prohibited_value(payload: bytes, match: AssignmentMatch) -> bool:
    """Return True if a sensitive-field assignment holds anything other than a safe value."""
    if _classifiers.is_safe_reference_container_field(match.field) and _is_safe_k8s_reference_container(payload, match):
        return False
    if not _classifiers.is_sensitive_assignment_field(match.field):
        return False
    value = match.value_override if match.value_override is not None else _assignment_value(payload, match.value_start)
    if value is None:
        return True
    stripped = value.strip()
    if match.value_override is None and stripped and stripped.splitlines()[0].strip() in _patterns.FOLDED_SCALAR_MARKERS:
        folded = _folded_yaml_assignment_value(payload, match.value_start)
        stripped = folded if folded is not None else stripped
    if not stripped:
        return True
    if _classifiers.field_components(match.field) == ("authorization",) and _patterns.NON_MATERIAL_AUTHORIZATION_LOADER.fullmatch(stripped) is not None:
        return False
    return not _classifiers.is_allowed_assignment_value(stripped)


def _assignment_value_for_match(payload: bytes, match: AssignmentMatch) -> bytes | None:
    """Return stripped assignment value bytes or None when empty."""
    value = match.value_override if match.value_override is not None else _assignment_value(payload, match.value_start)
    return value.strip() or None if value is not None else None


def assignment_contains_provider_identifier(payload: bytes, match: AssignmentMatch) -> bool:
    """Return True if a provider-identifier field holds a numeric/act_ provider ID."""
    if not _classifiers.is_provider_identifier_field(match.field):
        return False
    value = _assignment_value_for_match(payload, match)
    return value is not None and re.search(rb"(?<![0-9])(?:act_)?[0-9]{6,}(?![0-9])", value, re.IGNORECASE) is not None


def assignment_contains_raw_sensitive_data(payload: bytes, match: AssignmentMatch) -> bool:
    """Return True if a raw-sensitive field holds a non-placeholder literal."""
    if not _classifiers.is_raw_sensitive_field(match.field):
        return False
    value = _assignment_value_for_match(payload, match)
    return value is not None and len(value.strip(b"\"' ,;:)}]")) >= 3 and not _classifiers.is_allowed_assignment_value(value)


def _scan_manifest_paths(manifest_path: Path) -> str | None:
    """Screen manifest file paths for provider identifiers and sensitive data files."""
    manifest = load_manifest(manifest_path)
    for item in manifest["paths"]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise ValueError("invalid manifest path")
        lowered = item["path"].lower()
        if _patterns.SENSITIVE_PATH_IDENTIFIER.search(lowered):
            return "PROVIDER_IDENTIFIER_PATH"
        if Path(lowered).suffix in _patterns.DATA_SUFFIXES and _patterns.SENSITIVE_PATH_MARKER.search(lowered):
            return "SENSITIVE_DATA_PATH"
    return None


def _scan_pii_and_materials(payload: bytes) -> str | None:
    """Scan raw payload for prohibited secret material, emails, CPF/CNPJ, SSN, and phones."""
    material_payload = payload
    for example in _patterns.KNOWN_SAFE_MATERIAL_EXAMPLES:
        material_payload = material_payload.replace(example, b"SAFE_EXAMPLE_VALUE")
    if any(p.search(material_payload) for p in _patterns.PROHIBITED_MATERIAL_PATTERNS):
        return "SECRET_MATERIAL"
    if b"@" in payload:
        for match in _patterns.EMAIL.finditer(payload):
            if not match.group(0).lower().rsplit(b"@", 1)[1].endswith(_patterns.SAFE_EMAIL_SUFFIXES):
                return "CUSTOMER_EMAIL"
    if any(_classifiers.valid_cpf(m) for m in _patterns.CPF.finditer(payload)):
        return "CUSTOMER_CPF"
    if any(_classifiers.valid_cnpj(m) for m in _patterns.CNPJ.finditer(payload)):
        return "CUSTOMER_CNPJ"
    if _patterns.US_SSN.search(payload):
        return "CUSTOMER_SSN"
    if _patterns.BRAZIL_PHONE.search(payload) or _patterns.INTERNATIONAL_PHONE.search(payload) or _patterns.PHONE_FIELD.search(payload):
        return "CUSTOMER_PHONE"
    return None


def _scan_assignments_and_identifiers(payload: bytes) -> str | None:
    """Run semantic assignment extraction and fallback identifier regexes."""
    view = _syntax.semantic_assignment_view(payload)
    matches = assignment_matches(view)
    field_flags: dict[bytes, tuple[bool, bool, bool, bool]] = {}
    for m in matches:
        if m.field not in field_flags:
            field_flags[m.field] = (
                _classifiers.is_safe_reference_container_field(m.field),
                _classifiers.is_sensitive_assignment_field(m.field),
                _classifiers.is_provider_identifier_field(m.field),
                _classifiers.is_raw_sensitive_field(m.field),
            )
    if any(
        (field_flags[m.field][0] or field_flags[m.field][1])
        and sensitive_assignment_contains_prohibited_value(view, m)
        for m in matches
    ):
        return "ASSIGNED_SECRET"
    if any(
        field_flags[m.field][2] and assignment_contains_provider_identifier(view, m)
        for m in matches
    ):
        return "PROVIDER_IDENTIFIER"
    if any(
        field_flags[m.field][3] and assignment_contains_raw_sensitive_data(view, m)
        for m in matches
    ):
        return "RAW_SENSITIVE_DATA"
    if any(p.search(payload) for p in _patterns.PROVIDER_IDENTIFIER_PATTERNS):
        return "PROVIDER_IDENTIFIER"
    if _patterns.CLICK_IDENTIFIER.search(payload):
        return "CLICK_IDENTIFIER"
    if _patterns.RAW_SENSITIVE_FIELD.search(payload):
        return "RAW_SENSITIVE_DATA"
    return None


def scan_payload(manifest_path: Path | None, payload_path: Path) -> str | None:
    """Validate manifest paths and payload content; return reason code or None if clean."""
    if manifest_path is not None:
        manifest_reason = _scan_manifest_paths(manifest_path)
        if manifest_reason is not None:
            return manifest_reason
    payload = _read_regular_bytes_nofollow(
        payload_path, _patterns.MAX_PAYLOAD_BYTES + 1, "payload"
    )
    if len(payload) > _patterns.MAX_PAYLOAD_BYTES:
        return "AMBIGUOUS_OVERSIZE_PAYLOAD"
    if _patterns.BINARY_PATCH_MARKER in payload or _patterns.BASE64_ENCODING_MARKER in payload:
        return "AMBIGUOUS_BINARY_PAYLOAD"
    try:
        payload.decode("utf-8")
    except UnicodeDecodeError:
        return "AMBIGUOUS_NON_UTF8_PAYLOAD"
    return _scan_pii_and_materials(payload) or _scan_assignments_and_identifiers(payload)
