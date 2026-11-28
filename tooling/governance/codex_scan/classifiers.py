from __future__ import annotations

import importlib.util
import os
import re
import stat
import sys
from pathlib import Path
from types import ModuleType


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
    target = anchor.parent / "patterns.py"
    if existing is not None and getattr(existing, "__file__", None) == str(target):
        return existing
    codex_sys = _load_codex_sys(anchor.parents[1])
    return codex_sys.load_sibling_module(anchor, ("patterns.py",), mod_name)


_patterns = _load_patterns()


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


def _collapsed_data_marker_matches(collapsed: str, marker: str) -> bool:
    """Match prefix + marker + suffix across known provider/data namespaces."""
    return any(
        collapsed == prefix + marker + suffix
        for prefix in _patterns.COLLAPSED_DATA_PREFIXES
        for suffix in _patterns.COLLAPSED_DATA_SUFFIXES
    )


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


def is_provider_identifier_field(raw_field: bytes) -> bool:
    """Classify provider-identifier field names."""
    components = field_components(raw_field)
    collapsed = collapsed_field(raw_field)
    return _contains_component_sequence(
        components, _patterns.PROVIDER_IDENTIFIER_COMPONENT_SEQUENCES
    ) or any(
        _collapsed_data_marker_matches(collapsed, marker)
        for marker in _patterns.COLLAPSED_PROVIDER_IDENTIFIER_MARKERS
    )


def is_raw_sensitive_field(raw_field: bytes) -> bool:
    """Classify raw lead/search sensitive field names."""
    components = field_components(raw_field)
    collapsed = collapsed_field(raw_field)
    return (
        _contains_component_sequence(components, _patterns.RAW_SENSITIVE_COMPONENT_SEQUENCES)
        or any(
            _collapsed_data_marker_matches(collapsed, marker)
            for marker in _patterns.COLLAPSED_RAW_SENSITIVE_MARKERS
        )
        or (collapsed.startswith("raw") and collapsed.endswith(("lead", "leads")))
    )


def is_safe_reference_container_field(raw_field: bytes) -> bool:
    """Identify Kubernetes Secret/ConfigMap reference container fields."""
    components = field_components(raw_field)
    return (
        any(components == seq for seq in _patterns.SAFE_REFERENCE_CONTAINER_SEQUENCES)
        or collapsed_field(raw_field) in _patterns.SAFE_REFERENCE_CONTAINER_MARKERS
    )
