"""NON-PRODUCTION process boundary helpers, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import importlib
import re
from typing import Any


def required(values: Mapping[str, str], name: str) -> str:
    value = values.get(name)
    if type(value) is not str or not value or value != value.strip():
        raise ValueError("runtime_host: required configuration is missing or invalid")
    return value


def load_factory(spec: str) -> Callable[..., Any]:
    """Load an operator-selected, trusted Python module and its factory."""
    module, sep, attr = spec.partition(":")
    if not sep or not all(part.isidentifier() for part in module.split(".")) or not attr.isidentifier():
        raise ValueError("runtime_host: invalid factory configuration")
    factory = getattr(importlib.import_module(module), attr)
    if not callable(factory):
        raise ValueError("runtime_host: invalid factory")
    return factory


def integer(value: str, *, minimum: int, maximum: int) -> int:
    if not re.fullmatch(r"[0-9]{1,9}", value) or not minimum <= int(value) <= maximum:
        raise ValueError("runtime_host: invalid integer configuration")
    return int(value)


def flag(value: str) -> bool:
    if value not in {"0", "1"}:
        raise ValueError("runtime_host: invalid flag configuration")
    return value == "1"
