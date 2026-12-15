"""Fail-closed container CLI stub for ``tools.mcp_runtime`` (NON-PRODUCTION)."""
from __future__ import annotations

import sys


def main() -> int:
    """Refuse unconfigured startup until a host injects durable pointer, store, and auth ports."""
    sys.stderr.write(
        '{"runtime_mode":"mcp_runtime_non_production","effect_authorized":false,'
        '"status":"unconfigured","detail":"inject pointer_store, object_store, and context_resolver"}\n'
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
