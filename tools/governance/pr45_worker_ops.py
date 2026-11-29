"""Combined PR 4 / PR 5 embedded worker action handlers and main dispatcher."""
from __future__ import annotations

from typing import Final

from tools.governance.pr45_worker_pr4_ops import WORKER_PR4_OPS_SOURCE
from tools.governance.pr45_worker_pr5_ops import WORKER_PR5_OPS_SOURCE

_DISPATCH_SOURCE: Final[str] = r'''ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        **_CORE_ACTION_HANDLERS,
        **PR4_ACTION_HANDLERS,
        **PR5_ACTION_HANDLERS,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(ACTION_HANDLERS))
'''

WORKER_OPS_SOURCE: Final[str] = (
    WORKER_PR4_OPS_SOURCE + "\n\n" + WORKER_PR5_OPS_SOURCE + "\n\n" + _DISPATCH_SOURCE
)
