"""NON-PRODUCTION entrypoint alias for the containerized signed clock service, effect_authorized: false."""
from __future__ import annotations

from tools.runtime_host.clock_server import main

if __name__ == "__main__":
    raise SystemExit(main())
