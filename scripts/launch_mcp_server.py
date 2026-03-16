from __future__ import annotations

import runpy
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    runpy.run_module("network_threat_defense.mcp_server", run_name="__main__")


if __name__ == "__main__":
    main()
