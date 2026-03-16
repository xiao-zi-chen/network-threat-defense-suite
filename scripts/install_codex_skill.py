from __future__ import annotations

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "skills" / "network-threat-defense"
DEFAULT_TARGET = Path.home() / ".codex" / "skills" / SOURCE.name


def main() -> None:
    parser = argparse.ArgumentParser(description="Install the defense skill into Codex.")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    target = args.target.expanduser().resolve()
    if target.exists():
        if not args.force:
            raise SystemExit(f"Target already exists: {target}. Re-run with --force to replace it.")
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SOURCE, target)
    print(f"Installed Codex skill to {target}")


if __name__ == "__main__":
    main()
