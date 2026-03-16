from __future__ import annotations

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
PLUGIN_NAME = "network-threat-defense-suite"
DEFAULT_TARGET = Path.home() / ".claude" / "plugins" / "local" / PLUGIN_NAME
EXCLUDES = {
    "__pycache__",
    ".pytest_cache",
}
EXCLUDED_DATA_DIRS = {
    ("data", "exports"),
    ("data", "uploads"),
    ("data", "runtime"),
}


def _copy_tree(source: Path, target: Path) -> None:
    for path in source.rglob("*"):
        relative = path.relative_to(source)
        if any(part in EXCLUDES for part in relative.parts):
            continue
        if relative.parts[:2] in EXCLUDED_DATA_DIRS:
            continue
        if path.name.endswith(".pyc"):
            continue
        destination = target / relative
        if path.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage the defense plugin into Claude's local plugin directory.")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    target = args.target.expanduser().resolve()
    if target.exists():
        if not args.force:
            raise SystemExit(f"Target already exists: {target}. Re-run with --force to replace it.")
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    _copy_tree(ROOT, target)
    print(f"Staged Claude plugin at {target}")
    print("")
    print("Launch with:")
    print(f'  cc --plugin-dir "{target}"')
    print("")
    print("Or install from Claude Code with:")
    print(f'  /plugin install {PLUGIN_NAME}@{target}')


if __name__ == "__main__":
    main()
