from __future__ import annotations

import importlib.util
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

TEST_FILES = [
    ROOT / "tests" / "test_config.py",
    ROOT / "tests" / "test_policy.py",
    ROOT / "tests" / "test_mcp.py",
    ROOT / "tests" / "test_scanner.py",
]


def main() -> int:
    count = 0
    for path in TEST_FILES:
        module = load_module(path)
        for name, value in inspect.getmembers(module):
            if name.startswith("test_") and callable(value):
                value()
                count += 1
    print(f"{count} tests passed")
    return 0


def load_module(path: Path):
    module_name = path.stem
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    raise SystemExit(main())
