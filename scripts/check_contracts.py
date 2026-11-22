#!/usr/bin/env python3
"""Keep contracts/*.schema.json in sync with the pydantic models registered in
tracecopilot.domain.registry.CONTRACTS (a dict: name -> pydantic model class).

    python scripts/check_contracts.py            # verify (used by `make contracts`)
    python scripts/check_contracts.py --update   # regenerate snapshots; bumps contracts/VERSION if anything changed

The snapshots are the review surface: any change to a cross-module data shape shows up as a diff in
contracts/ and a version bump, so nobody changes an interface silently.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACTS_DIR = ROOT / "contracts"
VERSION_FILE = CONTRACTS_DIR / "VERSION"
REGISTRY_MODULE = "tracecopilot.domain.registry"


def load_schemas() -> dict[str, str]:
    sys.path.insert(0, str(ROOT))
    registry = importlib.import_module(REGISTRY_MODULE)
    schemas: dict[str, str] = {}
    for name, model in sorted(registry.CONTRACTS.items()):
        schema = model.model_json_schema()
        schemas[name] = json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return schemas


def digest(schemas: dict[str, str]) -> str:
    h = hashlib.sha256()
    for name in sorted(schemas):
        h.update(name.encode("utf-8"))
        h.update(b"\0")
        h.update(schemas[name].encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def read_version() -> tuple[int, str] | None:
    if not VERSION_FILE.exists():
        return None
    text = VERSION_FILE.read_text(encoding="utf-8")
    version = re.search(r"^version:\s*(\d+)\s*$", text, re.M)
    sha = re.search(r"^sha256:\s*([0-9a-f]{64})\s*$", text, re.M)
    if not version or not sha:
        return None
    return int(version.group(1)), sha.group(1)


def update(schemas: dict[str, str]) -> int:
    CONTRACTS_DIR.mkdir(exist_ok=True)
    wanted = {f"{name}.schema.json" for name in schemas}
    for path in CONTRACTS_DIR.glob("*.schema.json"):
        if path.name not in wanted:
            path.unlink()
    for name, content in schemas.items():
        (CONTRACTS_DIR / f"{name}.schema.json").write_text(content, encoding="utf-8")
    new_sha = digest(schemas)
    current = read_version()
    if current is None:
        version = 1
    elif current[1] == new_sha:
        version = current[0]
    else:
        version = current[0] + 1
    VERSION_FILE.write_text(f"version: {version}\nsha256: {new_sha}\n", encoding="utf-8")
    print(f"contracts updated: version {version}, {len(schemas)} schema(s)")
    return 0


def verify(schemas: dict[str, str]) -> int:
    problems: list[str] = []
    for name, content in schemas.items():
        path = CONTRACTS_DIR / f"{name}.schema.json"
        if not path.exists():
            problems.append(f"missing snapshot: {path.relative_to(ROOT)}")
        elif path.read_text(encoding="utf-8") != content:
            problems.append(f"schema changed: {path.relative_to(ROOT)}")
    wanted = {f"{name}.schema.json" for name in schemas}
    for path in CONTRACTS_DIR.glob("*.schema.json"):
        if path.name not in wanted:
            problems.append(
                f"orphan snapshot (model no longer registered): {path.relative_to(ROOT)}"
            )
    current = read_version()
    if current is None:
        problems.append("contracts/VERSION is missing or malformed")
    elif current[1] != digest(schemas):
        problems.append("contracts/VERSION hash does not match the current schemas")
    if problems:
        print("Contract check FAILED:")
        for p in problems:
            print(f"  - {p}")
        print(
            "\nIf this change to a cross-module interface is intentional (and approved, see SKILL.md section 8), run:\n"
            "  python scripts/check_contracts.py --update\n"
            "and explain the contract change in your PR."
        )
        return 1
    print("contracts OK")
    return 0


def main() -> int:
    schemas = load_schemas()
    if "--update" in sys.argv[1:]:
        return update(schemas)
    return verify(schemas)


if __name__ == "__main__":
    raise SystemExit(main())
