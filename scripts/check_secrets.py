#!/usr/bin/env python3
"""Cheap guard against committing secrets. It is NOT a substitute for a real scanner (add gitleaks in CI later).

Fails if a tracked `.env` file exists, or if tracked text files match well-known secret shapes.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = {
    "Google API key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "OpenAI-style secret key": re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    "PEM private key block": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "wallet secret assignment": re.compile(
        r"(?i)\b(private[_-]?key|mnemonic|seed[_-]?phrase)\b\s*[:=]\s*['\"]?[0-9a-z ]{24,}"
    ),
    "Etherscan key assignment": re.compile(
        r"(?i)etherscan[_-]?api[_-]?key\s*[:=]\s*['\"]?[A-Z0-9]{34}\b"
    ),
}
SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "node_modules",
    "data",
}
ALLOWED_ENV_FILES = {".env.example"}
MAX_BYTES = 1_000_000


def tracked_files() -> list[Path]:
    try:
        out = subprocess.run(  # noqa: S603  # fixed argv, no user input
            ["git", "ls-files"],  # noqa: S607  # git is expected on PATH in dev and CI
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        return [ROOT / f for f in out if f]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [
            p
            for p in ROOT.rglob("*")
            if p.is_file() and not (SKIP_DIRS & set(p.relative_to(ROOT).parts))
        ]


def main() -> int:
    problems: list[str] = []
    for path in tracked_files():
        rel = path.relative_to(ROOT)
        if path.name.startswith(".env") and path.name not in ALLOWED_ENV_FILES:
            problems.append(f"{rel}: environment file must not be tracked")
            continue
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if path.name in ALLOWED_ENV_FILES:
            continue
        for label, pattern in PATTERNS.items():
            if pattern.search(text):
                problems.append(f"{rel}: looks like a {label}")
    if problems:
        print("Secret scan FAILED:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("secrets OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
