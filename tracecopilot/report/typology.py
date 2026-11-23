"""Loader for human-maintained ``config/typology_reference.toml``."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TYPOLOGY_PATH = Path("config/typology_reference.toml")


@dataclass(frozen=True)
class TypologyEntry:
    """Neutral Chinese label and institution typology code for one ``Finding.pattern``."""

    pattern: str
    display_name_zh: str
    reference_code: str
    provisional: bool = True


def load_typology_reference(path: Path = DEFAULT_TYPOLOGY_PATH) -> dict[str, TypologyEntry]:
    """Load ``config/typology_reference.toml``; return empty dict if file does not exist."""
    if not path.is_file():
        return {}
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    patterns = raw.get("patterns")
    if not isinstance(patterns, dict):
        return {}
    result: dict[str, TypologyEntry] = {}
    for key, val in patterns.items():
        if not isinstance(val, dict):
            continue
        result[str(key)] = TypologyEntry(
            pattern=str(key),
            display_name_zh=str(val.get("display_name_zh") or key),
            reference_code=str(val.get("reference_code") or "PROVISIONAL"),
            provisional=bool(val.get("provisional", True)),
        )
    return result
