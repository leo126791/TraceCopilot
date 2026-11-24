"""Local user-authored address tag persistence (``data/address_tags.json``).

Compliance boundaries (``SKILL.md`` §4-A-4 & ADR-0008):
- Ships with ZERO built-in or inferred identity labels; all tags are authored manually by analysts.
- Persists solely to gitignored ``data/address_tags.json`` (no external database).
- Strictly UI-presentation metadata; never feeds deterministic rule scores or LLM prompts.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_LOGGER = logging.getLogger(__name__)
_TAGS_FILENAME = "address_tags.json"
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")

TAG_CATEGORIES: tuple[str, ...] = (
    "一般備註",
    "待深入查核",
    "疑似中繼節點",
    "已知對手方（人工核實）",
    "排除／無異常",
)


class AddressTag(BaseModel):
    """Single analyst-authored label attached to an on-chain address."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    address: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=60)
    category: str = Field(default="一般備註", min_length=1, max_length=40)
    note: str = Field(default="", max_length=300)
    updated_at: datetime


def normalize_tag_key(address: str) -> str:
    """Normalize EVM addresses to lowercase while preserving case-sensitive BTC addresses."""
    stripped = address.strip()
    if stripped.startswith(("0x", "0X")):
        return stripped.lower()
    return stripped


def _clean_text(raw: str, *, max_len: int) -> str:
    cleaned = _CTRL_CHARS_RE.sub(" ", raw).strip()
    return cleaned[:max_len]


def _tags_path(data_dir: Path) -> Path:
    return data_dir / _TAGS_FILENAME


def _write_tags(data_dir: Path, tags: dict[str, AddressTag]) -> Path:
    target = _tags_path(data_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "source": "human_analyst_local_tags",
        "tags": {key: tags[key].model_dump(mode="json") for key in sorted(tags.keys())},
    }
    tmp_path = target.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    tmp_path.replace(target)
    return target


def load_address_tags(data_dir: Path) -> dict[str, AddressTag]:
    """Load user-authored local address tags from ``data_dir/address_tags.json``."""
    target = _tags_path(data_dir)
    if not target.is_file():
        return {}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _LOGGER.warning(
            "Unable to read %s (%s); returning empty tag map.", target, type(exc).__name__
        )
        return {}
    raw_tags = raw.get("tags", {}) if isinstance(raw, dict) else {}
    if not isinstance(raw_tags, dict):
        return {}

    loaded: dict[str, AddressTag] = {}
    for raw_key, raw_entry in raw_tags.items():
        if not isinstance(raw_key, str) or not isinstance(raw_entry, dict):
            continue
        try:
            tag = AddressTag.model_validate(raw_entry)
        except ValidationError:
            continue
        key = normalize_tag_key(tag.address)
        if key:
            loaded[key] = tag
    return loaded


def upsert_address_tag(
    data_dir: Path,
    *,
    address: str,
    label: str,
    category: str = "一般備註",
    note: str = "",
) -> AddressTag:
    """Create or update a local analyst-authored tag for ``address``."""
    key = normalize_tag_key(address)
    if not key:
        msg = "請提供有效的鏈上地址再新增標籤。"
        raise ValueError(msg)
    clean_label = _clean_text(label, max_len=60)
    if not clean_label:
        msg = "標籤名稱不可為空白。"
        raise ValueError(msg)
    clean_category = _clean_text(category, max_len=40) or "一般備註"
    clean_note = _clean_text(note, max_len=300)

    tags = load_address_tags(data_dir)
    entry = AddressTag(
        address=key,
        label=clean_label,
        category=clean_category,
        note=clean_note,
        updated_at=datetime.now(tz=UTC),
    )
    tags[key] = entry
    _write_tags(data_dir, tags)
    return entry


def delete_address_tag(data_dir: Path, address: str) -> bool:
    """Delete an existing local tag for ``address``; returns True if a tag was removed."""
    key = normalize_tag_key(address)
    if not key:
        return False
    tags = load_address_tags(data_dir)
    if key not in tags:
        return False
    del tags[key]
    _write_tags(data_dir, tags)
    return True
