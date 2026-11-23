"""Local JSON persistence for investigation case results under ``data/cases/``."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from tracecopilot.domain import PipelineResult

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_case_filename(result: PipelineResult) -> str:
    if result.bundle is not None and result.bundle.case_id.strip():
        stem = _SAFE_ID_RE.sub("_", result.bundle.case_id.strip())
    else:
        stem = f"failed-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    return f"{stem}.json"


def save_case_result(result: PipelineResult, data_dir: Path = Path("data")) -> Path:
    """Persist a ``PipelineResult`` as JSON inside gitignored ``data_dir/cases/``."""
    cases_dir = data_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    out_path = cases_dir / _safe_case_filename(result)
    out_path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return out_path


def load_case_result(path: Path) -> PipelineResult:
    """Load and validate a previously saved ``PipelineResult`` JSON file."""
    return PipelineResult.model_validate_json(path.read_text(encoding="utf-8"))


def list_saved_cases(data_dir: Path = Path("data")) -> list[Path]:
    """Return saved case JSON paths under ``data_dir/cases/``, newest filename first."""
    cases_dir = data_dir / "cases"
    if not cases_dir.is_dir():
        return []
    return sorted(cases_dir.glob("*.json"), reverse=True)
