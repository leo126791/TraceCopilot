"""Deterministic golden test suite for suspicious-pattern detectors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tracecopilot.config import load_rule_config
from tracecopilot.detect import run_detectors
from tracecopilot.domain import CaseBundle, Finding

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_DIR = Path(__file__).resolve().parent / "cases"
RULES_CFG = load_rule_config(REPO_ROOT / "config" / "rules.toml")


def _case_dirs() -> list[Path]:
    return sorted(p for p in CASES_DIR.iterdir() if p.is_dir())


@pytest.mark.golden
@pytest.mark.parametrize("case_dir", _case_dirs(), ids=lambda p: p.name)
def test_golden_detection_case(case_dir: Path) -> None:
    bundle = CaseBundle.model_validate_json((case_dir / "bundle.json").read_text(encoding="utf-8"))
    expected = json.loads((case_dir / "expected_findings.json").read_text(encoding="utf-8"))
    expected_findings = [Finding.model_validate(item) for item in expected["findings"]]
    expected_score = int(expected["risk_score"])

    actual_findings, actual_score = run_detectors(bundle, RULES_CFG)
    assert actual_findings == expected_findings
    assert actual_score == expected_score
