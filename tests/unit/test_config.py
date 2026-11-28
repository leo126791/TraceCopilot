"""Unit tests for configuration loading, validation, and secret protection."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from tracecopilot.config import (
    ConfigError,
    load_config,
    load_models_catalog,
    load_rule_config,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODELS_TOML = REPO_ROOT / "config" / "models.toml"
DEFAULT_RULES_TOML = REPO_ROOT / "config" / "rules.toml"


def _write_verified_models(tmp_path: Path) -> Path:
    path = tmp_path / "models.toml"
    path.write_text(
        """
[providers.gemini]
model = "gemini-verified-test"
verified_on = "2026-11-22"
max_input_items = 40
max_output_tokens = 1500
timeout_s = 45

[providers.openai]
model = "openai-verified-test"
verified_on = "2026-11-22"
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
""".strip()
        + "\n",
        encoding="utf-8",
    )
    return path


def test_load_default_config_with_llm_none_succeeds() -> None:
    cfg = load_config(
        env={},
        models_path=DEFAULT_MODELS_TOML,
        rules_path=DEFAULT_RULES_TOML,
    )
    assert cfg.llm.provider == "none"
    assert cfg.llm.model is None
    assert cfg.llm.verified_on is None
    assert cfg.llm.api_key is None
    assert cfg.llm.debug_dump is False
    assert cfg.data_sources.etherscan_rps == 3.0
    assert cfg.data_sources.etherscan_chain_id == 1
    assert cfg.log_level == "INFO"
    assert set(cfg.rules.rules) == {
        "smurfing",
        "rapid_aggregation",
        "pass_through",
        "peel_chain",
        "fresh_wallet_throughput",
        "baseline_spike_taint",
        "baseline_spike",
    }
    assert all(entry.provisional for entry in cfg.rules.rules.values())


def test_load_verified_llm_provider_and_secret_masking(tmp_path: Path) -> None:
    models_path = _write_verified_models(tmp_path)
    dummy_llm_val = "dummy-llm-credential-value"
    dummy_eth_val = "dummy-eth-credential-value"

    cfg = load_config(
        env={
            "LLM_PROVIDER": "gemini",
            "LLM_MODEL": "gemini-verified-test",
            "LLM_API_KEY": dummy_llm_val,
            "LLM_DEBUG_DUMP": "1",
            "ETHERSCAN_API_KEY": dummy_eth_val,
            "ETHERSCAN_RPS": "4",
            "BLOCKSTREAM_RPS": "1.5",
            "HTTP_TIMEOUT_S": "20",
            "HTTP_MAX_RETRIES": "2",
            "LOG_LEVEL": "debug",
            "TRACECOPILOT_DATA_DIR": str(tmp_path / "data"),
        },
        models_path=models_path,
        rules_path=DEFAULT_RULES_TOML,
    )

    assert cfg.llm.provider == "gemini"
    assert cfg.llm.model == "gemini-verified-test"
    assert cfg.llm.verified_on == date(2026, 11, 22)
    assert cfg.llm.max_input_items == 40
    assert cfg.llm.max_output_tokens == 1500
    assert cfg.llm.timeout_s == 45.0
    assert cfg.llm.debug_dump is True
    assert cfg.llm.require_api_key() == dummy_llm_val
    assert cfg.data_sources.require_etherscan_api_key() == dummy_eth_val
    assert cfg.data_sources.etherscan_rps == 4.0
    assert cfg.data_sources.blockstream_rps == 1.5
    assert cfg.data_sources.http_timeout_s == 20.0
    assert cfg.data_sources.http_max_retries == 2
    assert cfg.log_level == "DEBUG"
    assert cfg.data_dir == tmp_path / "data"

    # Secrets must never appear in string representations.
    assert dummy_llm_val not in repr(cfg)
    assert dummy_llm_val not in str(cfg)
    assert dummy_eth_val not in repr(cfg)
    assert dummy_eth_val not in str(cfg)


def test_load_verified_provider_uses_catalog_model_when_env_omitted(tmp_path: Path) -> None:
    models_path = _write_verified_models(tmp_path)
    cfg = load_config(
        env={
            "LLM_PROVIDER": "openai",
            "LLM_API_KEY": "dummy-openai-token",
        },
        models_path=models_path,
        rules_path=DEFAULT_RULES_TOML,
    )
    assert cfg.llm.provider == "openai"
    assert cfg.llm.model == "openai-verified-test"
    assert cfg.llm.require_api_key() == "dummy-openai-token"


def test_load_config_reads_dotenv_with_os_env_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env.test"
    env_file.write_text(
        "ETHERSCAN_RPS=2\nLOG_LEVEL=WARNING\nLLM_PROVIDER=none\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("LOG_LEVEL", "ERROR")
    monkeypatch.delenv("ETHERSCAN_RPS", raising=False)
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("LLM_DEBUG_DUMP", raising=False)

    cfg = load_config(
        env_file=env_file,
        models_path=DEFAULT_MODELS_TOML,
        rules_path=DEFAULT_RULES_TOML,
    )
    assert cfg.data_sources.etherscan_rps == 2.0
    assert cfg.log_level == "ERROR"


def test_load_rule_config_parses_provisional_rules(tmp_path: Path) -> None:
    rules_path = tmp_path / "rules.toml"
    rules_path.write_text(
        """
[rules.smurfing]
enabled = true
provisional = true
score_weight = 25

[rules.smurfing.params]
min_tx_count = 5
window_minutes = 60
min_total_amount = "1000.00"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    rule_cfg = load_rule_config(rules_path)
    assert "smurfing" in rule_cfg.rules
    smurf = rule_cfg.rules["smurfing"]
    assert smurf.enabled is True
    assert smurf.provisional is True
    assert smurf.score_weight == 25
    assert smurf.params["min_tx_count"] == 5
    assert smurf.params["min_total_amount"] == "1000.00"


def test_rejects_todo_model_when_provider_enabled(tmp_path: Path) -> None:
    todo_models = tmp_path / "todo_models.toml"
    todo_models.write_text(
        """
[providers.gemini]
model = "TODO"
verified_on = ""
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
""".strip()
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="TODO"):
        load_config(
            env={"LLM_PROVIDER": "gemini", "LLM_API_KEY": "dummy-token"},
            models_path=todo_models,
            rules_path=DEFAULT_RULES_TOML,
        )


def test_rejects_empty_or_invalid_verified_on_when_provider_enabled(tmp_path: Path) -> None:
    missing_date = tmp_path / "missing_date.toml"
    missing_date.write_text(
        """
[providers.gemini]
model = "gemini-verified-test"
verified_on = ""
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
""".strip()
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="verified_on"):
        load_config(
            env={"LLM_PROVIDER": "gemini", "LLM_API_KEY": "dummy-token"},
            models_path=missing_date,
            rules_path=DEFAULT_RULES_TOML,
        )

    bad_date = tmp_path / "bad_date.toml"
    bad_date.write_text(
        """
[providers.gemini]
model = "gemini-verified-test"
verified_on = "2026/11/22"
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
""".strip()
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="YYYY-MM-DD"):
        load_config(
            env={"LLM_PROVIDER": "gemini", "LLM_API_KEY": "dummy-token"},
            models_path=bad_date,
            rules_path=DEFAULT_RULES_TOML,
        )


def test_rejects_unmatched_llm_model_override(tmp_path: Path) -> None:
    models_path = _write_verified_models(tmp_path)
    with pytest.raises(ConfigError, match="LLM_MODEL"):
        load_config(
            env={
                "LLM_PROVIDER": "gemini",
                "LLM_MODEL": "guessed-model-id",
                "LLM_API_KEY": "dummy-token",
            },
            models_path=models_path,
            rules_path=DEFAULT_RULES_TOML,
        )


def test_rejects_missing_api_keys(tmp_path: Path) -> None:
    models_path = _write_verified_models(tmp_path)
    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        load_config(
            env={"LLM_PROVIDER": "gemini", "LLM_API_KEY": "   "},
            models_path=models_path,
            rules_path=DEFAULT_RULES_TOML,
        )

    cfg = load_config(env={}, models_path=DEFAULT_MODELS_TOML, rules_path=DEFAULT_RULES_TOML)
    with pytest.raises(ConfigError, match="ETHERSCAN_API_KEY"):
        cfg.data_sources.require_etherscan_api_key()
    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        cfg.llm.require_api_key()


def test_rejects_unknown_provider_and_missing_catalog_entry(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="LLM_PROVIDER"):
        load_config(
            env={"LLM_PROVIDER": "unknown"},
            models_path=DEFAULT_MODELS_TOML,
            rules_path=DEFAULT_RULES_TOML,
        )

    partial = tmp_path / "partial.toml"
    partial.write_text(
        """
[providers.gemini]
model = "gemini-verified-test"
verified_on = "2026-11-22"
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
""".strip()
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="openai"):
        load_config(
            env={"LLM_PROVIDER": "openai", "LLM_API_KEY": "dummy-token"},
            models_path=partial,
            rules_path=DEFAULT_RULES_TOML,
        )


@pytest.mark.parametrize(
    "bad_env",
    [
        {"ETHERSCAN_RPS": "0"},
        {"ETHERSCAN_RPS": "not-a-number"},
        {"BLOCKSTREAM_RPS": "-1"},
        {"HTTP_TIMEOUT_S": "0"},
        {"HTTP_MAX_RETRIES": "-1"},
        {"HTTP_MAX_RETRIES": "abc"},
        {"LOG_LEVEL": "VERBOSE"},
        {"LLM_DEBUG_DUMP": "maybe"},
    ],
)
def test_rejects_invalid_env_values(bad_env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_config(
            env=bad_env,
            models_path=DEFAULT_MODELS_TOML,
            rules_path=DEFAULT_RULES_TOML,
        )


def test_rejects_missing_or_malformed_toml_files(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_models_catalog(tmp_path / "missing.toml")
    with pytest.raises(ConfigError, match="not found"):
        load_rule_config(tmp_path / "missing_rules.toml")

    broken = tmp_path / "broken.toml"
    broken.write_text("not = [valid toml", encoding="utf-8")
    with pytest.raises(ConfigError, match="TOML"):
        load_models_catalog(broken)
    with pytest.raises(ConfigError, match="TOML"):
        load_rule_config(broken)

    extra_field = tmp_path / "extra.toml"
    extra_field.write_text(
        """
[providers.gemini]
model = "gemini-verified-test"
verified_on = "2026-11-22"
max_input_items = 50
max_output_tokens = 2000
timeout_s = 60
unexpected = true
""".strip()
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_models_catalog(extra_field)


def test_loads_iai_provider_config_and_fallback_key() -> None:
    cfg = load_config(
        env={
            "LLM_PROVIDER": "iai",
            "LLM_API_KEY": "other-provider-val",
            "IAI_API_KEY": "dummy-iai-val",
        },
        models_path=DEFAULT_MODELS_TOML,
        rules_path=DEFAULT_RULES_TOML,
    )
    assert cfg.llm.provider == "iai"
    assert cfg.llm.model == "Furen-std"
    assert cfg.llm.allowed_models == ("Furen-std", "Furen-omni", "Furen-max")
    assert cfg.llm.base_url == "https://www.iai.nkust.edu.tw/aihub/v1"
    assert cfg.llm.embedding_model == "Embedding"
    assert cfg.llm.reranker_model == "Furen-reranker"
    assert cfg.llm.use_response_format is False
    assert cfg.llm.disable_thinking is True
    assert cfg.llm.require_api_key() == "dummy-iai-val"

    # Verified allowlisted model override (e.g. Furen-max) is permitted; unverified IDs still fail.
    max_cfg = load_config(
        env={
            "LLM_PROVIDER": "iai",
            "LLM_MODEL": "Furen-max",
            "LLM_API_KEY": "session-iai-val",
        },
        models_path=DEFAULT_MODELS_TOML,
        rules_path=DEFAULT_RULES_TOML,
    )
    assert max_cfg.llm.model == "Furen-max"
    assert max_cfg.llm.require_api_key() == "session-iai-val"

    with pytest.raises(ConfigError, match="LLM_MODEL"):
        load_config(
            env={
                "LLM_PROVIDER": "iai",
                "LLM_MODEL": "unverified-model",
                "LLM_API_KEY": "session-iai-val",
            },
            models_path=DEFAULT_MODELS_TOML,
            rules_path=DEFAULT_RULES_TOML,
        )

    # Missing both LLM_API_KEY and IAI_API_KEY fails clearly at startup.
    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        load_config(
            env={"LLM_PROVIDER": "iai"},
            models_path=DEFAULT_MODELS_TOML,
            rules_path=DEFAULT_RULES_TOML,
        )
