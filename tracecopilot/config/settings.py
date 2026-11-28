"""Application configuration models and loaders (env + config/*.toml).

This module sits at the bottom architecture layer alongside ``domain`` and must
never import from ``tracecopilot.domain`` or any network / LLM SDK package.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Literal, cast

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from tracecopilot.config.errors import ConfigError

LLMProviderName = Literal["none", "gemini", "openai", "iai"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

_VALID_PROVIDERS: frozenset[str] = frozenset({"none", "gemini", "openai", "iai"})
_VALID_LOG_LEVELS: frozenset[str] = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_TRUE_VALUES: frozenset[str] = frozenset({"1", "true", "yes"})
_FALSE_VALUES: frozenset[str] = frozenset({"0", "false", "no", ""})

DEFAULT_MODELS_PATH = Path("config/models.toml")
DEFAULT_RULES_PATH = Path("config/rules.toml")
DEFAULT_EVM_CHAINS_PATH = Path("config/evm_chains.toml")


class EvmChainSpec(BaseModel):
    """Single EVM network specification from ``config/evm_chains.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chain_id: int = Field(gt=0)
    key: str
    display_name: str
    native_symbol: str = "ETH"
    native_decimals: int = Field(default=18, ge=0)
    free_tier: bool = True


class EvmChainsCatalog(BaseModel):
    """Parsed contents of ``config/evm_chains.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chains: tuple[EvmChainSpec, ...] = ()


class ProviderModelConfig(BaseModel):
    """Single LLM provider entry from ``config/models.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    model: str
    allowed_models: tuple[str, ...] = ()
    verified_on: str
    base_url: str | None = None
    embedding_model: str | None = None
    reranker_model: str | None = None
    use_response_format: bool = True
    disable_thinking: bool = False
    max_input_items: int = Field(gt=0)
    max_output_tokens: int = Field(gt=0)
    timeout_s: float = Field(gt=0)


class ModelsCatalog(BaseModel):
    """Parsed contents of ``config/models.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    providers: dict[str, ProviderModelConfig] = Field(default_factory=dict)


class RuleEntry(BaseModel):
    """Configuration for one deterministic detection rule in ``config/rules.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    provisional: bool = True
    score_weight: int = Field(default=0, ge=0)
    params: dict[str, str | int | bool] = Field(default_factory=dict)


class RuleConfig(BaseModel):
    """Parsed contents of ``config/rules.toml``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: dict[str, RuleEntry] = Field(default_factory=dict)


class DataSourceConfig(BaseModel):
    """Blockchain data-source endpoints, rate limits, and retry budgets."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    etherscan_api_key: SecretStr | None = None
    etherscan_base_url: str = "https://api.etherscan.io/v2/api"
    etherscan_chain_id: int = Field(default=1, gt=0)
    etherscan_rps: float = Field(default=3.0, gt=0)
    blockstream_base_url: str = "https://blockstream.info/api"
    blockstream_rps: float = Field(default=2.0, gt=0)
    http_timeout_s: float = Field(default=15.0, gt=0)
    http_max_retries: int = Field(default=3, ge=0)

    def require_etherscan_api_key(self) -> str:
        """Return the Etherscan API key or fail clearly without leaking secrets."""
        if self.etherscan_api_key is None:
            msg = "ETHERSCAN_API_KEY is required for Ethereum ingestion."
            raise ConfigError(msg)
        return self.etherscan_api_key.get_secret_value()


class LLMConfig(BaseModel):
    """Validated runtime LLM settings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: LLMProviderName = "none"
    model: str | None = None
    allowed_models: tuple[str, ...] = ()
    verified_on: date | None = None
    api_key: SecretStr | None = None
    base_url: str | None = None
    embedding_model: str | None = None
    reranker_model: str | None = None
    use_response_format: bool = True
    disable_thinking: bool = False
    max_input_items: int = Field(default=50, gt=0)
    max_output_tokens: int = Field(default=2000, gt=0)
    timeout_s: float = Field(default=60.0, gt=0)
    debug_dump: bool = False

    def require_api_key(self) -> str:
        """Return the active LLM API key or fail clearly without leaking secrets."""
        if self.api_key is None:
            msg = "LLM_API_KEY is required when an LLM provider is active."
            raise ConfigError(msg)
        return self.api_key.get_secret_value()


class AppConfig(BaseModel):
    """Top-level immutable application configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    data_sources: DataSourceConfig
    llm: LLMConfig
    rules: RuleConfig
    log_level: LogLevel = "INFO"
    data_dir: Path = Path("data")


def _load_toml_file(path: Path) -> dict[str, object]:
    if not path.exists():
        msg = f"Configuration file not found: {path}"
        raise ConfigError(msg)
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        msg = f"Invalid TOML syntax in {path}: {exc}"
        raise ConfigError(msg) from exc
    return raw


def load_models_catalog(path: Path = DEFAULT_MODELS_PATH) -> ModelsCatalog:
    """Load and validate ``config/models.toml``."""
    raw = _load_toml_file(path)
    try:
        return ModelsCatalog.model_validate(raw)
    except ValidationError as exc:
        msg = f"Invalid models catalog in {path}: {exc}"
        raise ConfigError(msg) from exc


def load_rule_config(path: Path = DEFAULT_RULES_PATH) -> RuleConfig:
    """Load and validate ``config/rules.toml``."""
    raw = _load_toml_file(path)
    try:
        return RuleConfig.model_validate(raw)
    except ValidationError as exc:
        msg = f"Invalid rule config in {path}: {exc}"
        raise ConfigError(msg) from exc


def load_evm_chains_catalog(path: Path = DEFAULT_EVM_CHAINS_PATH) -> EvmChainsCatalog:
    """Load and validate ``config/evm_chains.toml``."""
    raw = _load_toml_file(path)
    try:
        return EvmChainsCatalog.model_validate(raw)
    except ValidationError as exc:
        msg = f"Invalid EVM chains catalog in {path}: {exc}"
        raise ConfigError(msg) from exc


def resolve_evm_chain_spec(
    chain_id: int,
    *,
    path: Path = DEFAULT_EVM_CHAINS_PATH,
) -> EvmChainSpec:
    """Resolve ``EvmChainSpec`` for ``chain_id`` from ``config/evm_chains.toml`` with fallback."""
    if path.is_file():
        catalog = load_evm_chains_catalog(path)
        for spec in catalog.chains:
            if spec.chain_id == chain_id:
                return spec
    if chain_id == 1:
        return EvmChainSpec(
            chain_id=1,
            key="ethereum",
            display_name="Ethereum Mainnet（以太坊主網）",
            native_symbol="ETH",
            native_decimals=18,
            free_tier=True,
        )
    return EvmChainSpec(
        chain_id=chain_id,
        key=f"evm-{chain_id}",
        display_name=f"EVM Chain (chainid={chain_id})",
        native_symbol="ETH",
        native_decimals=18,
        free_tier=False,
    )


def _resolve_env(
    env: Mapping[str, str] | None,
    env_file: Path | None,
) -> dict[str, str]:
    if env is not None:
        return dict(env)
    merged: dict[str, str] = {}
    if env_file is not None and env_file.exists():
        for key, value in dotenv_values(env_file).items():
            if value is not None:
                merged[key] = value
    merged.update(os.environ)
    return merged


def _parse_positive_float(raw: str | None, *, default: float, name: str) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw)
    except ValueError as exc:
        msg = f"{name} must be a positive number."
        raise ConfigError(msg) from exc
    if parsed <= 0:
        msg = f"{name} must be greater than 0."
        raise ConfigError(msg)
    return parsed


def _parse_positive_int(raw: str | None, *, default: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        msg = f"{name} must be a positive integer."
        raise ConfigError(msg) from exc
    if parsed <= 0:
        msg = f"{name} must be greater than 0."
        raise ConfigError(msg)
    return parsed


def _parse_non_negative_int(raw: str | None, *, default: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        msg = f"{name} must be a non-negative integer."
        raise ConfigError(msg) from exc
    if parsed < 0:
        msg = f"{name} must be >= 0."
        raise ConfigError(msg)
    return parsed


def _parse_bool(raw: str | None, *, default: bool, name: str) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    msg = f"{name} must be one of 0/1/true/false."
    raise ConfigError(msg)


def _optional_secret(raw: str | None) -> SecretStr | None:
    if raw is None:
        return None
    stripped = raw.strip()
    return SecretStr(stripped) if stripped else None


def _build_llm_config(values: Mapping[str, str], catalog: ModelsCatalog) -> LLMConfig:
    provider_raw = values.get("LLM_PROVIDER", "none").strip().lower() or "none"
    if provider_raw not in _VALID_PROVIDERS:
        msg = f"Unsupported LLM_PROVIDER={provider_raw!r}; expected one of: none, gemini, openai, iai."
        raise ConfigError(msg)
    provider = cast(LLMProviderName, provider_raw)
    debug_dump = _parse_bool(values.get("LLM_DEBUG_DUMP"), default=False, name="LLM_DEBUG_DUMP")

    if provider == "none":
        return LLMConfig(provider="none", debug_dump=debug_dump)

    entry = catalog.providers.get(provider)
    if entry is None:
        msg = f"Provider {provider!r} is missing from config/models.toml."
        raise ConfigError(msg)

    model_name = entry.model.strip()
    if not model_name or model_name.upper() == "TODO":
        msg = (
            f"Provider {provider!r} model in config/models.toml is still unverified ('TODO' or empty). "
            "A human must set a verified model ID and verified_on date before enabling this provider."
        )
        raise ConfigError(msg)

    verified_raw = entry.verified_on.strip()
    if not verified_raw:
        msg = f"Provider {provider!r} is missing verified_on in config/models.toml."
        raise ConfigError(msg)
    try:
        verified_date = date.fromisoformat(verified_raw)
    except ValueError as exc:
        msg = f"Provider {provider!r} verified_on must be YYYY-MM-DD in config/models.toml."
        raise ConfigError(msg) from exc

    allowed_set = tuple(
        dict.fromkeys([model_name, *(m.strip() for m in entry.allowed_models if m.strip())])
    )
    env_model = values.get("LLM_MODEL", "").strip()
    if env_model:
        if env_model not in allowed_set:
            msg = (
                f"LLM_MODEL={env_model!r} does not match the verified catalog model "
                f"{model_name!r} for provider {provider!r} in config/models.toml."
            )
            raise ConfigError(msg)
        model_name = env_model

    api_key = (
        _optional_secret(values.get("IAI_API_KEY")) or _optional_secret(values.get("LLM_API_KEY"))
        if provider == "iai"
        else _optional_secret(values.get("LLM_API_KEY"))
    )
    if api_key is None:
        msg = f"LLM_API_KEY must be set when LLM_PROVIDER={provider!r}."
        raise ConfigError(msg)

    base_url = values.get("LLM_BASE_URL", "").strip() or (
        entry.base_url.strip() if entry.base_url else None
    )
    embedding_model = entry.embedding_model.strip() if entry.embedding_model else None
    reranker_model = entry.reranker_model.strip() if entry.reranker_model else None

    return LLMConfig(
        provider=provider,
        model=model_name,
        allowed_models=allowed_set,
        verified_on=verified_date,
        api_key=api_key,
        base_url=base_url,
        embedding_model=embedding_model,
        reranker_model=reranker_model,
        use_response_format=entry.use_response_format,
        disable_thinking=entry.disable_thinking,
        max_input_items=entry.max_input_items,
        max_output_tokens=entry.max_output_tokens,
        timeout_s=entry.timeout_s,
        debug_dump=debug_dump,
    )


def load_config(
    *,
    env: Mapping[str, str] | None = None,
    env_file: Path | None = Path(".env"),
    models_path: Path = DEFAULT_MODELS_PATH,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> AppConfig:
    """Load, merge, and strictly validate all runtime configuration."""
    values = _resolve_env(env, env_file)
    catalog = load_models_catalog(models_path)
    rules = load_rule_config(rules_path)

    log_level_raw = values.get("LOG_LEVEL", "INFO").strip().upper() or "INFO"
    if log_level_raw not in _VALID_LOG_LEVELS:
        msg = f"Invalid LOG_LEVEL={log_level_raw!r}."
        raise ConfigError(msg)
    log_level = cast(LogLevel, log_level_raw)

    data_sources = DataSourceConfig(
        etherscan_api_key=_optional_secret(values.get("ETHERSCAN_API_KEY")),
        etherscan_base_url=(
            values.get("ETHERSCAN_BASE_URL", "").strip() or "https://api.etherscan.io/v2/api"
        ),
        etherscan_chain_id=_parse_positive_int(
            values.get("ETHERSCAN_CHAIN_ID"), default=1, name="ETHERSCAN_CHAIN_ID"
        ),
        etherscan_rps=_parse_positive_float(
            values.get("ETHERSCAN_RPS"), default=3.0, name="ETHERSCAN_RPS"
        ),
        blockstream_base_url=(
            values.get("BLOCKSTREAM_BASE_URL", "").strip() or "https://blockstream.info/api"
        ),
        blockstream_rps=_parse_positive_float(
            values.get("BLOCKSTREAM_RPS"), default=2.0, name="BLOCKSTREAM_RPS"
        ),
        http_timeout_s=_parse_positive_float(
            values.get("HTTP_TIMEOUT_S"), default=15.0, name="HTTP_TIMEOUT_S"
        ),
        http_max_retries=_parse_non_negative_int(
            values.get("HTTP_MAX_RETRIES"), default=3, name="HTTP_MAX_RETRIES"
        ),
    )

    llm_cfg = _build_llm_config(values, catalog)
    data_dir = Path(values.get("TRACECOPILOT_DATA_DIR", "").strip() or "data")

    return AppConfig(
        data_sources=data_sources,
        llm=llm_cfg,
        rules=rules,
        log_level=log_level,
        data_dir=data_dir,
    )
