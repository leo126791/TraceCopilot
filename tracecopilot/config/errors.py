"""Configuration-specific exceptions."""

from __future__ import annotations


class ConfigError(ValueError):
    """Raised when environment variables or TOML configuration files are invalid."""
