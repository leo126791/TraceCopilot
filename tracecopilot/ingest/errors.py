"""Ingestion-specific error hierarchy."""

from __future__ import annotations


class IngestError(Exception):
    """Base error for blockchain data ingestion failures."""


class InvalidAddressError(IngestError, ValueError):
    """Raised when an input blockchain address fails format or checksum validation."""


class RateLimitError(IngestError):
    """Raised when an upstream API rate limit persists after bounded retries."""


class QuotaExhaustedError(IngestError):
    """Raised when an upstream API reports daily/tier quota exhaustion."""


class UpstreamAPIError(IngestError):
    """Raised when an upstream API fails with an unexpected HTTP or payload error."""
