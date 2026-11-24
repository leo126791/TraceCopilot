"""Deterministic suspicious-pattern detection rules."""

from tracecopilot.detect.base import Detector
from tracecopilot.detect.engine import DEFAULT_DETECTORS, run_detectors
from tracecopilot.detect.forensics import (
    BTC_COSPEND_METHOD,
    DEFAULT_FORENSICS_TOML,
    DEFAULT_OFAC_TOML,
    PROPORTIONAL_BTC_METHOD,
    PROPORTIONAL_EVM_METHOD,
    BtcHeuristicCluster,
    DustPoisonAlert,
    FlowShareItem,
    ForensicsAnalysis,
    ForensicsThresholds,
    SuspectedCoinJoinTx,
    WatchlistEntry,
    WatchlistHit,
    analyze_flow_exposure_and_clusters,
    detect_poisoning_and_dust,
    load_forensics_thresholds,
    load_ofac_watchlist,
    make_tx_filter_key,
    match_sanctions_watchlist,
    normalize_watchlist_key,
    run_forensics_analysis,
)
from tracecopilot.detect.pass_through import PassThroughDetector
from tracecopilot.detect.peel_chain import PeelChainDetector
from tracecopilot.detect.rapid_aggregation import RapidAggregationDetector
from tracecopilot.detect.smurfing import SmurfingDetector

__all__ = [
    "BTC_COSPEND_METHOD",
    "DEFAULT_DETECTORS",
    "DEFAULT_FORENSICS_TOML",
    "DEFAULT_OFAC_TOML",
    "PROPORTIONAL_BTC_METHOD",
    "PROPORTIONAL_EVM_METHOD",
    "BtcHeuristicCluster",
    "Detector",
    "DustPoisonAlert",
    "FlowShareItem",
    "ForensicsAnalysis",
    "ForensicsThresholds",
    "PassThroughDetector",
    "PeelChainDetector",
    "RapidAggregationDetector",
    "SmurfingDetector",
    "SuspectedCoinJoinTx",
    "WatchlistEntry",
    "WatchlistHit",
    "analyze_flow_exposure_and_clusters",
    "detect_poisoning_and_dust",
    "load_forensics_thresholds",
    "load_ofac_watchlist",
    "make_tx_filter_key",
    "match_sanctions_watchlist",
    "normalize_watchlist_key",
    "run_detectors",
    "run_forensics_analysis",
]
