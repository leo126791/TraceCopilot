"""Deterministic suspicious-pattern detection rules."""

from tracecopilot.detect.base import Detector
from tracecopilot.detect.baseline_taint import (
    AssetBaselineMetric,
    BaselineSpikeTaintDetector,
    BehavioralRadarSummary,
    UpstreamTaintMatch,
    build_behavioral_radar_summary,
    compute_asset_baselines,
    trace_upstream_taint,
)
from tracecopilot.detect.engine import DEFAULT_DETECTORS, build_default_detectors, run_detectors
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
from tracecopilot.detect.fresh_wallet import (
    STABLECOIN_SYMBOLS,
    FreshWalletThroughputDetector,
    resolve_target_first_seen_utc,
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
    "STABLECOIN_SYMBOLS",
    "AssetBaselineMetric",
    "BaselineSpikeTaintDetector",
    "BehavioralRadarSummary",
    "BtcHeuristicCluster",
    "Detector",
    "DustPoisonAlert",
    "FlowShareItem",
    "ForensicsAnalysis",
    "ForensicsThresholds",
    "FreshWalletThroughputDetector",
    "PassThroughDetector",
    "PeelChainDetector",
    "RapidAggregationDetector",
    "SmurfingDetector",
    "SuspectedCoinJoinTx",
    "UpstreamTaintMatch",
    "WatchlistEntry",
    "WatchlistHit",
    "analyze_flow_exposure_and_clusters",
    "build_behavioral_radar_summary",
    "build_default_detectors",
    "compute_asset_baselines",
    "detect_poisoning_and_dust",
    "load_forensics_thresholds",
    "load_ofac_watchlist",
    "make_tx_filter_key",
    "match_sanctions_watchlist",
    "normalize_watchlist_key",
    "resolve_target_first_seen_utc",
    "run_detectors",
    "run_forensics_analysis",
    "trace_upstream_taint",
]
