"""End-to-end investigation pipeline orchestration and graceful degradation."""

from tracecopilot.detect import (
    AssetBaselineMetric,
    BehavioralRadarSummary,
    BtcHeuristicCluster,
    DustPoisonAlert,
    FlowShareItem,
    ForensicsAnalysis,
    SuspectedCoinJoinTx,
    UpstreamTaintMatch,
    WatchlistEntry,
    WatchlistHit,
    load_ofac_watchlist,
    make_tx_filter_key,
    normalize_watchlist_key,
)
from tracecopilot.llm import RetrievalSummary, RetrievedMatch
from tracecopilot.pipeline.evidence_pack import (
    ArtifactDigest,
    EvidencePackage,
    build_evidence_package,
)
from tracecopilot.pipeline.qa import (
    PRESET_QA_QUESTIONS,
    CaseQAResponse,
    answer_case_question,
    build_precomputed_case_stats,
)
from tracecopilot.pipeline.retrieval import retrieve_case_references
from tracecopilot.pipeline.runner import run_investigation
from tracecopilot.pipeline.storage import list_saved_cases, load_case_result, save_case_result
from tracecopilot.pipeline.tags import (
    TAG_CATEGORIES,
    AddressTag,
    delete_address_tag,
    load_address_tags,
    normalize_tag_key,
    upsert_address_tag,
)
from tracecopilot.pipeline.watchlist import (
    add_custom_watchlist_addresses,
    analyze_behavioral_radar,
    analyze_case_forensics,
    delete_custom_watchlist_address,
    load_custom_watchlist,
)

__all__ = [
    "PRESET_QA_QUESTIONS",
    "TAG_CATEGORIES",
    "AddressTag",
    "ArtifactDigest",
    "AssetBaselineMetric",
    "BehavioralRadarSummary",
    "BtcHeuristicCluster",
    "CaseQAResponse",
    "DustPoisonAlert",
    "EvidencePackage",
    "FlowShareItem",
    "ForensicsAnalysis",
    "RetrievalSummary",
    "RetrievedMatch",
    "SuspectedCoinJoinTx",
    "UpstreamTaintMatch",
    "WatchlistEntry",
    "WatchlistHit",
    "add_custom_watchlist_addresses",
    "analyze_behavioral_radar",
    "analyze_case_forensics",
    "answer_case_question",
    "build_evidence_package",
    "build_precomputed_case_stats",
    "delete_address_tag",
    "delete_custom_watchlist_address",
    "list_saved_cases",
    "load_address_tags",
    "load_case_result",
    "load_custom_watchlist",
    "load_ofac_watchlist",
    "make_tx_filter_key",
    "normalize_tag_key",
    "normalize_watchlist_key",
    "retrieve_case_references",
    "run_investigation",
    "save_case_result",
    "upsert_address_tag",
]
