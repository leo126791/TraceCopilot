"""Local AML reference & historical case semantic retrieval via Embedding + Reranker.

Strictly advisory retrieval for human review:
- Uses only the configured OpenAI-compatible SDK (lazy-imported inside ``tracecopilot.llm``).
- Never alters deterministic rule findings, risk scores, or grounding verification.
- Never introduces external vector databases (pure Python cosine similarity + rerank).
"""

from __future__ import annotations

import math
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from tenacity import Retrying, retry_if_exception, stop_after_attempt, wait_exponential, wait_none

from tracecopilot.domain import (
    BtcTransaction,
    CaseBundle,
    Chain,
    EvmTransfer,
    Finding,
    PipelineResult,
)
from tracecopilot.llm.client import LLMUnavailable
from tracecopilot.llm.providers.base import is_transient_error
from tracecopilot.llm.sanitize import sanitize_token_text

DEFAULT_AML_REFERENCES_PATH = Path("config/aml_references.toml")
_MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class ReferenceDoc:
    """Single searchable AML guidance entry or local historical case summary."""

    doc_id: str
    kind: Literal["aml_reference", "saved_case"]
    title: str
    source: str
    summary: str
    provisional: bool = True
    case_id: str | None = None
    target_address: str | None = None


@dataclass(frozen=True)
class RetrievedMatch:
    """Ranked semantic match returned to the UI for human reference."""

    doc: ReferenceDoc
    embedding_score: float
    rerank_score: float | None = None


@dataclass(frozen=True)
class RetrievalSummary:
    """Complete read-only retrieval output with transparent model metadata and warnings."""

    query_text: str
    aml_matches: tuple[RetrievedMatch, ...]
    case_matches: tuple[RetrievedMatch, ...]
    embedding_model: str
    reranker_model: str | None
    used_reranker: bool
    warnings: tuple[str, ...] = ()


class SemanticClient(Protocol):
    """Protocol for Embedding + optional Reranker providers."""

    @property
    def embedding_model(self) -> str: ...

    @property
    def reranker_model(self) -> str | None: ...

    def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]: ...

    def rerank(
        self,
        *,
        query: str,
        documents: list[str],
        top_n: int,
        timeout_s: float,
    ) -> list[tuple[int, float]]: ...


class OpenAISemanticClient:
    """OpenAI-compatible Embedding + ``/rerank`` client (e.g. NKUST IAI AI Hub)."""

    def __init__(
        self,
        *,
        api_key: str,
        embedding_model: str,
        reranker_model: str | None = None,
        base_url: str | None = None,
        sdk_client: Any = None,
        retry_wait_s: float = 0.5,
    ) -> None:
        self._api_key = api_key
        self._embedding_model = embedding_model
        self._reranker_model = reranker_model
        self._base_url = base_url
        self._sdk_client = sdk_client
        self._retry_wait_s = retry_wait_s

    @property
    def embedding_model(self) -> str:
        return self._embedding_model

    @property
    def reranker_model(self) -> str | None:
        return self._reranker_model

    def _get_client(self) -> Any:
        if self._sdk_client is not None:
            return self._sdk_client
        import openai

        kwargs: dict[str, Any] = {"api_key": self._api_key, "max_retries": 0}
        if self._base_url:
            kwargs["base_url"] = self._base_url
        return openai.OpenAI(**kwargs)

    def _retrying(self) -> Retrying:
        wait_strategy = (
            wait_none()
            if self._retry_wait_s <= 0
            else wait_exponential(
                multiplier=self._retry_wait_s,
                min=self._retry_wait_s,
                max=self._retry_wait_s * 8,
            )
        )
        return Retrying(
            stop=stop_after_attempt(_MAX_ATTEMPTS),
            retry=retry_if_exception(is_transient_error),
            wait=wait_strategy,
            reraise=True,
        )

    def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]:
        """Batch-embed ``texts`` via ``POST /v1/embeddings``."""
        if not texts:
            return []

        def _call() -> list[list[float]]:
            client = self._get_client()
            resp = client.embeddings.create(
                model=self._embedding_model,
                input=texts,
                encoding_format="float",
                timeout=timeout_s,
            )
            data = getattr(resp, "data", None) or []
            indexed: list[tuple[int, list[float]]] = []
            for pos, item in enumerate(data):
                idx = getattr(item, "index", pos)
                vec = list(getattr(item, "embedding", []))
                indexed.append((int(idx), [float(v) for v in vec]))
            indexed.sort(key=lambda pair: pair[0])
            vectors = [vec for _idx, vec in indexed]
            if len(vectors) != len(texts):
                msg = f"Embedding count mismatch: expected {len(texts)}, got {len(vectors)}."
                raise ValueError(msg)
            return vectors

        try:
            return self._retrying()(_call)
        except Exception as exc:
            msg = f"Embedding endpoint unavailable ({type(exc).__name__})."
            raise LLMUnavailable(msg) from exc

    def rerank(
        self,
        *,
        query: str,
        documents: list[str],
        top_n: int,
        timeout_s: float,
    ) -> list[tuple[int, float]]:
        """Rerank ``documents`` against ``query`` via ``POST /v1/rerank``."""
        if not self._reranker_model or not documents or top_n <= 0:
            return []

        def _call() -> list[tuple[int, float]]:
            client = self._get_client()
            raw = client.post(
                "/rerank",
                cast_to=object,
                body={
                    "model": self._reranker_model,
                    "query": query,
                    "documents": documents,
                    "top_n": min(top_n, len(documents)),
                },
                options={"timeout": timeout_s},
            )
            results = raw.get("results", []) if isinstance(raw, dict) else []
            scored: list[tuple[int, float]] = []
            for entry in results:
                if not isinstance(entry, dict):
                    continue
                idx = entry.get("index")
                score = entry.get("relevance_score")
                if (
                    isinstance(idx, int)
                    and isinstance(score, (int, float))
                    and 0 <= idx < len(documents)
                ):
                    scored.append((idx, float(score)))
            scored.sort(key=lambda pair: pair[1], reverse=True)
            return scored[:top_n]

        try:
            return self._retrying()(_call)
        except Exception as exc:
            msg = f"Reranker endpoint unavailable ({type(exc).__name__})."
            raise LLMUnavailable(msg) from exc


class FakeSemanticClient:
    """Deterministic offline ``SemanticClient`` double for unit tests (zero network)."""

    def __init__(
        self,
        *,
        embedding_model: str = "fake-embedding",
        reranker_model: str | None = "fake-reranker",
        fail_embed: bool = False,
        fail_rerank: bool = False,
    ) -> None:
        self._embedding_model = embedding_model
        self._reranker_model = reranker_model
        self._fail_embed = fail_embed
        self._fail_rerank = fail_rerank
        self.embed_calls: list[list[str]] = []
        self.rerank_calls: list[tuple[str, list[str], int]] = []

    @property
    def embedding_model(self) -> str:
        return self._embedding_model

    @property
    def reranker_model(self) -> str | None:
        return self._reranker_model

    @staticmethod
    def _bag_vector(text: str) -> list[float]:
        keywords = (
            "smurfing",
            "拆分",
            "rapid_aggregation",
            "歸集",
            "pass_through",
            "快進快出",
            "peel_chain",
            "剝離鏈",
            "fresh_wallet_throughput",
            "新錢包",
            "baseline_spike_taint",
            "baseline_spike",
            "基準線",
            "混幣",
            "usdt",
            "usdc",
            "bitcoin",
            "ethereum",
            "str",
        )
        lowered = text.lower()
        return [float(lowered.count(kw)) + 0.001 for kw in keywords]

    def embed_texts(self, texts: list[str], *, timeout_s: float) -> list[list[float]]:
        _ = timeout_s
        self.embed_calls.append(list(texts))
        if self._fail_embed:
            raise LLMUnavailable("Fake embedding unavailable")
        return [self._bag_vector(t) for t in texts]

    def rerank(
        self,
        *,
        query: str,
        documents: list[str],
        top_n: int,
        timeout_s: float,
    ) -> list[tuple[int, float]]:
        _ = timeout_s
        self.rerank_calls.append((query, list(documents), top_n))
        if self._fail_rerank:
            raise LLMUnavailable("Fake reranker unavailable")
        q_vec = self._bag_vector(query)
        scored = [
            (idx, cosine_similarity(q_vec, self._bag_vector(doc)))
            for idx, doc in enumerate(documents)
        ]
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored[:top_n]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute bounded cosine similarity ``[-1.0, 1.0]`` using pure Python stdlib."""
    if not vec_a or len(vec_a) != len(vec_b):
        return 0.0
    if not (all(math.isfinite(x) for x in vec_a) and all(math.isfinite(x) for x in vec_b)):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


def load_aml_reference_docs(path: Path = DEFAULT_AML_REFERENCES_PATH) -> list[ReferenceDoc]:
    """Load human-maintained AML reference guidance entries from TOML."""
    if not path.is_file():
        return []
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    entries = raw.get("references", [])
    docs: list[ReferenceDoc] = []
    if not isinstance(entries, list):
        return docs
    for item in entries:
        if not isinstance(item, dict):
            continue
        doc_id = str(item.get("id", "")).strip()
        title = str(item.get("title", "")).strip()
        summary = str(item.get("summary", "")).strip()
        source = str(item.get("source", "本機參考指引（PROVISIONAL）")).strip()
        provisional = bool(item.get("provisional", True))
        if doc_id and title and summary:
            docs.append(
                ReferenceDoc(
                    doc_id=doc_id,
                    kind="aml_reference",
                    title=title,
                    source=source,
                    summary=summary,
                    provisional=provisional,
                )
            )
    return docs


def _sanitized_asset_symbols(bundle: CaseBundle) -> list[str]:
    symbols: list[str] = []
    for tx in bundle.transactions:
        if isinstance(tx, EvmTransfer):
            sym = sanitize_token_text(tx.asset_symbol)
            if sym not in symbols:
                symbols.append(sym)
        elif isinstance(tx, BtcTransaction) and "BTC" not in symbols:
            symbols.append("BTC")
    return symbols[:8]


def build_case_query_text(bundle: CaseBundle, findings: list[Finding]) -> str:
    """Build a sanitized, deterministic behavioral description for semantic retrieval."""
    chain_zh = "Ethereum 帳戶鏈" if bundle.chain == Chain.ETHEREUM else "Bitcoin UTXO 鏈"
    symbols = _sanitized_asset_symbols(bundle)
    sym_text = "、".join(symbols) if symbols else "無"
    if findings:
        pat_parts: list[str] = []
        for f in findings:
            params_str = "，".join(f"{k}={v}" for k, v in sorted(f.params.items()))
            pat_parts.append(f"{f.pattern}（{params_str}）" if params_str else f.pattern)
        patterns_text = "；".join(pat_parts)
    else:
        patterns_text = "目前確定性規則未觸發異常態樣（需確認 STR 初審涵蓋範圍與一般查核檢視）"
    return (
        f"區塊鏈別：{chain_zh}；納入交易筆數：{len(bundle.transactions)} 筆；"
        f"涉及資產：{sym_text}；觸發疑似態樣：{patterns_text}。"
    )


def summarize_saved_case_doc(result: PipelineResult) -> ReferenceDoc | None:
    """Convert a locally saved ``PipelineResult`` into a sanitized searchable case document."""
    bundle = result.bundle
    if bundle is None:
        return None
    patterns = sorted({f.pattern for f in result.findings})
    pat_label = "、".join(patterns) if patterns else "未觸發異常態樣"
    summary = (
        f"{build_case_query_text(bundle, result.findings)}"
        f"規則風險分數：{result.risk_score or 0}/100。"
    )
    return ReferenceDoc(
        doc_id=f"case:{bundle.case_id}",
        kind="saved_case",
        title=f"本機歷史案件 {bundle.case_id}（{pat_label}）",
        source=f"本機保存案件（data/cases/{bundle.case_id}.json）",
        summary=summary,
        provisional=False,
        case_id=bundle.case_id,
        target_address=bundle.target_address,
    )


def _rank_group(
    *,
    client: SemanticClient,
    query_text: str,
    query_vec: list[float],
    docs: list[ReferenceDoc],
    doc_vecs: list[list[float]],
    candidate_k: int,
    top_n: int,
    timeout_s: float,
    warnings: list[str],
) -> tuple[tuple[RetrievedMatch, ...], bool]:
    if not docs or len(doc_vecs) < len(docs):
        return (), False
    scored_emb = [(idx, cosine_similarity(query_vec, doc_vecs[idx])) for idx in range(len(docs))]
    scored_emb.sort(key=lambda pair: pair[1], reverse=True)
    shortlist = scored_emb[: max(candidate_k, max(0, top_n))]

    used_reranker = False
    if client.reranker_model and top_n > 0:
        candidate_texts = [f"{docs[idx].title}：{docs[idx].summary}" for idx, _s in shortlist]
        try:
            reranked = client.rerank(
                query=query_text,
                documents=candidate_texts,
                top_n=top_n,
                timeout_s=timeout_s,
            )
            valid_reranked = [
                (local_idx, r_score)
                for local_idx, r_score in reranked
                if isinstance(local_idx, int) and 0 <= local_idx < len(shortlist)
            ]
            if valid_reranked:
                used_reranker = True
                matches: list[RetrievedMatch] = []
                for local_idx, r_score in valid_reranked[:top_n]:
                    orig_idx, emb_score = shortlist[local_idx]
                    matches.append(
                        RetrievedMatch(
                            doc=docs[orig_idx],
                            embedding_score=emb_score,
                            rerank_score=r_score,
                        )
                    )
                return tuple(matches), used_reranker
        except Exception as exc:
            warnings.append(
                f"Reranker 暫時不可用，已自動降級為純向量餘弦排序（{type(exc).__name__}: {exc}）。"
            )

    fallback = [
        RetrievedMatch(doc=docs[idx], embedding_score=emb_score, rerank_score=None)
        for idx, emb_score in shortlist[: max(0, top_n)]
    ]
    return tuple(fallback), used_reranker


def retrieve_similar_context(
    *,
    client: SemanticClient,
    bundle: CaseBundle,
    findings: list[Finding],
    aml_docs: list[ReferenceDoc],
    saved_case_docs: list[ReferenceDoc],
    top_aml: int = 3,
    top_cases: int = 3,
    candidate_k: int = 6,
    timeout_s: float = 30.0,
) -> RetrievalSummary:
    """Embed query + local references/cases in one batch, then rerank top candidates."""
    query_text = build_case_query_text(bundle, findings)
    filtered_cases = [d for d in saved_case_docs if d.case_id != bundle.case_id]
    all_docs = [*aml_docs, *filtered_cases]
    if not all_docs:
        return RetrievalSummary(
            query_text=query_text,
            aml_matches=(),
            case_matches=(),
            embedding_model=client.embedding_model,
            reranker_model=client.reranker_model,
            used_reranker=False,
            warnings=("本機尚無可檢索之 AML 參考指引或歷史案件。",),
        )

    doc_texts = [f"{d.title}：{d.summary}" for d in all_docs]
    expected_count = 1 + len(doc_texts)
    try:
        vectors = client.embed_texts([query_text, *doc_texts], timeout_s=timeout_s)
    except LLMUnavailable:
        raise
    except Exception as exc:
        msg = f"Embedding endpoint failed or timed out ({type(exc).__name__}: {exc})."
        raise LLMUnavailable(msg) from exc

    if len(vectors) != expected_count or any(not v for v in vectors):
        msg = (
            f"Invalid embedding response: expected {expected_count} non-empty vectors, "
            f"got {len(vectors)}."
        )
        raise LLMUnavailable(msg)

    query_vec = vectors[0]
    aml_count = len(aml_docs)
    aml_vecs = vectors[1 : 1 + aml_count]
    case_vecs = vectors[1 + aml_count :]

    warnings: list[str] = []
    aml_matches, used_r1 = _rank_group(
        client=client,
        query_text=query_text,
        query_vec=query_vec,
        docs=aml_docs,
        doc_vecs=aml_vecs,
        candidate_k=candidate_k,
        top_n=top_aml,
        timeout_s=timeout_s,
        warnings=warnings,
    )
    case_matches, used_r2 = _rank_group(
        client=client,
        query_text=query_text,
        query_vec=query_vec,
        docs=filtered_cases,
        doc_vecs=case_vecs,
        candidate_k=candidate_k,
        top_n=top_cases,
        timeout_s=timeout_s,
        warnings=warnings,
    )
    return RetrievalSummary(
        query_text=query_text,
        aml_matches=aml_matches,
        case_matches=case_matches,
        embedding_model=client.embedding_model,
        reranker_model=client.reranker_model,
        used_reranker=used_r1 or used_r2,
        warnings=tuple(warnings),
    )
