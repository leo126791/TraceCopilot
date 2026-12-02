"""Standardized digital evidence package builder (CSV + SHA-256 manifest + ZIP).

Produces reproducible, Excel-safe (UTF-8 with BOM + CSV formula-injection guard)
evidence tables and cryptographic SHA-256 integrity manifests for human compliance review.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from tracecopilot.detect import ForensicsAnalysis, make_tx_filter_key, normalize_watchlist_key
from tracecopilot.domain import BtcTransaction, CaseBundle, EvmTransfer, PipelineResult
from tracecopilot.llm import sanitize_token_text
from tracecopilot.pipeline.tags import AddressTag, normalize_tag_key

_TAIPEI_TZ = ZoneInfo("Asia/Taipei")
_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CSV_FORMULA_LEAD_CHARS = ("=", "+", "-", "@")
_NEWLINE_RE = re.compile(r"[\r\n]+")
_DISCLAIMER = "內部輔助文書，非正式申報，須經專責人員複核"


@dataclass(frozen=True)
class ArtifactDigest:
    """Cryptographic SHA-256 digest of one exported evidence file."""

    filename: str
    sha256: str
    size_bytes: int
    description: str


@dataclass(frozen=True)
class EvidencePackage:
    """In-memory digital evidence package ready for UI download."""

    case_id: str
    transactions_csv_name: str
    transactions_csv_bytes: bytes
    alerts_csv_name: str
    alerts_csv_bytes: bytes
    manifest_txt_name: str
    manifest_txt: str
    manifest_txt_bytes: bytes
    zip_name: str
    zip_bytes: bytes
    digests: tuple[ArtifactDigest, ...]


def _csv_safe(raw: str) -> str:
    """Strip embedded newlines and prevent spreadsheet formula execution in Excel/Calc."""
    starts_dangerous = raw.startswith(_CSV_DANGEROUS_PREFIXES) or raw.lstrip(" \t\r\n").startswith(
        _CSV_FORMULA_LEAD_CHARS
    )
    cleaned = _NEWLINE_RE.sub(" ", raw)
    if starts_dangerous or cleaned.startswith(_CSV_DANGEROUS_PREFIXES):
        return f"'{cleaned}"
    return cleaned


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _format_taipei(dt: datetime | None) -> str:
    if dt is None:
        return "未確認（無區塊時間）"
    return dt.astimezone(_TAIPEI_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def _tag_label_for(addr: str | None, user_tags: Mapping[str, AddressTag] | None) -> str:
    if not addr or not user_tags:
        return ""
    found = user_tags.get(normalize_tag_key(addr))
    return f"[{found.category}] {found.label}" if found is not None else ""


def _build_transactions_csv(
    bundle: CaseBundle,
    forensics: ForensicsAnalysis,
    user_tags: Mapping[str, AddressTag] | None,
) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(
        [
            "CaseID",
            "Chain",
            "TargetAddress",
            "TxHash",
            "LogIndex",
            "Confirmed",
            "TimeUTC",
            "TimeTaipei_UTC8",
            "Direction",
            "From_Or_Inputs",
            "To_Or_Outputs",
            "AssetSymbol",
            "Amount",
            "AmountRaw_Or_Sat",
            "NoiseOrPoisonFlag",
            "AnalystLocalTag",
            "SourceAPI",
            "RawRef",
        ]
    )

    target_norm = normalize_watchlist_key(bundle.target_address)
    for tx in bundle.transactions:
        tx_key = make_tx_filter_key(tx)
        noise_flag = "疑似零元／粉塵／投毒雜訊" if tx_key in forensics.noisy_tx_keys else ""
        if isinstance(tx, EvmTransfer):
            f_norm = normalize_watchlist_key(tx.from_addr)
            t_norm = normalize_watchlist_key(tx.to_addr) if tx.to_addr is not None else ""
            peer: str | None
            if t_norm == target_norm and f_norm != target_norm:
                direction = "inbound"
                peer = tx.from_addr
            elif f_norm == target_norm and t_norm != target_norm:
                direction = "outbound"
                peer = tx.to_addr
            elif f_norm == target_norm and t_norm == target_norm:
                direction = "self"
                peer = tx.from_addr
            else:
                direction = "other_hop"
                peer = tx.to_addr or tx.from_addr

            safe_sym = sanitize_token_text(tx.asset_symbol)
            csv_chain = (
                bundle.chain.value
                if (bundle.evm_chain_id or 1) == 1
                else f"evm:{bundle.evm_chain_id}"
            )
            writer.writerow(
                [
                    _csv_safe(bundle.case_id),
                    csv_chain,
                    _csv_safe(bundle.target_address),
                    tx.tx_hash,
                    str(tx.log_index) if tx.log_index is not None else "",
                    "true",
                    tx.block_time.astimezone(UTC).isoformat(),
                    _format_taipei(tx.block_time),
                    direction,
                    _csv_safe(tx.from_addr),
                    _csv_safe(tx.to_addr or "<contract-creation>"),
                    _csv_safe(safe_sym),
                    str(tx.amount),
                    tx.amount_raw,
                    noise_flag,
                    _csv_safe(_tag_label_for(peer, user_tags)),
                    _csv_safe(tx.provenance.source_api),
                    _csv_safe(tx.provenance.raw_ref),
                ]
            )
        elif isinstance(tx, BtcTransaction):
            has_in = any(
                leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
                for leg in tx.inputs
            )
            has_out = any(
                leg.address is not None and normalize_watchlist_key(leg.address) == target_norm
                for leg in tx.outputs
            )
            if has_out and not has_in:
                direction = "inbound"
            elif has_in:
                direction = "outbound"
            else:
                direction = "other_hop"

            in_summary = "; ".join(
                f"{leg.address or '<non-standard-script>'}:{leg.value_sat}sat" for leg in tx.inputs
            )
            out_summary = "; ".join(
                f"{leg.address or '<non-standard-script>'}:{leg.value_sat}sat" for leg in tx.outputs
            )
            total_out_sat = sum(leg.value_sat for leg in tx.outputs)
            writer.writerow(
                [
                    _csv_safe(bundle.case_id),
                    bundle.chain.value,
                    _csv_safe(bundle.target_address),
                    tx.tx_hash,
                    "",
                    "true" if tx.confirmed else "false",
                    tx.block_time.astimezone(UTC).isoformat() if tx.block_time is not None else "",
                    _format_taipei(tx.block_time),
                    direction,
                    _csv_safe(in_summary),
                    _csv_safe(out_summary),
                    "BTC (sat)",
                    str(total_out_sat),
                    str(total_out_sat),
                    noise_flag,
                    "",
                    _csv_safe(tx.provenance.source_api),
                    _csv_safe(tx.provenance.raw_ref),
                ]
            )
    return buf.getvalue().encode("utf-8-sig")


def _build_alerts_csv(
    result: PipelineResult,
    forensics: ForensicsAnalysis,
) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(
        [
            "Category",
            "TypeOrPattern",
            "Provisional",
            "PrimaryAddress",
            "SecondaryInfo",
            "TxCount",
            "SampleTxHashes",
            "DetailSummary",
        ]
    )

    for f in result.findings:
        params_str = "; ".join(f"{k}={v}" for k, v in sorted(f.params.items()))
        writer.writerow(
            [
                "rule_finding",
                _csv_safe(f.pattern),
                "PROVISIONAL" if f.provisional else "CONFIRMED",
                _csv_safe(f.addresses[0] if f.addresses else ""),
                _csv_safe(f"score_weight={f.score_contribution}; rule_v={f.rule_version}"),
                str(len(f.tx_hashes)),
                _csv_safe(", ".join(f.tx_hashes[:10])),
                _csv_safe(params_str),
            ]
        )

    for hit in forensics.watchlist_hits:
        writer.writerow(
            [
                "watchlist_hit",
                _csv_safe(hit.entry.program),
                "OFFICIAL_PUBLIC" if hit.entry.source_kind == "official_ofac" else "LOCAL_CUSTOM",
                _csv_safe(hit.address),
                _csv_safe(f"{hit.role} | {hit.entry.published_date}"),
                str(len(hit.tx_hashes)),
                _csv_safe(", ".join(hit.tx_hashes[:10])),
                _csv_safe(hit.review_note_zh),
            ]
        )

    for alert in forensics.dust_poison_alerts:
        safe_alert_sym = (
            "BTC (sat)"
            if alert.asset_symbol == "BTC (sat)"
            else ("-" if alert.asset_symbol == "-" else sanitize_token_text(alert.asset_symbol))
        )
        secondary_val = (
            alert.mimicked_address
            if alert.mimicked_address
            else (
                alert.amount_display
                if alert.asset_symbol in {"BTC (sat)", "-"}
                else f"{alert.amount_display.split(' ')[0]} {safe_alert_sym}"
            )
        )
        writer.writerow(
            [
                "dust_or_poison",
                alert.alert_type,
                "PROVISIONAL" if alert.provisional else "CONFIRMED",
                _csv_safe(alert.suspect_address),
                _csv_safe(secondary_val),
                str(len(alert.tx_hashes)),
                _csv_safe(", ".join(alert.tx_hashes[:10])),
                _csv_safe(alert.summary_zh),
            ]
        )

    for share in [*forensics.inbound_shares[:10], *forensics.outbound_shares[:10]]:
        safe_share_sym = (
            share.asset_symbol
            if share.asset_symbol == "BTC (sat)"
            else sanitize_token_text(share.asset_symbol)
        )
        writer.writerow(
            [
                f"flow_share_{share.direction}",
                _csv_safe(safe_share_sym),
                "DETERMINISTIC",
                _csv_safe(share.counterparty),
                _csv_safe(f"{share.share_pct}% ({share.amount} / {share.total_pool})"),
                str(share.tx_count),
                _csv_safe(", ".join(share.sample_tx_hashes)),
                _csv_safe(share.method_label),
            ]
        )

    for cl in forensics.btc_clusters:
        writer.writerow(
            [
                "btc_cospend_cluster",
                cl.cluster_id,
                "PROVISIONAL" if cl.provisional else "CONFIRMED",
                _csv_safe(cl.addresses[0] if cl.addresses else ""),
                _csv_safe(f"members={len(cl.addresses)}; includes_target={cl.includes_target}"),
                str(len(cl.tx_hashes)),
                _csv_safe(", ".join(cl.tx_hashes)),
                _csv_safe(f"{cl.derivation_method} | members: {', '.join(cl.addresses)}"),
            ]
        )

    for gs in forensics.gas_seeding_alerts:
        writer.writerow(
            [
                "gas_fee_seeding",
                "native_gas_before_token_out",
                "PROVISIONAL" if gs.provisional else "CONFIRMED",
                _csv_safe(gs.gas_provider),
                _csv_safe(
                    f"funded={gs.funded_wallet}; gas={gs.gas_amount_display} -> {gs.token_amount_display}"
                ),
                str(1 + len(gs.token_tx_hashes)),
                _csv_safe(", ".join([gs.gas_tx_hash, *gs.token_tx_hashes[:9]])),
                _csv_safe(gs.summary_zh),
            ]
        )

    for br in forensics.bridge_alerts:
        writer.writerow(
            [
                "bridge_interaction",
                _csv_safe(f"{br.protocol_name} ({br.direction})"),
                "OFFICIAL_PUBLIC",
                _csv_safe(br.bridge_address),
                _csv_safe(f"peer={br.peer_network}; amount={br.amount_display}"),
                str(br.tx_count),
                _csv_safe(", ".join(br.tx_hashes[:10])),
                _csv_safe(br.summary_zh),
            ]
        )

    return buf.getvalue().encode("utf-8-sig")


def build_evidence_package(
    result: PipelineResult,
    forensics: ForensicsAnalysis,
    *,
    user_tags: Mapping[str, AddressTag] | None = None,
    generated_at: datetime | None = None,
) -> EvidencePackage:
    """Build CSV tables, SHA-256 digital evidence manifest, and ZIP bundle for ``result``."""
    if result.bundle is None:
        msg = "Cannot build evidence package without a normalized CaseBundle."
        raise ValueError(msg)

    bundle = result.bundle
    case_id = bundle.case_id
    now_utc = (generated_at or datetime.now(UTC)).astimezone(UTC)

    tx_csv_name = f"transactions_{case_id}.csv"
    tx_csv_bytes = _build_transactions_csv(bundle, forensics, user_tags)

    alerts_csv_name = f"findings_and_forensics_{case_id}.csv"
    alerts_csv_bytes = _build_alerts_csv(result, forensics)

    canonical_bundle_bytes = (
        json.dumps(
            bundle.model_dump(mode="json"),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")

    digests: list[ArtifactDigest] = [
        ArtifactDigest(
            filename=f"case_bundle_{case_id}.canonical.json",
            sha256=_sha256_hex(canonical_bundle_bytes),
            size_bytes=len(canonical_bundle_bytes),
            description="正規化鏈上交易證據包（CaseBundle Canonical JSON）",
        ),
        ArtifactDigest(
            filename=tx_csv_name,
            sha256=_sha256_hex(tx_csv_bytes),
            size_bytes=len(tx_csv_bytes),
            description="正規化交易佐證明細附表（UTF-8 BOM CSV）",
        ),
        ArtifactDigest(
            filename=alerts_csv_name,
            sha256=_sha256_hex(alerts_csv_bytes),
            size_bytes=len(alerts_csv_bytes),
            description="確定性態樣、離線清單比對與比例聚類摘要表（UTF-8 BOM CSV）",
        ),
    ]

    optional_files: list[tuple[str, bytes]] = []
    if result.report_pdf_path and Path(result.report_pdf_path).is_file():
        pdf_bytes = Path(result.report_pdf_path).read_bytes()
        pdf_name = f"draft_str_{case_id}.pdf"
        optional_files.append((pdf_name, pdf_bytes))
        digests.append(
            ArtifactDigest(
                filename=pdf_name,
                sha256=_sha256_hex(pdf_bytes),
                size_bytes=len(pdf_bytes),
                description="STR 初審草稿 PDF（供專責人員複核）",
            )
        )

    if result.graph_html_path and Path(result.graph_html_path).is_file():
        html_bytes = Path(result.graph_html_path).read_bytes()
        html_name = f"fund_flow_graph_{case_id}.html"
        optional_files.append((html_name, html_bytes))
        digests.append(
            ArtifactDigest(
                filename=html_name,
                sha256=_sha256_hex(html_bytes),
                size_bytes=len(html_bytes),
                description="互動式資金流向圖譜快照（HTML）",
            )
        )

    manifest_chain = (
        f"{bundle.chain.value} ({_NEWLINE_RE.sub(' ', bundle.evm_network or 'EVM')}, chainid={bundle.evm_chain_id})"
        if bundle.chain.value == "ethereum" and (bundle.evm_chain_id or 1) != 1
        else bundle.chain.value
    )
    intake_case_note = intake_anchor = intake_asset = ""
    for _note in bundle.coverage.notes:
        if _note.startswith("case_note=") and not intake_case_note:
            intake_case_note = _NEWLINE_RE.sub(" ", _note[len("case_note=") :]).strip()
        elif _note.startswith("anchor_tx_hash=") and not intake_anchor:
            intake_anchor = _NEWLINE_RE.sub(" ", _note[len("anchor_tx_hash=") :]).strip()
        elif _note.startswith("tracked_asset=") and not intake_asset:
            intake_asset = _NEWLINE_RE.sub(" ", _note[len("tracked_asset=") :]).strip()

    lines = [
        "========================================================================",
        "TraceCopilot 數位證物同一性與雜湊校驗清單（SHA-256 Manifest）",
        "========================================================================",
        f"案件編號（Case ID）      : {case_id}",
        f"區塊鏈別（Chain）        : {manifest_chain}",
        f"目標查詢地址             : {bundle.target_address}",
        *([f"報案案號／案件備註     : {intake_case_note}"] if intake_case_note else []),
        *([f"起始交易雜湊值         : {intake_anchor}"] if intake_anchor else []),
        *([f"重點追蹤幣種           : {intake_asset}"] if intake_asset else []),
        f"規則引擎風險分數         : {result.risk_score or 0} / 100",
        f"納入交易筆數／請求上限   : {bundle.coverage.returned} / {bundle.coverage.requested}",
        f"資料完整度（complete）   : {'完整 (True)' if bundle.coverage.complete else '部分截斷 (False)'}",
        f"清單產製時間（UTC）      : {now_utc.isoformat()}",
        f"清單產製時間（UTC+8）    : {_format_taipei(now_utc)}",
        "------------------------------------------------------------------------",
        "檔案 SHA-256 校驗值（供稽核與證物同一性核對）：",
    ]
    for d in digests:
        lines.append(f"- {d.filename}")
        lines.append(f"  說明   : {d.description}")
        lines.append(f"  大小   : {d.size_bytes} bytes")
        lines.append(f"  SHA256 : {d.sha256}")
    lines.extend(
        [
            "------------------------------------------------------------------------",
            f"聲明：{_DISCLAIMER}",
            "========================================================================",
            "",
        ]
    )
    manifest_txt = "\n".join(lines)
    manifest_txt_name = f"sha256_manifest_{case_id}.txt"
    manifest_txt_bytes = manifest_txt.encode("utf-8")

    manifest_json_bytes = (
        json.dumps(
            {
                "case_id": case_id,
                "chain": bundle.chain.value,
                "target_address": bundle.target_address,
                "generated_at_utc": now_utc.isoformat(),
                "coverage_complete": bundle.coverage.complete,
                "disclaimer": _DISCLAIMER,
                "artifacts": [
                    {
                        "filename": d.filename,
                        "sha256": d.sha256,
                        "size_bytes": d.size_bytes,
                        "description": d.description,
                    }
                    for d in digests
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"case_bundle_{case_id}.canonical.json", canonical_bundle_bytes)
        zf.writestr(tx_csv_name, tx_csv_bytes)
        zf.writestr(alerts_csv_name, alerts_csv_bytes)
        for opt_name, opt_bytes in optional_files:
            zf.writestr(opt_name, opt_bytes)
        zf.writestr(manifest_txt_name, manifest_txt_bytes)
        zf.writestr(f"sha256_manifest_{case_id}.json", manifest_json_bytes)

    return EvidencePackage(
        case_id=case_id,
        transactions_csv_name=tx_csv_name,
        transactions_csv_bytes=tx_csv_bytes,
        alerts_csv_name=alerts_csv_name,
        alerts_csv_bytes=alerts_csv_bytes,
        manifest_txt_name=manifest_txt_name,
        manifest_txt=manifest_txt,
        manifest_txt_bytes=manifest_txt_bytes,
        zip_name=f"evidence_pack_{case_id}.zip",
        zip_bytes=zip_buf.getvalue(),
        digests=tuple(digests),
    )
