"""Self-verifying benchmark & educational walkthrough cases (zero network, zero real victim PII).

Adheres strictly to SKILL.md §4-A & §4-B-8:
- Uses ONLY (a) clearly labeled synthetic educational cases modeled after public FinCEN/DOJ
  typology advisories, or (b) minimal snapshots of official U.S. Treasury OFAC SDN public
  addresses with source authority and publication date explicitly cited.
- Executes the REAL deterministic rule engine (``run_detectors``), REAL forensic analyzer
  (``run_forensics_analysis``), REAL evidence grounding verifier (``verify_explanation``),
  and REAL graph/PDF exporters so users and reviewers can verify system correctness live.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from tracecopilot.config import AppConfig
from tracecopilot.detect import (
    build_default_detectors,
    load_ofac_watchlist,
    run_detectors,
    run_forensics_analysis,
)
from tracecopilot.domain import (
    CaseBundle,
    Chain,
    Coverage,
    EvidenceRef,
    EvmTransfer,
    LLMExplanation,
    PipelineResult,
    Provenance,
    RedFlag,
)
from tracecopilot.graph import export_graph_html
from tracecopilot.grounding import verify_explanation
from tracecopilot.pipeline.tags import AddressTag, normalize_tag_key
from tracecopilot.pipeline.watchlist import load_custom_watchlist
from tracecopilot.report import export_report_pdf

USDT_CONTRACT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
USDC_CONTRACT = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"

# Official public OFAC SDN addresses present in config/ofac_sdn.toml
OFAC_TORNADO_ROUTER = "0x8589427373d6d84e98730d7795d8f6f8731fda16"
OFAC_TORNADO_PROXY = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
OFAC_TORNADO_POOL = "0x722122df12d4e14e13ac3b6895a86e84145b6967"
OFAC_RONIN_ADDR = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
RONIN_BRIDGE_CONTRACT = "0x1a2a1c938ce3ec39b6d47113c7955baa9dd454f2"


@dataclass(frozen=True)
class BenchmarkStep:
    """Single chronological stage in a benchmark case walkthrough."""

    step_no: str
    stage_title: str
    flow_summary: str
    why_it_moves: str


@dataclass(frozen=True)
class BenchmarkCaseSpec:
    """Metadata, ground-truth expectations, and walkthrough guide for a benchmark case."""

    key: str
    case_id: str
    display_title: str
    data_origin_notice: str
    narrative_zh: str
    expected_patterns: tuple[str, ...]
    expect_gas_seeding: bool
    expect_watchlist_hit: bool
    walkthrough_steps: tuple[BenchmarkStep, ...]
    demo_tags: dict[str, AddressTag]


@dataclass(frozen=True)
class BenchmarkLoadResult:
    """Loaded benchmark ``PipelineResult`` plus live Ground-Truth self-verification rows."""

    result: PipelineResult
    spec: BenchmarkCaseSpec
    verification_rows: tuple[dict[str, str], ...]
    all_checks_passed: bool
    demo_tags: dict[str, AddressTag]


def _tag(addr: str, label: str, category: str, note: str, ts: datetime) -> tuple[str, AddressTag]:
    norm = normalize_tag_key(addr)
    return norm, AddressTag(
        address=norm,
        label=label,
        category=category,
        note=note,
        updated_at=ts,
    )


def _evm_tx(
    tx_idx: int,
    *,
    block_time: datetime,
    from_addr: str,
    to_addr: str,
    symbol: str,
    amount: str,
    contract: str | None,
    decimals: int,
    source_api: str,
) -> EvmTransfer:
    dec = Decimal(amount)
    raw = str(int(dec * (Decimal(10) ** decimals)))
    return EvmTransfer(
        tx_hash=f"0x{tx_idx:064x}",
        log_index=0 if contract is not None else None,
        block_time=block_time,
        from_addr=from_addr.lower(),
        to_addr=to_addr.lower(),
        asset_symbol=symbol,
        asset_contract=contract,
        decimals=decimals,
        amount_raw=raw,
        amount=dec,
        provenance=Provenance(
            source_api=source_api,
            fetched_at=block_time + timedelta(minutes=10),
            raw_ref=f"sha256:benchmark-{tx_idx:04d}",
        ),
    )


def _ev_ref(tx: EvmTransfer) -> EvidenceRef:
    return EvidenceRef(
        tx_hash=tx.tx_hash,
        log_index=tx.log_index,
        from_addr=tx.from_addr,
        to_addr=tx.to_addr,
        asset_symbol=tx.asset_symbol,
        amount=str(tx.amount),
        time_utc=tx.block_time.astimezone(UTC).isoformat().replace("+00:00", "Z"),
    )


def _build_pig_butchering_case() -> tuple[CaseBundle, LLMExplanation, BenchmarkCaseSpec]:
    t0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)
    target = "0x0000000000000000000000000000000000b00101"
    s1 = "0x000000000000000000000000000000000000a001"
    s2 = "0x000000000000000000000000000000000000a002"
    s3 = "0x000000000000000000000000000000000000a003"
    s4 = "0x000000000000000000000000000000000000a004"
    gas_station = "0x000000000000000000000000000000000000f33d"
    r1 = "0x000000000000000000000000000000000000c001"
    r2 = "0x000000000000000000000000000000000000c002"
    r3 = "0x000000000000000000000000000000000000c003"

    tx1 = _evm_tx(
        101,
        block_time=t0,
        from_addr=s1,
        to_addr=target,
        symbol="USDT",
        amount="12000",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx2 = _evm_tx(
        102,
        block_time=t0 + timedelta(minutes=1),
        from_addr=s2,
        to_addr=target,
        symbol="USDT",
        amount="13000",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx3 = _evm_tx(
        103,
        block_time=t0 + timedelta(minutes=2),
        from_addr=s3,
        to_addr=target,
        symbol="USDT",
        amount="12500",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx4 = _evm_tx(
        104,
        block_time=t0 + timedelta(minutes=3),
        from_addr=s4,
        to_addr=target,
        symbol="USDT",
        amount="12500",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx_gas = _evm_tx(
        105,
        block_time=t0 + timedelta(minutes=5),
        from_addr=gas_station,
        to_addr=target,
        symbol="ETH",
        amount="0.015",
        contract=None,
        decimals=18,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx_out1 = _evm_tx(
        106,
        block_time=t0 + timedelta(minutes=8),
        from_addr=target,
        to_addr=r1,
        symbol="USDT",
        amount="12500",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx_out2 = _evm_tx(
        107,
        block_time=t0 + timedelta(minutes=9),
        from_addr=target,
        to_addr=r2,
        symbol="USDT",
        amount="12500",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx_out3 = _evm_tx(
        108,
        block_time=t0 + timedelta(minutes=10),
        from_addr=target,
        to_addr=r3,
        symbol="USDT",
        amount="12500",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )
    tx_out4 = _evm_tx(
        109,
        block_time=t0 + timedelta(minutes=11),
        from_addr=target,
        to_addr=OFAC_TORNADO_ROUTER,
        symbol="USDT",
        amount="12450",
        contract=USDT_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:pig_butchering",
    )

    txs = [tx_out4, tx_out3, tx_out2, tx_out1, tx_gas, tx4, tx3, tx2, tx1]
    bundle = CaseBundle(
        case_id="demo-pig-butchering",
        chain=Chain.ETHEREUM,
        target_address=target,
        evm_chain_id=1,
        evm_network="Ethereum Mainnet（以太坊主網）",
        transactions=txs,
        coverage=Coverage(
            requested=50,
            returned=len(txs),
            complete=True,
            oldest=t0,
            newest=t0 + timedelta(minutes=11),
            first_seen_utc=t0,
            notes=["教學驗證標竿案例（合成資料，不含真實被害人個資）"],
        ),
    )
    explanation = LLMExplanation(
        case_summary_zh=(
            "本標竿案例呈現典型四階段可疑金流特徵：全新創立地址於短時間密集收受四筆外部 USDT 匯入後，"
            "先由外部手續費供應地址打入小額原生礦工費，隨即於數分鐘內將資金幾乎全額拆分為四筆轉出，"
            "其中一筆流向公開制裁清單所列之混幣路由地址，建議專責人員執行強化盡職調查與人工複核。"
        ),
        red_flags=[
            RedFlag(
                pattern="rapid_aggregation",
                explanation_zh="目標地址於短時間內密集收受四個不同外部來源地址轉入之 USDT，呈現疑似多源快速歸集特徵。",
                evidence=[_ev_ref(tx1), _ev_ref(tx2), _ev_ref(tx3), _ev_ref(tx4)],
            ),
            RedFlag(
                pattern="fresh_wallet_throughput",
                explanation_zh="該目標地址首次出現鏈上活動未滿 24 小時即發生大額穩定幣進出吞吐，呈現疑似零歷史免洗轉運節點特徵。",
                evidence=[_ev_ref(tx1), _ev_ref(tx_out4)],
            ),
            RedFlag(
                pattern="pass_through",
                explanation_zh="目標地址於收受穩定幣並取得小額礦工費後數分鐘內即將近乎全數資金轉出，留存比例極低，呈現疑似快進快出防凍結特徵。",
                evidence=[_ev_ref(tx_gas), _ev_ref(tx_out1), _ev_ref(tx_out4)],
            ),
            RedFlag(
                pattern="smurfing",
                explanation_zh="目標地址於短時間內將資產拆分為四筆相近金額分別轉往四個不同接收地址（含公開混幣路由），呈現疑似拆分打散特徵。",
                evidence=[_ev_ref(tx_out1), _ev_ref(tx_out2), _ev_ref(tx_out3), _ev_ref(tx_out4)],
            ),
        ],
    )
    tags = dict(
        [
            _tag(
                target, "第1層免洗收款水房(示範)", "待查中繼錢包", "創立11分鐘即吞吐近10萬USDT", t0
            ),
            _tag(s1, "模擬分散入金端 A", "觀察對象", "模擬外部入金來源 1", t0),
            _tag(s2, "模擬分散入金端 B", "觀察對象", "模擬外部入金來源 2", t0),
            _tag(s3, "模擬分散入金端 C", "觀察對象", "模擬外部入金來源 3", t0),
            _tag(s4, "模擬分散入金端 D", "觀察對象", "模擬外部入金來源 4", t0),
            _tag(
                gas_station,
                "手續費供應母錢包(Gas Station)",
                "待查中繼錢包",
                "專職派發小額ETH礦工費驅動免洗錢包",
                t0,
            ),
            _tag(r1, "第2層拆分接收端 1", "待查中繼錢包", "等額拆分去向 1", t0),
            _tag(r2, "第2層拆分接收端 2", "待查中繼錢包", "等額拆分去向 2", t0),
            _tag(r3, "第2層拆分接收端 3", "待查中繼錢包", "等額拆分去向 3", t0),
            _tag(
                OFAC_TORNADO_ROUTER,
                "Tornado Cash 混幣路由(OFAC)",
                "公開合約／協議",
                "美國財政部OFAC公開清單地址",
                t0,
            ),
        ]
    )
    spec = BenchmarkCaseSpec(
        key="pig_butchering_usdt",
        case_id=bundle.case_id,
        display_title="【推薦展示】典型假投資（殺豬盤）水房四階段金流（含手續費打氣＋混幣斷點）",
        data_origin_notice=(
            "合成教學驗證案例（依 FinCEN FIN-2023-Alert005 與美國司法部公開殺豬盤洗錢態樣報告建構，"
            "不含任何真實被害人資料；混幣端點引用公開 OFAC SDN Tornado Cash Router，2022-11-08）"
        ),
        narrative_zh=(
            "此案例用最精煉的 9 筆交易、10 個節點，完整呈現假投資／殺豬盤水房從『多源收款匯集 → "
            "手續費母錢包打入小額礦工費（Gas Seeding）→ 免洗新錢包 5 分鐘快進快出防凍結 → "
            "4 路等額拆分打散 → 匯入 Tornado Cash 混幣池切斷追蹤』的標準因果鏈。"
        ),
        expected_patterns=(
            "rapid_aggregation",
            "fresh_wallet_throughput",
            "pass_through",
            "smurfing",
        ),
        expect_gas_seeding=True,
        expect_watchlist_hit=True,
        walkthrough_steps=(
            BenchmarkStep(
                step_no="階段 1",
                stage_title="多源入金快速歸集（Rapid Aggregation）",
                flow_summary="4 個外部入金端（a001～a004）於 3 分鐘內合計匯入 50,000 USDT 至全新水房地址 b00101",
                why_it_moves="前端收款地址集中收攏多筆入金，方便水房自動化腳本一次統一分流。",
            ),
            BenchmarkStep(
                step_no="階段 2",
                stage_title="手續費母錢包打氣（Gas-Fee Seeding）",
                flow_summary="母錢包 f33d 打入 0.015 ETH 至水房地址 b00101（間隔僅 3 分鐘即開始轉出 USDT）",
                why_it_moves="新創免洗錢包只有 USDT 無法付合約轉帳礦工費！故由固定母錢包派發小額 ETH（在 Tron 鏈則常見由母錢包專門打入 TRX／能量），這條手續費線索反而是追查同集團其他免洗錢包的突破口。",
            ),
            BenchmarkStep(
                step_no="階段 3",
                stage_title="5 分鐘極速快進快出（Pass-Through）",
                flow_summary="取得 Gas 後 3～6 分鐘內即將 49,950 USDT（99.9%）全數轉出，帳上幾乎零留存",
                why_it_moves="搶在被害人察覺報警、交易所風控攔截或穩定幣發行商（Tether）將地址列入鏈上 freeze 黑名單前轉移資產控制權。",
            ),
            BenchmarkStep(
                step_no="階段 4",
                stage_title="4 路拆分打散 ＋ 混幣池斷點（Smurfing & Mixer）",
                flow_summary="拆成 4 筆約 12,500 USDT 分別打往 c001～c003 及 OFAC 公開混幣路由 Tornado Cash",
                why_it_moves="拆散單筆金額以規避單筆監控門檻並增加人工追查分支；打入混幣池則企圖混入大眾資金池以切斷鏈上確定性流向。",
            ),
        ),
        demo_tags=tags,
    )
    return bundle, explanation, spec


def _build_nurtured_mule_case() -> tuple[CaseBundle, LLMExplanation, BenchmarkCaseSpec]:
    t_now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
    target = "0x0000000000000000000000000000000000b00202"
    normal_peer = "0x000000000000000000000000000000000000d010"
    relay_hop1 = "0x000000000000000000000000000000000000d001"
    gas_station = "0x000000000000000000000000000000000000f33d"
    cashout_dest = "0x000000000000000000000000000000000000e999"

    b1 = _evm_tx(
        201,
        block_time=t_now - timedelta(days=22),
        from_addr=normal_peer,
        to_addr=target,
        symbol="USDC",
        amount="100",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    b2 = _evm_tx(
        202,
        block_time=t_now - timedelta(days=14),
        from_addr=target,
        to_addr=normal_peer,
        symbol="USDC",
        amount="100",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    b3 = _evm_tx(
        203,
        block_time=t_now - timedelta(days=6),
        from_addr=normal_peer,
        to_addr=target,
        symbol="USDC",
        amount="100",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    hop2_taint = _evm_tx(
        204,
        block_time=t_now - timedelta(minutes=25),
        from_addr=OFAC_TORNADO_POOL,
        to_addr=relay_hop1,
        symbol="USDC",
        amount="15000",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    spike_in = _evm_tx(
        205,
        block_time=t_now - timedelta(minutes=10),
        from_addr=relay_hop1,
        to_addr=target,
        symbol="USDC",
        amount="15000",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    gas_tx = _evm_tx(
        206,
        block_time=t_now - timedelta(minutes=6),
        from_addr=gas_station,
        to_addr=target,
        symbol="ETH",
        amount="0.012",
        contract=None,
        decimals=18,
        source_api="synthetic_benchmark:nurtured_mule",
    )
    spike_out = _evm_tx(
        207,
        block_time=t_now,
        from_addr=target,
        to_addr=cashout_dest,
        symbol="USDC",
        amount="14980",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="synthetic_benchmark:nurtured_mule",
    )

    txs = [spike_out, gas_tx, spike_in, hop2_taint, b3, b2, b1]
    bundle = CaseBundle(
        case_id="demo-nurtured-mule-taint",
        chain=Chain.ETHEREUM,
        target_address=target,
        evm_chain_id=1,
        evm_network="Ethereum Mainnet（以太坊主網）",
        transactions=txs,
        coverage=Coverage(
            requested=50,
            returned=len(txs),
            complete=True,
            oldest=b1.block_time,
            newest=t_now,
            first_seen_utc=b1.block_time,
            notes=["教學驗證標竿案例（合成資料，模擬 30 日養號基準線突變＋2 層混幣污點）"],
        ),
    )
    explanation = LLMExplanation(
        case_summary_zh=(
            "目標地址過去 30 日僅維持每筆 100 USDC 之小額規律往來，近期卻單筆收受 15000 USDC（暴增 150 倍），"
            "且往上追溯第 2 層來源涉及公開制裁之 Tornado Cash 混幣池，收款後旋即轉出，建議專責人員優先複核。"
        ),
        red_flags=[
            RedFlag(
                pattern="baseline_spike_taint",
                explanation_zh="單筆金額由過去 30 日均額 100 USDC 暴增至 15000 USDC，且第 2 層上游源自 OFAC 公開清單混幣池。",
                evidence=[_ev_ref(b1), _ev_ref(hop2_taint), _ev_ref(spike_in)],
            ),
            RedFlag(
                pattern="pass_through",
                explanation_zh="收受 15000 USDC 與小額礦工費後 10 分鐘內即轉出 14980 USDC，呈現快進快出中繼特徵。",
                evidence=[_ev_ref(spike_in), _ev_ref(gas_tx), _ev_ref(spike_out)],
            ),
        ],
    )
    tags = dict(
        [
            _tag(
                target,
                "養號突變觀察地址(示範)",
                "觀察對象",
                "過去30日均額100 USDC，今日暴增150倍",
                t_now,
            ),
            _tag(normal_peer, "歷史日常小額對手", "觀察對象", "過去30日固定100 USDC往來", t_now),
            _tag(
                OFAC_TORNADO_POOL,
                "Tornado Cash 混幣池(第2層上游)",
                "公開合約／協議",
                "OFAC公開清單地址",
                t_now,
            ),
            _tag(
                relay_hop1,
                "過橋跳板地址(第1層上游)",
                "待查中繼錢包",
                "承接混幣池資金再轉入養號錢包",
                t_now,
            ),
            _tag(
                gas_station,
                "手續費供應母錢包(Gas Station)",
                "待查中繼錢包",
                "打入0.012 ETH供轉出USDC",
                t_now,
            ),
            _tag(
                cashout_dest,
                "下游匯出端點(示範)",
                "交易所入金端（待確認）",
                "承接快進快出之14,980 USDC",
                t_now,
            ),
        ]
    )
    spec = BenchmarkCaseSpec(
        key="nurtured_mule_taint",
        case_id=bundle.case_id,
        display_title="【養號突變展示】30 日小額基準線暴增 150 倍 ＋ 上游 2 層混幣污點追蹤",
        data_origin_notice="合成教學驗證案例（不含真實案件個資；第 2 層上游引用公開 OFAC SDN Tornado Cash Pool，2022-11-08）",
        narrative_zh=(
            "專為驗證『動態行為特徵 2（養號偵測 × 多層污點溯源）』設計：該地址帳齡超過 20 天且不在黑名單內，"
            "靠過去 30 日小額交易偽裝正常紀錄，卻在今日突然承接經跳板過橋之混幣池大額資金並迅速轉走。"
        ),
        expected_patterns=("baseline_spike_taint", "pass_through"),
        expect_gas_seeding=True,
        expect_watchlist_hit=True,
        walkthrough_steps=(
            BenchmarkStep(
                step_no="階段 1",
                stage_title="30 日小額養號期（建立正常基準線）",
                flow_summary="過去 22～6 天內維持 3 筆各 100 USDC 小額轉帳（歷史均額 100 USDC）",
                why_it_moves="預先累積帳齡與小額歷史紀錄，藉此繞過單純只看『帳齡未滿 24 小時』的初階風控規則。",
            ),
            BenchmarkStep(
                step_no="階段 2",
                stage_title="上游混幣出池 ＋ 跳板過橋（2-Hop Taint）",
                flow_summary="Tornado Cash 混幣池 → 第 1 層跳板 d001 → 打入目標地址 15,000 USDC（暴增 150 倍）",
                why_it_moves="不直接由混幣池打入目標地址，而是多墊一層乾淨跳板企圖躲避單跳（1-Hop）黑名單檢查；本系統往上追溯 2～3 層直接抓出源頭並將整條路徑標紅。",
            ),
            BenchmarkStep(
                step_no="階段 3",
                stage_title="手續費打氣 ＋ 10 分鐘過水轉出",
                flow_summary="收受 0.012 ETH 礦工費後立即將 14,980 USDC 轉往下游端點 e999",
                why_it_moves="完成單次大額過水任務後立即清空餘額。",
            ),
        ),
        demo_tags=tags,
    )
    return bundle, explanation, spec


def _build_ronin_onset_case() -> tuple[CaseBundle, LLMExplanation, BenchmarkCaseSpec]:
    t0 = datetime(2022, 3, 23, 13, 25, 0, tzinfo=UTC)
    gas_seed_src = "0x0000000000000000000000000000000000f00d01"
    stage_a = "0x0000000000000000000000000000000000c10001"
    stage_b = "0x0000000000000000000000000000000000c10002"
    stage_c = "0x0000000000000000000000000000000000c10003"

    tx_seed = _evm_tx(
        301,
        block_time=t0,
        from_addr=gas_seed_src,
        to_addr=OFAC_RONIN_ADDR,
        symbol="ETH",
        amount="0.5",
        contract=None,
        decimals=18,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_bridge_eth = _evm_tx(
        302,
        block_time=t0 + timedelta(minutes=4),
        from_addr=RONIN_BRIDGE_CONTRACT,
        to_addr=OFAC_RONIN_ADDR,
        symbol="ETH",
        amount="173600",
        contract=None,
        decimals=18,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_bridge_usdc = _evm_tx(
        303,
        block_time=t0 + timedelta(minutes=5),
        from_addr=RONIN_BRIDGE_CONTRACT,
        to_addr=OFAC_RONIN_ADDR,
        symbol="USDC",
        amount="25500000",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_usdc_out = _evm_tx(
        304,
        block_time=t0 + timedelta(minutes=18),
        from_addr=OFAC_RONIN_ADDR,
        to_addr=stage_a,
        symbol="USDC",
        amount="25500000",
        contract=USDC_CONTRACT,
        decimals=6,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_split1 = _evm_tx(
        305,
        block_time=t0 + timedelta(minutes=25),
        from_addr=OFAC_RONIN_ADDR,
        to_addr=stage_a,
        symbol="ETH",
        amount="6250",
        contract=None,
        decimals=18,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_split2 = _evm_tx(
        306,
        block_time=t0 + timedelta(minutes=28),
        from_addr=OFAC_RONIN_ADDR,
        to_addr=stage_b,
        symbol="ETH",
        amount="6250",
        contract=None,
        decimals=18,
        source_api="public_benchmark:ofac_dprk3_ronin_onset",
    )
    tx_split3 = _evm_tx(
        307,
        block_time=t0 + timedelta(minutes=31),
        from_addr=OFAC_RONIN_ADDR,
        to_addr=stage_c,
        symbol="ETH",
        amount="6250",
        contract=None,
        decimals=18,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )
    tx_split4_mixer = _evm_tx(
        308,
        block_time=t0 + timedelta(minutes=35),
        from_addr=OFAC_RONIN_ADDR,
        to_addr=OFAC_TORNADO_PROXY,
        symbol="ETH",
        amount="3200",
        contract=None,
        decimals=18,
        source_api="public_snapshot:ofac_dprk3_ronin_onset",
    )

    txs = [
        tx_split4_mixer,
        tx_split3,
        tx_split2,
        tx_split1,
        tx_usdc_out,
        tx_bridge_usdc,
        tx_bridge_eth,
        tx_seed,
    ]
    bundle = CaseBundle(
        case_id="demo-ronin-onset-snapshot",
        chain=Chain.ETHEREUM,
        target_address=OFAC_RONIN_ADDR,
        evm_chain_id=1,
        evm_network="Ethereum Mainnet（以太坊主網）",
        transactions=txs,
        coverage=Coverage(
            requested=50,
            returned=len(txs),
            complete=False,
            oldest=t0,
            newest=t0 + timedelta(minutes=35),
            first_seen_utc=t0,
            notes=[
                "公開事件案發初期精簡教學視窗（美國財政部 OFAC 2022-04-14 DPRK3 公開制裁地址，已排除事後路人空投雜訊）"
            ],
        ),
    )
    explanation = LLMExplanation(
        case_summary_zh=(
            "此公開事件初期精簡視窗顯示，全新地址先收受 0.5 ETH 初始礦工費後，旋即自跨鏈橋合約轉入大額 ETH 與 USDC，"
            "並於短時間內將 USDC 全數移出、同時將 ETH 分批拆轉至多個中繼地址與公開制裁之混幣代理合約，供專責人員對照複核。"
        ),
        red_flags=[
            RedFlag(
                pattern="fresh_wallet_throughput",
                explanation_zh="目標地址首次鏈上活動起 35 分鐘內即發生巨額 ETH 與 USDC 吞吐，呈現典型一次性高風險操作錢包特徵。",
                evidence=[_ev_ref(tx_seed), _ev_ref(tx_bridge_eth), _ev_ref(tx_bridge_usdc)],
            ),
            RedFlag(
                pattern="pass_through",
                explanation_zh="自跨鏈橋轉入之 25500000 USDC 於 13 分鐘內即全額轉出至下一層中繼地址。",
                evidence=[_ev_ref(tx_bridge_usdc), _ev_ref(tx_usdc_out)],
            ),
            RedFlag(
                pattern="smurfing",
                explanation_zh="短時間內連續將 ETH 分批拆轉至四個不同下游地址（含 OFAC 公開清單所列之 Tornado Cash Proxy）。",
                evidence=[
                    _ev_ref(tx_split1),
                    _ev_ref(tx_split2),
                    _ev_ref(tx_split3),
                    _ev_ref(tx_split4_mixer),
                ],
            ),
        ],
    )
    tags = dict(
        [
            _tag(
                OFAC_RONIN_ADDR,
                "OFAC DPRK3 公開制裁地址(Ronin案)",
                "觀察對象",
                "美國財政部2022-04-14公告制裁地址",
                t0,
            ),
            _tag(
                RONIN_BRIDGE_CONTRACT,
                "Ronin Bridge 跨鏈橋合約",
                "公開合約／協議",
                "2022-03-23遭異常提領之跨鏈橋合約",
                t0,
            ),
            _tag(
                gas_seed_src,
                "初始礦工費注入端(示範代表)",
                "待查中繼錢包",
                "案發前4分鐘打入0.5 ETH啟動錢包",
                t0,
            ),
            _tag(
                stage_a,
                "第1層分流與穩定幣換匯中繼 A",
                "待查中繼錢包",
                "承接2,550萬USDC轉往DEX換成ETH防凍結",
                t0,
            ),
            _tag(stage_b, "第1層 ETH 分批中繼 B", "待查中繼錢包", "承接6,250 ETH批次分流", t0),
            _tag(stage_c, "第1層 ETH 分批中繼 C", "待查中繼錢包", "承接6,250 ETH批次分流", t0),
            _tag(
                OFAC_TORNADO_PROXY,
                "Tornado Cash Proxy 混幣合約(OFAC)",
                "公開合約／協議",
                "分批打入100 ETH等額混幣池",
                t0,
            ),
        ]
    )
    spec = BenchmarkCaseSpec(
        key="ronin_bridge_onset",
        case_id=bundle.case_id,
        display_title="【公開實案精簡版】Ronin Bridge 案發初期與 Tornado Cash 分流（去除空投雜訊）",
        data_origin_notice=(
            "公開制裁地址最小化教學視窗（來源：美國財政部 OFAC SDN 2022-04-14 公開公告 DPRK3 地址 "
            "0x098b716b8aaf21512996dc57eb0615e2383e2f96 與 2022-03-23 案發初期公開流程代表性摘要）"
        ),
        narrative_zh=(
            "去除 2022～2026 年間數百筆路人空投雜訊，聚焦案發最初 35 分鐘的核心因果：『初始 0.5 ETH 礦工費打氣 → "
            "自跨鏈橋提領 173,600 ETH 與 2,550 萬 USDC → 優先把可被中心化凍結的 USDC 全額轉走換成 ETH → "
            "再將 ETH 拆批送往中繼錢包與 Tornado Cash 混幣器』。"
        ),
        expected_patterns=("fresh_wallet_throughput", "pass_through", "smurfing"),
        expect_gas_seeding=True,
        expect_watchlist_hit=True,
        walkthrough_steps=(
            BenchmarkStep(
                step_no="階段 1",
                stage_title="案發前初始 Gas 打氣（0.5 ETH）",
                flow_summary="全新零歷史地址先收受 0.5 ETH 作為呼叫跨鏈橋合約與後續搬運之手續費",
                why_it_moves="攻擊者必須先為新錢包注入主鏈幣才具備發起提領合約交易的能力。",
            ),
            BenchmarkStep(
                step_no="階段 2",
                stage_title="跨鏈橋巨額異常提領（173,600 ETH ＋ 2,550 萬 USDC）",
                flow_summary="由 Ronin Bridge 合約連續兩筆轉入巨額原生 ETH 與穩定幣 USDC",
                why_it_moves="私鑰簽章驗證遭突破後一次性抽乾橋接合約儲備。",
            ),
            BenchmarkStep(
                step_no="階段 3",
                stage_title="穩定幣優先極速過水（防發行商凍結）",
                flow_summary="13 分鐘內優先將 25,500,000 USDC 100% 全額轉往中繼地址換成原生 ETH",
                why_it_moves="USDC 具合約黑名單凍結機制，而原生 ETH 無法被單一發行商鏈上凍結，故洗錢實務上必定優先甩掉中心化穩定幣！",
            ),
            BenchmarkStep(
                step_no="階段 4",
                stage_title="ETH 多路拆分與匯入 Tornado Cash 混幣",
                flow_summary="將 ETH 分批拆往多個中繼地址並打入 OFAC 公開清單之 Tornado Cash Proxy",
                why_it_moves="透過多層中繼與等額混幣池切斷巨額單一來源追蹤。",
            ),
        ),
        demo_tags=tags,
    )
    return bundle, explanation, spec


_BUILDERS = {
    "pig_butchering_usdt": _build_pig_butchering_case,
    "nurtured_mule_taint": _build_nurtured_mule_case,
    "ronin_bridge_onset": _build_ronin_onset_case,
}

BENCHMARK_CASES: tuple[BenchmarkCaseSpec, ...] = tuple(
    builder()[2] for builder in _BUILDERS.values()
)


def load_benchmark_case(
    key: str,
    cfg: AppConfig,
    *,
    skip_pdf: bool = False,
) -> BenchmarkLoadResult:
    """Build and deterministically verify a benchmark case through real TraceCopilot engines."""
    if key not in _BUILDERS:
        msg = f"Unknown benchmark case key: {key!r}"
        raise KeyError(msg)

    bundle, explanation, spec = _BUILDERS[key]()
    combined_wl = [*load_ofac_watchlist(), *load_custom_watchlist(cfg.data_dir)]
    detectors = build_default_detectors(watchlist_entries=combined_wl)

    findings, risk_score = run_detectors(bundle, cfg.rules, detectors=detectors)
    forensics = run_forensics_analysis(bundle, watchlist_entries=combined_wl)
    grounding = verify_explanation(bundle, explanation)

    warnings: list[str] = []
    degraded = not bundle.coverage.complete
    if not bundle.coverage.complete:
        warnings.append(
            "本標竿視窗為精簡代表性區段（complete=False），專責人員可對照完整區塊紀錄複核。"
        )

    graph_html_path: str | None = None
    graph_out = cfg.data_dir / "graphs" / f"{bundle.case_id}.html"
    try:
        written_graph, _meta = export_graph_html(bundle, findings, graph_out)
        graph_html_path = str(written_graph)
    except Exception as exc:
        degraded = True
        warnings.append(f"資金流向圖譜產生失敗（{type(exc).__name__}）。")

    report_pdf_path: str | None = None
    if not skip_pdf:
        pdf_out = cfg.data_dir / "reports" / f"{bundle.case_id}.pdf"
        try:
            written_pdf = export_report_pdf(
                bundle=bundle,
                findings=findings,
                risk_score=risk_score,
                output_path=pdf_out,
                explanation=explanation,
                grounding=grounding,
            )
            report_pdf_path = str(written_pdf)
        except Exception as exc:
            degraded = True
            warnings.append(f"STR 初審草稿 PDF 產生失敗（{type(exc).__name__}）。")

    result = PipelineResult(
        status="degraded" if degraded else "ok",
        warnings=warnings,
        bundle=bundle,
        findings=findings,
        risk_score=risk_score,
        explanation=explanation,
        grounding=grounding,
        graph_html_path=graph_html_path,
        report_pdf_path=report_pdf_path,
    )

    actual_patterns = {f.pattern for f in findings}
    checks: list[tuple[str, str, str, bool]] = []
    for exp_pat in spec.expected_patterns:
        hit = exp_pat in actual_patterns
        checks.append(
            (
                f"確定性規則：{exp_pat}",
                "預期觸發",
                "已觸發" if hit else "未觸發",
                hit,
            )
        )
    if spec.expect_gas_seeding:
        gs_ok = len(forensics.gas_seeding_alerts) > 0
        checks.append(
            (
                "啟發式鑑識：手續費母錢包打氣（Gas Seeding）",
                "預期檢出",
                f"檢出 {len(forensics.gas_seeding_alerts)} 筆" if gs_ok else "未檢出",
                gs_ok,
            )
        )
    if spec.expect_watchlist_hit:
        wl_ok = len(forensics.watchlist_hits) > 0
        checks.append(
            (
                "離線公開制裁／混幣清單比對（OFAC SDN）",
                "預期命中",
                f"命中 {len(forensics.watchlist_hits)} 個地址" if wl_ok else "未命中",
                wl_ok,
            )
        )
    checks.append(
        (
            "確定性證據核對閘門（Grounding Verifier）",
            "all_verified = True",
            f"all_verified = {grounding.all_verified}",
            grounding.all_verified,
        )
    )

    ver_rows = tuple(
        {
            "檢核項目": item_name,
            "標準答案（Ground Truth）": exp_val,
            "系統實際輸出": act_val,
            "驗證結果": "通過" if passed else "不符",
        }
        for item_name, exp_val, act_val, passed in checks
    )
    all_ok = all(passed for _n, _e, _a, passed in checks)

    return BenchmarkLoadResult(
        result=result,
        spec=spec,
        verification_rows=ver_rows,
        all_checks_passed=all_ok,
        demo_tags=dict(spec.demo_tags),
    )


def merge_demo_and_user_tags(
    user_tags: Mapping[str, AddressTag] | None,
    demo_tags: Mapping[str, AddressTag] | None,
) -> dict[str, AddressTag]:
    """Overlay user-saved local tags on top of optional in-memory benchmark role tags."""
    merged: dict[str, AddressTag] = {}
    if demo_tags:
        merged.update(demo_tags)
    if user_tags:
        merged.update(user_tags)
    return merged
