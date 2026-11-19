# 架構與資料契約

**目錄**：1 套件配置 ・ 2 分層規則 ・ 3 資料模型 ・ 4 偵測規則介面 ・ 5 Grounding 核對器 ・ 6 Pipeline 與降級 ・ 7 圖譜與報告 ・ 8 契約版本與介面凍結 ・ 9 Golden 測試

## 1. 套件配置

```
tracecopilot/
  domain/      pydantic 模型、契約註冊表（registry.py）。不依賴任何其他層
  config/      設定載入（環境變數、config/*.toml）。不依賴其他層
  ingest/      Etherscan／Blockstream 擷取、正規化、分頁、重試、限流
  detect/      可疑態樣偵測規則（純函式，輸入 CaseBundle，輸出 Finding）
  llm/         LLMClient 介面、providers/、prompts/、sanitize.py
  grounding/   確定性證據核對器（不呼叫 LLM）
  graph/       NetworkX 建圖、PyVis 輸出
  report/      Jinja2 模板、WeasyPrint 輸出、字型
  pipeline/    串接各階段、處理降級
  ui/          Streamlit（app.py 只做畫面，不含業務邏輯）
tests/{unit,integration,golden}/   fixtures 放 tests/fixtures/
contracts/     *.schema.json 與 VERSION（由 scripts/check_contracts.py 維護）
config/        rules.toml、models.toml
docs/          decisions/（ADR）、api-notes.md
```

## 2. 分層規則

由上往下，只能 import 下方的層；同一行以 `|` 分隔的模組彼此不得互相 import。由 `make layers` 強制。

```
ui
pipeline
report | graph | grounding | llm | detect | ingest
domain | config
```

另外兩條邊界規則：

- LLM SDK（`openai`、`google`）只能出現在 `llm/`。
- `requests` 只能出現在 `ingest/`。UI、偵測、核對、報告都不得自己打網路。

為什麼這樣切：`grounding` 與 `detect` 不 import `llm`，才能保證「核對器不呼叫 LLM」是結構上成立，而不是靠約定。

## 3. 資料模型

所有跨模組資料都是 `domain/` 的 pydantic 模型，且都註冊進 `domain/registry.py` 的 `CONTRACTS`。以下是骨架，欄位細節可在任務 0 微調，
但微調後須 `--update` 並依 §8 處理。

```python
from decimal import Decimal
from enum import StrEnum
from typing import Literal
from pydantic import AwareDatetime, BaseModel, ConfigDict

class Chain(StrEnum):
    ETHEREUM = "ethereum"
    BITCOIN = "bitcoin"

class Provenance(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    source_api: str            # 例："etherscan_v2:txlist"
    fetched_at: AwareDatetime  # 擷取當下，UTC
    raw_ref: str               # 原始 JSON 的檔案路徑或雜湊，供稽核

class EvmTransfer(BaseModel):
    """以太坊的一筆價值移轉（主幣交易或 ERC-20 事件）。"""
    model_config = ConfigDict(frozen=True, extra="forbid")
    kind: Literal["evm"] = "evm"
    tx_hash: str                 # 小寫、0x 開頭
    log_index: int | None        # 代幣事件才有
    block_time: AwareDatetime    # UTC
    from_addr: str               # 小寫
    to_addr: str | None          # 建立合約時為 None
    asset_symbol: str            # 已清洗（見 llm-integration.md）
    asset_contract: str | None
    decimals: int
    amount_raw: str              # API 原始整數字串
    amount: Decimal              # amount_raw 依 decimals 換算，禁用 float
    provenance: Provenance

class BtcLeg(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    index: int
    address: str | None          # 非標準腳本可能沒有地址
    value_sat: int

class BtcTransaction(BaseModel):
    """比特幣是 UTXO 模型：多輸入、多輸出，不能硬套單一 from／to。"""
    model_config = ConfigDict(frozen=True, extra="forbid")
    kind: Literal["btc"] = "btc"
    tx_hash: str
    confirmed: bool
    block_time: AwareDatetime | None   # 未確認交易為 None
    inputs: list[BtcLeg]
    outputs: list[BtcLeg]
    provenance: Provenance

class Coverage(BaseModel):
    """資料涵蓋範圍。任何『最近 N 筆』都必須誠實說明實際涵蓋了什麼。"""
    model_config = ConfigDict(frozen=True, extra="forbid")
    requested: int
    returned: int
    complete: bool               # 分頁是否抓完、是否被上限截斷
    oldest: AwareDatetime | None
    newest: AwareDatetime | None
    notes: list[str]

class CaseBundle(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    case_id: str
    chain: Chain
    target_address: str
    transactions: list[EvmTransfer | BtcTransaction]
    coverage: Coverage

class Finding(BaseModel):
    """偵測規則的輸出。由程式產生，不經過 LLM。"""
    model_config = ConfigDict(frozen=True, extra="forbid")
    pattern: Literal["smurfing", "peel_chain", "rapid_aggregation", "pass_through"]
    tx_hashes: list[str]
    addresses: list[str]
    params: dict[str, str | int]  # 觸發時的實際參數（筆數、時間窗…），金額用字串
    score_contribution: int
    rule_version: str
    provisional: bool             # 閾值尚未經人類確認
```

比特幣的注意事項：**不得**把多輸入多輸出的交易硬轉成單一 from→to。圖譜若需要畫邊，必須用明確、有文件的 `edge_derivation`
方法，並在 UI 標示為「推導邊」。選用哪種推導方法屬於 SKILL.md §8 的決議事項。

## 4. 偵測規則介面

```python
class Detector(Protocol):
    name: str
    version: str
    def detect(self, bundle: CaseBundle, cfg: RuleConfig) -> list[Finding]: ...
```

- 規則是純函式：相同輸入永遠得到相同輸出，不讀時鐘、不打網路。
- 閾值放 `config/rules.toml`。agent 提出的暫定值要標 `PROVISIONAL = true`，並寫 ADR，由人類確認後才改成 `false`。
- 每個規則至少要有：命中案例、明顯不命中案例、剛好在閾值邊界的兩個案例（一個剛好命中、一個剛好不命中）。
- 規則只回報「符合此態樣的特徵」，用語遵守 SKILL.md §4-A。

## 5. Grounding 核對器

位置 `grounding/`。輸入 `CaseBundle` 與 LLM 的 `LLMExplanation`，輸出 `GroundingReport`。**純確定性程式，不呼叫 LLM，不修補輸入。**

對每一條 LLM 引用的證據（`EvidenceRef`）依序檢查：

| 檢查 | 不符時的判定 |
|---|---|
| `tx_hash` 存在於 `bundle.transactions` | `unsupported`：`tx_hash_not_in_data` |
| 若 `log_index` 或資產有指定，須對得到同一筆移轉 | `unsupported`：`transfer_not_found` |
| `from`、`to` 與資料完全一致（小寫比對） | `unsupported`：`address_mismatch` |
| 金額與資料完全相等（`Decimal`，**無容差**） | `unsupported`：`amount_mismatch` |
| 時間與資料相同（解析成 UTC datetime 後比對） | `unsupported`：`time_mismatch` |
| 引用的交易在 `coverage` 之外 | `out_of_scope` |
| BTC：地址須出現在該交易的輸入或輸出，金額須等於對應 leg 的 `value_sat` | 同上對應判定 |

此外，LLM 所有文字欄位中出現的 64 位 16 進位字串（TxHash 形式），**每一個**都必須存在於資料中，否則整段判為 `unsupported`
（防止「證據欄位正確、敘述裡卻另外編了一個雜湊」）。

處理結果：任何非 `verified` 的紅旗，在 UI 與 PDF 都標示「待人工複核」並列入「待確認事項」，不計入「已核對」；
規則引擎的 `Finding` 不受影響，仍照常顯示。

進階強化（需決議才採用）：要求 LLM 敘述中的數字一律用佔位符（例如 `{{fact:smurf_count}}`），由程式以已計算的事實代入，
敘述中出現未被佔位符涵蓋的數字就判為待人工複核。這能從根本消除「LLM 編數字」，代價是敘述較不自然。

## 6. Pipeline 與降級

`pipeline/` 依序執行：擷取 → 偵測 → LLM 解釋 → grounding → 圖譜 → 報告。任何一階段失敗都**降級而非崩潰**：

| 失敗點 | 降級行為 | 使用者看到 |
|---|---|---|
| 資料來源逾時或限流（重試後仍失敗） | 若已有部分資料，以 `complete=False` 繼續；否則中止並說明 | 明確的錯誤與涵蓋範圍 |
| `LLM_PROVIDER=none` 或 LLM 失敗 | 略過解釋，只用規則偵測結果 | 「LLM 解釋不可用，以下為規則偵測結果」 |
| grounding 有不符項目 | 該紅旗標待人工複核 | 待人工複核標記 |
| 圖譜或 PDF 失敗 | 其餘結果照常顯示 | 對應區塊的錯誤說明 |

`PipelineResult` 帶 `status` 與 `warnings`，UI 只依它畫面，不自己猜發生什麼事。

## 7. 圖譜與報告

- 圖譜節點顏色、邊的粗細由 `Finding` 與交易資料決定，**不由 LLM 決定**。節點標籤只用地址，不放未清洗的代幣名稱。
- 報告固定結構：案件摘要、異常態樣、交易佐證（TxHash）、資料來源與擷取時間、資料涵蓋範圍、待確認事項、簽核欄位；
  頁尾用 SKILL.md §4-A-2 的固定聲明。報告中所有數字來自 `CaseBundle` 與 `Finding`，不從 LLM 文字取數字。
- Jinja2 一律 autoescape，不使用 `|safe` 於任何鏈上或模型內容。

## 8. 契約版本與介面凍結

- `contracts/*.schema.json` 是 pydantic 模型的 JSON Schema 快照，`contracts/VERSION` 記錄版本號與全部 schema 的雜湊。
- 模型一變，`make contracts` 就失敗；人類確認要改時執行 `python scripts/check_contracts.py --update`，版本號自動加一，
  reviewer 會在 PR 看到 `contracts/` 的差異。
- 平行開發前先**凍結** `domain/` 的 v1：之後的變更需要 ADR、版本號變動，並通知所有進行中的分支。
- 欄位只增不改不刪是最安全的演進方式；真的要破壞性變更，先開 ADR 討論。

## 9. Golden 測試

`tests/golden/cases/<case_name>/` 每個案例包含 `bundle.json`（合成資料）與 `expected_findings.json`。

- 由 `tests/golden/generate.py` 以固定種子產生，確保可重現；不得放真實案件。
- 必備案例：每種態樣的典型命中、正常錢包（應無任何 Finding）、剛好在閾值邊界、資料不完整（`complete=False`）、
  BTC 多輸入多輸出。
- 對抗案例（給 grounding 與 LLM 測試用）：捏造的 TxHash、金額差一個最小單位、時間差一秒、地址大小寫混用、
  敘述中夾帶不存在的雜湊、代幣名稱含注入字串。
- 期望檔受保護（SKILL.md §4-D-20）。要改期望檔，PR 必須說明規則定義為何改變。
