# TraceCopilot — AI 輔助鏈上可疑金流鑑識與 STR 初審複核系統

> **定位聲明**：本系統為**內部輔助複核工具**，不自動核定、不自動送件、不推斷真實身分、不宣稱符合特定主管機關之正式申報格式。所有輸出均須經專責合規／鑑識人員複核簽核。

TraceCopilot 支援輸入 **Ethereum（ETH 與 ERC-20，如 USDT／USDC）** 或 **Bitcoin（UTXO 主網）** 地址，自動擷取最近 20～50 筆上下游交易、以確定性規則偵測異常金流態樣、由 LLM 產生附 `TxHash` 佐證之繁體中文紅旗說明，並強制經過**獨立確定性證據核對閘門（Grounding Gate）**逐筆檢驗後，繪製互動式資金流向圖譜、時間軸流速圖與產出供人工複核之 **STR 初審草稿 PDF** 及 **SHA-256 標準化數位證據包**。

---

## 核心功能一覽

| 模組領域 | 已實作功能 |
|---|---|
| **雙模型鏈上擷取（`ingest/`）** | 支援 Ethereum（Etherscan API V2：`txlist` + `tokentx` 合併去重）與 Bitcoin（Blockstream Esplora UTXO 多輸入／多輸出），內建 Token Bucket 限流、指數退避重試、截斷完整度標示（`complete=False`）與 `Provenance` 雜湊稽核紀錄 |
| **確定性態樣偵測（`detect/`）** | 內建 4 大洗錢紅旗態樣：**拆分打散（Smurfing）**、**快速歸集（Rapid Aggregation）**、**快進快出（Pass-Through）**、**剝皮鏈（Peel Chain）**；風險分數 100% 由確定性規則計算，可重現、可稽核 |
| **進階鏈上鑑識分析（`detect/forensics.py`）** | 1. **地址投毒／零元轉帳／粉塵雜訊偵測**（首尾同碼模仿地址識別）<br>2. **按金額比例法（Proportional / Haircut）** 上下游與二跳流量佔比（全程 `Decimal` 計算）<br>3. **BTC 多輸入同源啟發式聚類**（Common-Input-Ownership，自動排除疑似 CoinJoin 等額輸出交易）<br>4. **純離線公開制裁清單比對**（內建附官方公報日期之美國財政部 OFAC SDN 公開清單 ＋ 本機自訂觀察清單，零第三方網路外洩） |
| **LLM 解釋、語意檢索與案件追問（`llm/` + `grounding/`）** | 支援 `none`（純規則離線可跑）、高科大 `iai`（含 `Embedding` + `Furen-reranker` 本機 AML 指引與相似歷史案件檢索）、`gemini`、`openai`；鏈上代幣符號先經提示注入清洗（`sanitize.py`），LLM 輸出與互動式案件統計追問（Case Q&A）均必經 `grounding/` 零容差核對 `TxHash`、金額與 UTC 時間，未通過者一律攔截並標示「**待人工複核**」 |
| **互動圖譜、時序流速與多維過濾（`graph/` + `ui/`）** | 放射狀／力導向切換、重複邊合併、點擊節點與邊明細檢視器、一鍵向下跳轉追查、上下頁無延遲瀏覽歷程、高頻地址跨頁歷史橋接邊保留、本機人工自訂地址標籤、UTC+8 時間軸資金流速柱狀圖（15 分鐘／每小時／每日峰值定位）與多維度過濾器 |
| **初審報告與數位證據包（`report/` + `pipeline/`）** | Jinja2（強制 `autoescape`）+ WeasyPrint 產出 STR 初審草稿 PDF；一鍵匯出防公式注入之 Excel 相容 UTF-8 BOM CSV 明細表、鑑識警示 CSV 與 **SHA-256 數位證物校驗清單（`.txt` / `.zip`）** |

---

## 10 層架構與依賴邊界

由 `import-linter`（`make layers`）與 `contracts/VERSION`（`make contracts`，目前為 `v1` 共 14 份 JSON Schema 契約）強制鎖定單向分層，確保 `detect/` 與 `grounding/` 在結構上絕不呼叫外部模型或網路：

```mermaid
flowchart TD
    UI["tracecopilot.ui (Streamlit 介面與純顯示 ViewModels)"] --> PIPE["tracecopilot.pipeline (流程編排、降級處理、證據包與本機儲存)"]
    PIPE --> INGEST["tracecopilot.ingest (Etherscan V2 / Blockstream HTTP 擷取)"]
    PIPE --> DETECT["tracecopilot.detect (確定性規則、比例追蹤、BTC 聚類、投毒與離線清單)"]
    PIPE --> LLM["tracecopilot.llm (LLMClient 介面、清洗、Prompt 與語意檢索)"]
    PIPE --> GROUND["tracecopilot.grounding (確定性零容差證據核對閘門)"]
    PIPE --> GRAPH["tracecopilot.graph (NetworkX MultiDiGraph + PyVis 圖譜)"]
    PIPE --> REPORT["tracecopilot.report (Jinja2 Autoescape + WeasyPrint PDF)"]
    INGEST --> DOMCFG["tracecopilot.domain | tracecopilot.config (Pydantic v1 契約與設定載入)"]
    DETECT --> DOMCFG
    LLM --> DOMCFG
    GROUND --> DOMCFG
    GRAPH --> DOMCFG
    REPORT --> DOMCFG
```

---

## 快速開始（本機開發環境）

### 1. 環境需求
- **Python**：`3.12`（`>=3.12,<3.13`）
- **套件管理**：[`uv`](https://docs.astral.sh/uv/)（`0.13.x`，一律使用 `uv.lock` 鎖定版本）
- **WeasyPrint 系統函式庫**（產出 PDF 草稿所需）：
  - **Ubuntu / Debian**：`sudo apt-get install -y libpango-1.0-0 libpangocairo-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-noto-cjk`
  - **macOS（Homebrew）**：`brew install pango`
  - **Windows（MSYS2 UCRT64）**：安裝 `mingw-w64-ucrt-x86_64-pango` 並將 `C:\msys64\ucrt64\bin` 加入 `PATH`

### 2. 安裝與設定
```bash
# 安裝鎖定版本與所有 LLM 選用套件
make setup

# （選用）複製環境變數範本至本機 .env（受 .gitignore 保護，絕不入版控）
cp .env.example .env
```
> 若本機 `.env` 已填入 `ETHERSCAN_API_KEY` 與 `LLM_PROVIDER`／`LLM_API_KEY`，啟動網頁時會自動帶入並以密碼遮罩顯示；若未設定 `.env`，亦可直接於網頁左側欄手動輸入金鑰（或以 `LLM_PROVIDER=none` 執行純確定性規則分析）。

### 3. 執行驗證與啟動系統
```bash
# 執行完整品質閘門（lint + mypy --strict + import-linter + contracts + secrets + pytest 覆蓋率 >= 80%）
make verify

# 執行確定性規則 Golden 測試案例
make test-golden

# 啟動 Streamlit 網頁介面（預設 http://localhost:8501）
make run
```

---

## 標準開發指令契約（`Makefile`）

| 指令 | 說明 |
|---|---|
| `make setup` | `uv sync --frozen --all-extras` 安裝完整鎖定依賴 |
| `make format` | 執行 `ruff format` 與 `ruff check --fix` |
| `make lint` | 檢查程式碼風格與排版 |
| `make typecheck` | 執行 `mypy tracecopilot`（`strict = true`） |
| `make layers` | 執行 `lint-imports` 驗證 10 層架構與 SDK／HTTP 隔離邊界 |
| `make contracts` | 驗證 `contracts/*.schema.json` 與 `domain/registry.py` 一致性 |
| `make secrets` | 掃描追蹤檔案是否誤含金鑰或 `.env` |
| `make test` | 執行離線單元／整合測試（`tests/conftest.py` 強制阻斷真實網路），覆蓋率門檻 80% |
| `make test-golden` | 執行 `tests/golden/` 合成測試基準案例 |
| `make verify` | 一次執行上述全部品質閘門 |
| `make live-smoke` | **僅限人類手動執行**：使用真實 API 金鑰對公開地址執行端對端冒煙測試 |

---

## 線上展示與雲端部署

- **GitHub Pages 靜態展示頁**：位於 [`site/`](site/index.html)，由 [`.github/workflows/pages.yml`](.github/workflows/pages.yml) 自動部署（內嵌合成測試案例產出之互動式 Ethereum／Bitcoin PyVis 圖譜與範例 PDF，不含任何真實案件或個人資料）。
- **Streamlit Community Cloud**：根目錄已備妥 [`streamlit_app.py`](streamlit_app.py)、[`.python-version`](.python-version)、[`packages.txt`](packages.txt) 與由 `uv.lock` 匯出之 [`requirements.txt`](requirements.txt)，可直接綁定儲存庫部署。

---

## 合規、安全與待簽核說明

1. **暫定參數（`PROVISIONAL`）**：[`config/rules.toml`](config/rules.toml)、[`config/forensics.toml`](config/forensics.toml)、[`config/typology_reference.toml`](config/typology_reference.toml) 與 [`config/aml_references.toml`](config/aml_references.toml) 中之閾值與參考條文目前標記為 `PROVISIONAL = true`，正式投產前須由機構專責合規人員確認簽核。
2. **數值與時區**：所有金額全程以 `Decimal` 與原始最小單位整數字串處理（禁用 `float` 表示金額）；時間一律以帶時區之 UTC 儲存，並於介面與報告轉為 `Asia/Taipei`（`UTC+8`）顯示。
3. **資料來源標示與免責聲明**：
   - Ethereum 鏈上資料擷取標示：`Powered by Etherscan`
   - 固定頁尾聲明：`內部輔助文書，非正式申報，須經專責人員複核`
