---
name: tracecopilot-dev
description: >-
  TraceCopilot（AI 輔助鏈上可疑金流鑑識與 AML 通報平臺）的開發規範與護欄。只要任務碰到這個專案的程式碼
  ——Etherscan／Blockstream 資料擷取、可疑態樣偵測規則、LLM 解釋與 TxHash 證據核對（grounding）、
  NetworkX／PyVis 圖譜、STR 初審草稿 PDF、Streamlit 介面、測試、依賴、CI、LLM／API 串接——就必須先讀本
  skill，即使使用者沒有提到「規範」或「護欄」。內容包含鎖定的技術棧與版本、必跑的測試與驗證指令
  （make verify）、禁區清單、LLM 整合規則，以及「何時必須停下來問人」。
  Development guardrails for the TraceCopilot repo: pinned stack, verification commands, forbidden zones,
  LLM integration rules.
---

# TraceCopilot 開發規範

本專案會由多位成員、多個 agent 分批開發。這份文件的每一條規則，都對應下面這張表裡一個真實會發生的整合問題。
遇到規則看起來擋路時，先想它在防哪一格，再決定是照做還是停下來問人，不要自己繞過去。

| 整合風險 | 護欄 | 由什麼擋下 |
|---|---|---|
| 模型或 SDK 版本漂移，昨天能跑今天壞 | 鎖版本、模型名稱只放設定檔、LLM 只經過一個 adapter | `uv.lock`、`config/models.toml`、`make layers` |
| LLM 回傳格式變了、不是合法 JSON | 嚴格 schema 解析、最多重試一次、失敗就降級成「僅規則偵測」 | pydantic、負面測試 |
| LLM 編造 TxHash／金額 | 由獨立的確定性程式逐筆核對，不符就標「待人工複核」 | `grounding/`、對抗性 golden 測試 |
| 鏈上資料夾帶提示注入（代幣名稱、備註） | 當資料不當指令、輸入清洗、輸出不信任 | `llm/sanitize.py`、注入測試 |
| 某模組的介面被悄悄改掉，其他人整合失敗 | JSON Schema 契約 + 版本號 + 分層 import 規則 | `make contracts`、`make layers` |
| 為了讓測試過而改測試、放寬閾值 | 測試與 golden 檔受保護，修改須說明 | PR 檢查表、停下來問人條件 |
| CI 偶發失敗（打到真實 API／模型） | 單元測試禁網路、LLM 用 FakeLLM | `tests/conftest.py` 網路防護 |
| 寫出企劃書沒承諾的功能或數字 | 範圍與用語禁區 | §1、§4 |

## 1. 專案範圍

**一句話**：使用者輸入一個鏈上地址，系統抓取最近 20～50 筆上下游交易，以規則偵測異常態樣，由 LLM 產生附
TxHash 的繁體中文解釋，經獨立程式核對證據後，繪製資金流向圖譜，並產出供專責人員複核的 STR 初審草稿 PDF。

- **MVP 鏈別**：Ethereum（ETH 與 ERC-20，如 USDT／USDC）與 Bitcoin。**Tron 不在 MVP**，沒有決議不要碰。
- **定位**：輔助複核工具。系統不自動核定、不自動送件、不宣稱符合任何機關的正式申報格式。
- **非目標**：即時監控、地址身分識別或標籤資料庫、自動申報、發送交易、多使用者帳號與權限、資料庫（MVP 用本機 JSON）。
- **成功標準**：以可操作原型與測試紀錄為準。UI、報告、文件中**不得**出現未經實測的效能或效益數字
  （例如「N 秒完成」「縮短 95%」「降低 80% 成本」）。企劃書已刻意拿掉這些說法，程式不能再寫回去。

目前專案處於**規劃階段，尚無程式碼**。第一個任務一定是 §3 的任務 0（建立骨架），之後才做功能。

## 2. 技術棧鎖定

版本基準於 2026-11-14 從 PyPI 查證，並已用 `assets/` 的檔案實際執行過 `uv lock`、`make setup`、`make verify` 確認可解析且全數通過。
`pyproject.toml` 用相容範圍，**實際版本由 `uv.lock` 固定並提交進版控**。任務 0 產生的 lock 應落在下表版本；
若解析出不同版本，把原因寫進 `docs/decisions/`。

**依賴衝突是真實會發生的事**：上述驗證過程中就遇到 `google-genai` 與最新版 tenacity 互相排斥。遇到無法解析時，
不要硬壓版本或換掉套件，依 §7 流程回報衝突內容。

| 領域 | 選擇 | 版本基準 | 備註 |
|---|---|---|---|
| 語言 | Python | 3.12 | `requires-python = ">=3.12,<3.13"` |
| 套件管理 | uv | 0.13.x | 一律 `uv sync --frozen`，不要用裸 `pip install` |
| 介面 | Streamlit | 1.67.0 | 圖譜用 `streamlit.components.v1.html` 內嵌 |
| 資料擷取 | requests／tenacity | 2.34.2／9.1.x | 所有呼叫必須有 timeout、重試、限流。tenacity 刻意不用最新的 9.2.x：`google-genai` 要求 `tenacity<9.2.0`，兩者同時鎖會無法解析 |
| 資料處理 | pandas | 3.1.1 | 3.x 是新主版號，別照搬 2.x 時代的範例，行為不確定就寫測試確認 |
| 資料模型 | pydantic | 2.14.3 | 所有跨模組資料都是 pydantic 模型 |
| 圖譜 | networkx／pyvis | 3.7／0.3.2 | `MultiDiGraph`；pyvis 久未更新，只用 `Network.from_nx` 與基本功能 |
| 報告 | Jinja2／WeasyPrint | 3.1.6／70.0 | **唯一** PDF 引擎，不要同時引入 reportlab |
| LLM SDK | google-genai／openai | 3.3.0／3.51.0 | 可選套件（extras），**只能在 `tracecopilot/llm/` 內 import** |
| 設定 | python-dotenv | 1.2.4 | 金鑰只來自環境變數 |
| 測試 | pytest／pytest-cov／responses | 9.2.0／7.1.0／0.26.3 | HTTP 用 `responses` 模擬 |
| 品質 | ruff／mypy／import-linter | 0.17.5／2.4.1／2.16 | 見 §3 |

**不得引入的替代方案**（要換須走 §8）：Flask／FastAPI／Django、LangChain／LlamaIndex 類框架
（抽象層重、版本變動快、難做確定性檢核，直接用 SDK 加自己的 adapter）、資料庫／Redis／Celery／docker-compose、
web3.py 與節點 RPC（企劃書的設計是只用公開 API、不自架節點）、任何遙測或分析 SDK。

WeasyPrint 需要系統層函式庫（Pango 等，以官方安裝文件為準），且中文 PDF 需要內嵌 CJK 字型。
這兩件事在任務 0 就要確認每個人與 CI 的環境都能產出 PDF，不要等到最後一週才發現。

## 3. 指令契約：這些指令才是「完成」的定義

骨架由 `assets/` 內的檔案建立。**所有任務結束前都必須跑 `make verify` 並且通過**，PR 要貼輸出摘要。

| 指令 | 做什麼 | 何時跑 |
|---|---|---|
| `make setup` | `uv sync --frozen --all-extras` | 初次或 lock 變動後 |
| `make lint` | `ruff check` 加 `ruff format --check` | 隨時 |
| `make typecheck` | `mypy tracecopilot`（strict） | 隨時 |
| `make layers` | `lint-imports`：分層、SDK 與網路庫的使用邊界 | 動到 import 時必跑 |
| `make contracts` | 比對 `contracts/*.schema.json` 與 pydantic 模型 | 動到 `domain/` 時必跑 |
| `make secrets` | 掃描金鑰、私鑰、被追蹤的 `.env` | 提交前 |
| `make test` | `pytest -m "not live"`，覆蓋率門檻 80% | 隨時 |
| `make test-golden` | 只跑偵測規則的 golden 案例 | 動到 `detect/` 或 `grounding/` 時 |
| `make verify` | lint、typecheck、layers、contracts、secrets、test 全部 | **每個任務結束前** |
| `make live-smoke` | 打真實 API 與 LLM 的冒煙測試 | **只有人類要求才跑**，agent 不得自行執行 |
| `make run` | 啟動 Streamlit | 手動檢視 |

`make verify` 失敗時，**修程式，不要修測試**。只有在測試本身確實寫錯時才能改測試，且要在 PR 說明為什麼錯。
環境缺東西導致指令跑不起來時（例如缺系統函式庫），不得略過該步驟，回報並說明缺什麼。

### 任務 0：建立骨架（所有功能任務的前置條件）

1. 把 `assets/` 複製到 repo 對應位置：`Makefile`、`pyproject.toml`、`scripts/`、`tests/conftest.py`，
   `env.example` 改名為 `.env.example`、`gitignore` 改名為 `.gitignore`、`github/pull_request_template.md` 放到 `.github/`。
2. 依 `references/architecture-and-contracts.md` 建立套件骨架：`tracecopilot/{domain,config,ingest,detect,llm,grounding,graph,report,pipeline,ui}/`
   各放 `__init__.py`（import-linter 需要每一層都存在）。
3. 實作 `domain/` 的資料模型與 `domain/registry.py`（契約註冊表），然後 `python scripts/check_contracts.py --update` 產生 `contracts/`。
4. `uv lock`、`make setup`、`make format`、`make verify` 在空骨架上全部通過（新寫的程式先 `make format` 再驗證）。
5. 寫 `docs/decisions/ADR-0001-stack.md`，記錄本 skill 的技術棧鎖定與日期；建立 `docs/api-notes.md`（見 §7）。
6. 提交並標記 `bootstrap`。

## 4. 禁區清單

每一條後面的括號是理由。理由比條文重要：遇到條文沒涵蓋的情境，用理由判斷，拿不準就停下來問。

### A. 定位與用語

1. **不得自動核定或自動送件。** 不寫任何會把資料送給主管機關、調查局或寄出 email 的程式。（企劃書的核心承諾是人工複核。）
2. **不得使用確定性指控用語**（「洗錢者」「犯罪者」「確認洗錢」）。UI、報告、日誌、prompt 一律用「疑似」「可疑」「提示」。報告固定頁尾：「內部輔助文書，非正式申報，須經專責人員複核」。
3. **不得宣稱符合特定機關的正式 STR 格式。** 只能說「欄位對照的初審草稿」。（正式格式與核定程序須由合格人員確認。）
4. **不得顯示或推斷真實身分，不得內建或編造地址標籤。** 沒有可靠且可追溯的標籤來源時，不得把某地址標成「某交易所」「詐騙集團」；
   啟發式只能輸出「集中歸集地址（啟發式）」之類的中性描述，並標明依據。
5. **不得加入企劃書範圍外的功能**（Tron、即時監控、凍結建議、自動報案…）而不經 §8 決議。

### B. 資安與隱私

6. **不得接觸私鑰、助記詞、簽名、發送交易、錢包連線。** 本系統對區塊鏈是唯讀的。
7. **不得提交或印出任何金鑰。** `.env` 不入版控；日誌不記金鑰，也不記完整 prompt（只記長度與雜湊）。
8. **測試、fixtures、文件不得含真實案件或被害人資料。** fixtures 只能是（a）合成資料，或（b）已公開地址的最小化快照，並註明來源與日期。
9. **不得把地址或案件資料送到清單外的服務。** 只允許 Etherscan、Blockstream 與已設定的 LLM provider。
10. **不得對含鏈上或模型內容的字串使用 `unsafe_allow_html=True`；Jinja2 必須開 autoescape。** 代幣名稱、備註都是攻擊者可控的輸入。
11. **不得對外部資料使用 `eval`／`exec`／`pickle.loads`／`subprocess(shell=True)`。**

### C. LLM 與資料完整性

12. **LLM 輸出未通過 grounding 核對前，不得顯示、不得寫入報告。**
13. **不得讓 LLM 做程式能算的事**（加總金額、時間差、筆數、去重）。數字由程式算好，再交給 LLM 敘述或直接渲染。
14. **不得把模型名稱、價格、速率限制寫死在程式裡，也不得猜測模型 ID。** 一律來自 `config/models.toml`，且 `verified_on` 由人類填寫。
15. **不得用 float 表示金額，不得用不帶時區的 datetime。** 金額用 `Decimal` 加原始整數字串；時間一律 UTC 儲存、UTC+8 顯示。
16. **不得截斷或抽樣資料卻不標示。** 分頁沒抓完必須標 `complete=False`，並在 UI 與報告上顯示涵蓋範圍。
17. **grounding 核對器不得呼叫 LLM，也不得「自動修補」不符的證據。** 不符就標「待人工複核」。
18. **不得為了讓測試過而放寬核對容差或偵測閾值。** 閾值是業務判斷，改它要走 §8。

### D. 工程紀律

19. **不得刪除、跳過、弱化測試**（`skip`、`xfail`、放寬斷言）來通過 verify。
20. **`tests/golden/expected/` 與 `contracts/*.schema.json` 受保護。** 修改須在 PR 說明理由，契約變更須透過 `--update` 讓 `contracts/VERSION` 一起變。
21. **不得跨層 import、不得循環依賴。** 以 `make layers` 為準。
22. **不得新增或升級依賴而不走 §7 流程。**
23. **不得大範圍使用 `# type: ignore`／`# noqa`。** 單行使用須附理由。
24. **單元測試不得有真實網路呼叫。** 需要真實呼叫的測試標 `@pytest.mark.live`，只由人類手動跑。
25. **不得 force-push、`--no-verify`、直接推 main。**

## 5. LLM 與模型整合規則（摘要）

細節與程式骨架在 `references/llm-integration.md`，動到 `llm/`、prompt、或 provider 切換前先讀。

- 唯一入口是 `LLMClient` 介面（`generate_structured`）。provider 實作放在 `llm/providers/`，其他模組只認介面。
- provider 與模型由 `LLM_PROVIDER`、`LLM_MODEL` 環境變數與 `config/models.toml` 決定。`LLM_PROVIDER=none` 時系統必須能跑完整流程（僅規則偵測，不產生 LLM 解釋）。
- 輸入給 LLM 的只有**清洗過的正規化交易欄位**，不含其他資料，筆數有上限。
- 輸出用 JSON Schema 約束並以 pydantic 嚴格解析；解析失敗最多帶錯誤訊息重試一次，仍失敗就降級。
- prompt 放在 `llm/prompts/` 並有版本號；改 prompt 必須重跑 golden 與對抗測試。
- 測試一律用 `FakeLLMClient`，並包含對抗案例（捏造 TxHash、金額不符、缺證據、注入字串）。

## 6. 每個任務的工作流程

1. 讀相關的 reference；確認任務落在**單一模組**內。要跨模組，先提契約變更（§8）。
2. 先寫會失敗的測試（含至少一個負面案例），再實作最小改動。
3. `make verify` 全綠。動到 `domain/` 就跑 `make contracts`，動到 import 就跑 `make layers`。
4. 有取捨就寫一則 `docs/decisions/ADR-XXXX-*.md`（一頁以內：背景、選擇、被放棄的選項）。
5. 提交格式用 Conventional Commits（例：`feat(ingest): paginate Etherscan txlist`）；分支 `feat/<模組>-<簡述>`。
6. PR 描述必須包含：改了什麼、`make verify` 輸出摘要、是否碰到契約或禁區（沒有就寫「無」）。

**一個 PR 只動一個模組**（加上它的測試）。多個 agent 平行開發時，小而單一的 PR 是避免整合地獄最便宜的方法。

## 7. 外部資料與新依賴

**外部 API 行為不要憑記憶。** 查官方文件，或看已錄製的 fixtures，並把確認結果與日期寫進 `docs/api-notes.md`。
起點在 `references/data-sources.md`（Etherscan V2 與 Blockstream Esplora，已於 2026-11-14 查證）。
免費層限額會變，限額數字只能放設定檔，不能散落在程式裡。

**新增或升級依賴的流程**：PR 說明必須含用途、為何現有套件不夠、授權、最近維護狀態；`uv lock` 後
`make verify` 全綠；主版號升級另外跑 `make test-golden`。未經核准不得合併。

## 8. 必須停下來問人的情況

遇到下列任一項，**停下來提問或在 PR 標記待決議**，不要自己選：

- 要改 `contracts/` 的 schema，或需要新增跨模組的資料欄位
- 動到禁區清單裡的任何一條，或不確定是否動到
- 新增、升級、替換依賴；切換 LLM provider 或模型
- 決定偵測規則的閾值與定義（例如「幾分鐘內、幾個新地址算拆分打散」）— agent 可提出**暫定值**，
  但必須在設定檔標註 `PROVISIONAL` 並寫進 ADR，由人類確認
- 法規用語、STR 欄位對照內容
- 需要真實資料才能繼續，或任何會把資料送到第三方的動作
- `make verify` 因環境原因無法執行

### 待團隊決議（在決議前使用下列預設值，並在 PR 標註）

| 議題 | 預設值 | 原因 |
|---|---|---|
| 風險分數來源 | 由規則引擎計算並顯示；LLM 只產生說明，不覆寫分數 | 分數可重現、可測試。企劃書寫的是 LLM 評分，若要照做須決議並補驗證 |
| LLM provider | adapter 同時支援 Gemini 與 OpenAI，MVP 先實作 Gemini | 企劃書架構層指定 Gemini |
| 地址格式驗證 | ETH 用成熟的 keccak／EIP-55 函式庫，BTC 用成熟的 base58／bech32 函式庫，不自己手刻密碼學檢查 | 手刻容易錯；套件版本於任務 0 查證後寫入 ADR |
| PDF 中文字型 | Noto Sans CJK TC，字型檔隨 repo 附授權 | 避免各人環境字型不同導致 PDF 不一致 |
| 案件資料保存 | 本機 `data/cases/` JSON，進 `.gitignore` | MVP 不引入資料庫 |
| Etherscan 標示 | UI 與報告頁尾加「Powered by Etherscan」，實作前查證其條款 | Etherscan 官方文件列為必要標示 |

## 參考檔案

| 檔案 | 何時讀 |
|---|---|
| `references/architecture-and-contracts.md` | 建骨架、動 `domain/`、新增模組、寫偵測規則或 grounding 核對器 |
| `references/llm-integration.md` | 動 `llm/`、prompt、provider 切換、寫 LLM 相關測試 |
| `references/data-sources.md` | 動 `ingest/`、處理分頁、限流、比特幣 UTXO 解析 |
| `assets/` | 任務 0 複製骨架檔案 |
