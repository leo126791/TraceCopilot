# 外部資料來源 API 查證筆記

本文件記錄 TraceCopilot 使用之公開區塊鏈 API 行為、限流、分頁與條款查證結果。
依 `SKILL.md` §7，所有實作均須對照官方文件或已錄製之 fixtures，並將確認結果與日期寫入本檔；限額數字一律置於設定檔，不得散落於程式碼中。

## 1. Etherscan API V2（Ethereum 與多鏈 EVM 主網）

* **最近查證日期**：2026-11-29（對照 `docs.etherscan.io/supported-chains` 官方 V2 多鏈與免費層支援規範；承襲 2026-11-14 基準）
* **Base URL**：`https://api.etherscan.io/v2/api`
* **驗證方式**：Query 參數 `apikey`，由環境變數 `ETHERSCAN_API_KEY` 載入，禁止寫入版控或日誌。
* **鏈別參數與多鏈設定（`config/evm_chains.toml`）**：
  * 必填 `chainid`（透過單一 Etherscan V2 API Key 切換多條 EVM 鏈）。
  * **免費層直接支援主網（Free Tier）**：Ethereum (`1`, `ETH`)、Polygon PoS (`137`, `POL`)、Arbitrum One (`42161`, `ETH`)、Linea (`59144`, `ETH`)、Scroll (`534352`, `ETH`)、Mantle (`5000`, `MNT`)。
  * **需付費方案主網（Paid Tier Only）**：BNB Smart Chain (`56`, `BNB`)、Base (`8453`, `ETH`)、OP Mainnet (`10`, `ETH`)、Avalanche C-Chain (`43114`, `AVAX`)。若以免費層金鑰呼叫上述付費鏈帳戶交易端點，API 會回傳 `status="0"`, `message="NOTOK"` 且 `result` 含 `"Free API access is not supported for this chain"`／`"upgrade your api plan"`，程式須攔截並轉為清楚之中文錯誤提示（不重試無效請求）。
  * 原生交易（`txlist`）之 `asset_symbol` 依 `config/evm_chains.toml` 對應主幣代號（如 Polygon 為 `POL`、BSC 為 `BNB`、Avalanche 為 `AVAX`、Mantle 為 `MNT`，其餘 L2／主網為 `ETH`，均為 18 位小數）。
* **主要端點**：
  * 主幣交易：`module=account&action=txlist&address=...&page=...&offset=...&sort=desc`
  * ERC-20 轉帳：`module=account&action=tokentx&address=...`（可選 `contractaddress`）
* **限流與重試**：
  * 官方免費層約每秒 5 次；設定檔預設值取保守的 `ETHERSCAN_RPS=3`，以 token bucket 限流。
  * 回應 `message=NOTOK` 且屬限速訊息時，以 `tenacity` 指數退避重試；額度用盡須對應成明確錯誤型別。
* **已知行為與邊界條件**：
  * 回應封包為 `{status, message, result}`；`status="0"` 同時可能是「無交易紀錄」或「API 錯誤」，必須檢查 `message` 與 `result` 區分並建立對應 fixtures。
  * `txlist` 與 `tokentx` 須合併排序，唯一鍵為 `(tx_hash, log_index)`。
  * 地址一律轉小寫比對，僅於 UI／報告顯示時轉 EIP-55 checksum。
  * 標示條款：Etherscan 官方文件將「Powered by Etherscan」列為必要標示（實作 UI 與報告頁尾前須再核對最新條款）。

## 2. Blockstream Esplora（Bitcoin 主網）

* **最近查證日期**：2026-11-14（承襲 `tracecopilot-dev/references/data-sources.md` 基準；實作 `ingest/` 前須再次核對 `Blockstream/esplora` `API.md`）
* **Base URL**：`https://blockstream.info/api`
* **金額單位**：一律為整數 `satoshi`（禁止轉為 `float` BTC）。
* **主要端點**：
  * 地址交易（含未確認與首批已確認）：`GET /address/:address/txs`（最多 50 筆未確認 + 前 25 筆已確認，新到舊）。
  * 已確認交易分頁：`GET /address/:address/txs/chain/:last_seen_txid`（每頁 25 筆，以前頁最後一筆 `txid` 續查）。
  * 未確認交易：`GET /address/:address/txs/mempool`（最多 50 筆，無分頁）。
* **已知行為與邊界條件**：
  * 比特幣採 UTXO 模型，每筆交易具多輸入（`vin[].prevout`）與多輸出（`vout[]`），須完整解析為 `BtcLeg`，不得壓扁成單一 `from`/`to`。
  * 未確認交易無區塊時間，`BtcTransaction.block_time` 必為 `None`。
  * 公開端點未明文公告固定速率上限，須保留保守限流與指數退避重試。

## 3. 共通稽核與測試規則

* 所有 HTTP 請求皆須具備 `timeout`、有上限指數退避重試、限流與明確錯誤型別，且僅允許於 `tracecopilot/ingest/` 內呼叫 `requests`（由 `make layers` 強制）。
* 原始回應 JSON 須保存於本機 `data/`（已列入 `.gitignore`），並於 `Provenance.raw_ref` 與 `fetched_at`（UTC）保留稽核追蹤。
* 分頁截斷、未抓滿或過濾規則（如零額釣魚過濾）皆須明確記載於 `Coverage.complete` 與 `Coverage.notes`。
* 單元與整合測試不得打真實網路（由 `tests/conftest.py` 強制攔截），改用 `responses` 搭配 `tests/fixtures/`；錄製真實公開地址快照僅能由人類手動執行。

## 4. NKUST IAI AI Hub（高科大 OpenAI 相容 LLM／Embedding／Reranker）

* **最近查證日期**：2026-11-24（由人類提供文件並實測端點驗證）
* **Base URL**：`https://www.iai.nkust.edu.tw/aihub/v1`
* **驗證方式**：標準 `Authorization: Bearer <API_KEY>`（透過 `openai` SDK 呼叫，僅限 `tracecopilot/llm/` 內 import；金鑰由使用者於 UI 輸入或本機 `.env` 提供，絕不寫死或入版控）。
* **已驗證端點與模型**：
  * 模型清單：`GET /v1/models`（回傳 12 個模型，含 `Furen-max`、`Furen-std`、`Furen-omni`、`Embedding`、`Furen-reranker`）。
  * 對話生成：`POST /v1/chat/completions`，預設採用高速穩定的 `Furen-std`（`nemotron-3-super-120b`，20 筆交易約 1.5s、50 筆／11 態樣重載約 15～24s 且 `all_verified=True`），並於 `config/models.toml` `allowed_models` 開放已查證之 `Furen-omni`（輕量快速）與 `Furen-max`（550B 深度推理）供側邊欄切換。
    * **已知邊界條件（2026-11-24 實測）**：(a) 伺服器端開啟 `response_format` 會觸發語法異常，故設 `use_response_format = false` 改由系統提示詞約束並嚴格 Pydantic 解析；(b) 預設開啟思考模式會耗盡 tokens 且卡頓數分鐘，故設 `disable_thinking = true`（`extra_body={"chat_template_kwargs": {"enable_thinking": False}}`）；(c) `Furen-max` 於 50 筆交易時容易超過 45 秒逾時，故日常預設採用 `Furen-std` 搭配 `max_input_items = 25`（優先保留觸發規則之交易並透明標示截斷）與壓縮 JSON 序列化。
  * 向量嵌入：`POST /v1/embeddings`，模型 `Embedding`（`bge-m3-embedding`，`encoding_format="float"`），回傳 1024 維浮點數向量。
  * 語意重排：`POST /v1/rerank`，模型 `Furen-reranker`，接受標準 `Authorization: Bearer` 標頭，回傳 `{"results": [{"index": int, "relevance_score": float, ...}]}`。
* **使用邊界**：`Embedding` 與 `Furen-reranker` 僅用於本機 AML 參考指引與已保存歷史案件之語意比對（輔助專責人員複核），**絕不**用於取代確定性規則計算或 `grounding/` 逐筆證據核對。


## 5. Etherscan V2 同地址多鏈快篩與官方公開跨鏈橋合約清單（2026-12-02 查證）

* **最近查證日期**：2026-12-02
* **同地址多鏈快篩（`probe_evm_multichain_activity`）**：
  * 針對同一個 EVM `0x` 地址，透過共用同一個 `RetryingHttpClient`（嚴格套用 `ETHERSCAN_RPS` token bucket 限流、逾時與指數退避重試），對 `config/evm_chains.toml` 中標示 `free_tier = true` 之主網（Ethereum `1`、Polygon PoS `137`、Arbitrum One `42161`、Linea `59144`、Scroll `534352`、Mantle `5000`）依序執行 `page=1&offset=5&sort=desc` 之輕量探測（`txlist` 與 `tokentx`）。
  * 單一鏈發生錯誤（例如臨時限速或使用者勾選付費層鏈但使用免費金鑰）時，將錯誤記載於該鏈 `error_note` 並優雅降級，不中斷其他鏈之探測結果。
* **離線官方公開跨鏈橋合約清單（`config/evm_bridges.toml`）**：
  * 僅收錄具官方開發者文件可查證之標準跨鏈橋合約（Polygon PoS `RootChainManagerProxy`／`ERC20PredicateProxy`、Arbitrum One `Bridge`／`Delayed Inbox`、Linea `L1MessageService`、Scroll `L1GatewayRouter`／`L1ScrollMessenger`、Mantle／OP Mainnet／Base `L1StandardBridge` 與 `L2StandardBridge`、Ronin Bridge `Mainchain Gateway Proxy`），並逐筆保留 `source_url` 與 `verified_on`。
  * 採純離線比對（零外部 API 呼叫），命中時僅輸出中性提示（「疑似與公開跨鏈橋合約互動，建議執行同地址多鏈快篩或切換目標鏈續追」），不自動斷定跨鏈對端收款身分。
