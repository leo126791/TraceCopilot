# 外部資料來源 API 查證筆記

本文件記錄 TraceCopilot 使用之公開區塊鏈 API 行為、限流、分頁與條款查證結果。
依 `SKILL.md` §7，所有實作均須對照官方文件或已錄製之 fixtures，並將確認結果與日期寫入本檔；限額數字一律置於設定檔，不得散落於程式碼中。

## 1. Etherscan API V2（Ethereum 主網）

* **最近查證日期**：2026-11-14（承襲 `tracecopilot-dev/references/data-sources.md` 基準；實作 `ingest/` 前須再次核對官方文件與條款）
* **Base URL**：`https://api.etherscan.io/v2/api`
* **驗證方式**：Query 參數 `apikey`，由環境變數 `ETHERSCAN_API_KEY` 載入，禁止寫入版控或日誌。
* **鏈別參數**：必填 `chainid`（Ethereum 主網為 `1`；清單可對照 `https://api.etherscan.io/v2/chainlist`）。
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
