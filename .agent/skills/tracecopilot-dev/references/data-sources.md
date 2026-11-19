# 資料來源筆記（Etherscan V2、Blockstream Esplora）

**查證日期：2026-11-14**，來源為 Etherscan 官方文件與 Blockstream/esplora 的 `API.md`。
這是起點，不是終點：實作時要再對照官方文件，把你確認到的結果寫進專案的 `docs/api-notes.md` 並註明日期。
限額與條款會變，**限額數字只放設定檔，不散落在程式裡**。

**目錄**：1 Etherscan V2 ・ 2 Blockstream Esplora ・ 3 兩者共通的規則 ・ 4 Fixtures 與錄製

## 1. Etherscan API V2（以太坊）

| 項目 | 內容 |
|---|---|
| Base URL | `https://api.etherscan.io/v2/api` |
| 驗證 | 查詢參數 `apikey`（金鑰只來自環境變數） |
| 鏈別 | 必須帶 `chainid`；以太坊主網為 `1`。缺少或不支援會回錯誤。官方建議以 `https://api.etherscan.io/v2/chainlist` 取得清單，不要憑印象寫死 |
| 主幣交易 | `module=account&action=txlist&address=…&page=…&offset=…&sort=…` |
| ERC-20 轉帳 | `module=account&action=tokentx&address=…`（可選 `contractaddress`） |
| 免費層限速 | 官方文件目前寫約每秒 5 次。**設定檔預設值取保守的 3**，並以 token bucket 限流 |
| 超限訊息 | 會回 `message=NOTOK` 與限速相關訊息；視為可重試，指數退避 |

注意事項：

- 回應是 `status`／`message`／`result` 的封包。`status=0` 可能是「沒有資料」也可能是「錯誤」，**必須依 `message` 與 `result` 內容區分**，
  並用 fixtures 把兩種情況都固定下來，不要用「status 是 0 就當錯誤」或「當空結果」的單一假設。
- 某些鏈的免費額度是共用池，用完會被拒絕並提示重置時間。MVP 只用以太坊主網，但要把這類訊息對應成明確的「資料來源額度用盡」錯誤。
- `txlist` 與 `tokentx` 是兩個獨立請求，結果要合併並排序。同一個 TxHash 可能同時出現在兩者，也可能一個交易有多筆代幣事件，
  所以正規化後的唯一鍵是 `(tx_hash, log_index)`，不是只有 `tx_hash`。
- 地址一律轉小寫比對；顯示時才用 checksum 格式。
- 官方文件把「Powered by Etherscan」標示列為必要。實作前查證其條款，並在 UI 與報告頁尾放上標示。
- 分頁以 `page` 與 `offset` 控制。「最近 20～50 筆」用 `sort=desc` 並明確記錄實際抓到幾筆；
  抓不滿或被上限截斷時，`Coverage.complete=False`。

## 2. Blockstream Esplora（比特幣）

| 項目 | 內容 |
|---|---|
| Base URL | `https://blockstream.info/api` |
| 金額單位 | 一律是 satoshi（整數），不要轉成 float BTC |
| 地址交易 | `GET /address/:address/txs`：最多 50 筆未確認交易，加上前 25 筆已確認交易，新的在前 |
| 已確認分頁 | `GET /address/:address/txs/chain/:last_seen_txid`：每頁 25 筆；用上一頁最後一筆的 txid 取下一頁 |
| 未確認 | `GET /address/:address/txs/mempool`：最多 50 筆，無分頁 |

注意事項：

- 比特幣是 UTXO 模型。每個交易有多個 `vin`（含 `prevout`）與多個 `vout`，要分別解析成 `BtcLeg`，
  **不能**硬套單一 from／to（見 `architecture-and-contracts.md`）。
- 未確認交易沒有區塊時間，`BtcTransaction.block_time` 為 `None`；時間窗口類規則要明確決定如何處理它們。
- 抓「最近 N 筆」時，`/txs` 的第一頁包含未確認加已確認，要自己去重、排序，並記錄是否抓到足夠的已確認筆數。
- 公開端點可能限流。官方文件沒有給出明確數字，實作前自行確認，並保留退避重試。

## 3. 兩者共通的規則

- 所有 HTTP 呼叫都要有：timeout、有上限的重試（指數退避）、限流、明確的錯誤型別。
- 原始回應 JSON 要保存（本機、gitignore）並在 `Provenance.raw_ref` 留下參照，連同 `fetched_at`，供報告的「資料來源與擷取時間」使用。
- 分頁不完整、被截斷、重試用盡，都必須反映在 `Coverage`，不得默默回傳看似完整的結果。
- 時間：API 的時間戳一律轉成帶時區的 UTC datetime 儲存；UI 與報告才轉成 UTC+8（`Asia/Taipei`）。
- 金額：Ethereum 用 `amount_raw`（整數字串）加 `decimals` 算出 `Decimal`；Bitcoin 用整數 satoshi。永遠不經過 float。
- 清洗掉「零額釣魚交易」這類過濾規則要明確寫成可設定的規則，並在 `Coverage.notes` 記錄被過濾的筆數，不能悄悄丟資料。

## 4. Fixtures 與錄製

- 單元與整合測試只用 fixtures，以 `responses` 模擬 HTTP。
- fixtures 兩種來源：**合成資料**（優先），或對已公開地址錄製的**最小化快照**。後者必須在檔案旁註明來源 URL 與錄製日期，
  並移除與測試無關的欄位。不得放真實案件或被害人相關地址。
- 錄製動作屬於 `live` 範疇，由人類手動執行；agent 不得為了方便自己去打真實 API 來「看看回應長怎樣」之後把結果當事實寫進程式，
  要查就查官方文件，並把結果寫進 `docs/api-notes.md`。
- 每種已知的邊界情況都要有 fixture：無交易、剛好一頁、多頁、超限回應、`status=0` 的兩種含意、未確認交易、含多個代幣事件的單一交易。
