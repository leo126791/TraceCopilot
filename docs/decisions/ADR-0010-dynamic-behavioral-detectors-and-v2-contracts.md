# ADR-0010：動態行為特徵偵測升級（零歷史新錢包大額吞吐雷達、30 日基準線突變與多層污點追蹤）及 v2 契約

- **日期**：2026-11-28
- **狀態**：已由人類依 `SKILL.md` §8 決議核准並實施

## 背景

傳統僅依賴靜態黑名單比對難以攔截尚未被通報之「免洗新錢包（Burner Wallet）」與「長期小額養號後突然大額轉運並沾染上游混幣／高風險來源」之地址。使用者要求並核准將系統升級為結合**動態行為特徵偵測**與**多層污點追蹤（Taint Analysis）**，並升級領域資料契約至 `v2` 使新偵測規則直接納入主風險分數加權、紅色圖譜標示、LLM 解釋與 STR 初審草稿 PDF。

## 決策

1. **升級資料契約至 `v2`（向下相容既有 `v1` 案件 JSON）**
   - `tracecopilot/domain/models.py` 中 `PatternName` 新增三項確定性行為態樣：`fresh_wallet_throughput`、`baseline_spike`、`baseline_spike_taint`。
   - `Coverage` 新增可選欄位 `first_seen_utc: AwareDatetime | None = None`（預設 `None`，既有 `v1` 案件與 Golden `bundle.json` 可無縫反序列化）。
   - 透過 `python scripts/check_contracts.py --update` 更新 `contracts/*.schema.json` 並將 `contracts/VERSION` 升至 `2`。

2. **特色 1：零歷史新錢包＋大額吞吐異常雷達（`FreshWalletThroughputDetector`）**
   - **真實首筆交易時間查證**：當 `Coverage.complete=True` 時直接取最早交易時間；當 Ethereum 分頁截斷（`complete=False`）時，由 `EtherscanClient.fetch_first_seen_utc` 以 `sort=asc&page=1&offset=1` 查證錢包歷史首筆交易時間寫入 `first_seen_utc`，防止高頻舊地址被誤判為新錢包；若截斷且無 `first_seen_utc` 則誠實不觸發（遵守 `SKILL.md` §4-C-16）。
   - **暫定閾值（`config/rules.toml`，`provisional = true`）**：錢包帳齡 `<= 24` 小時，且穩定幣（`USDT`/`USDC`/`DAI` 等）進出總額 `>= 10,000`（或主幣 `>= 5 ETH`／`>= 10,000,000 sat`），直接給予高風險加權 `+45`。

3. **特色 2：30 日行為基準線突變與多層污點追蹤（`BaselineSpikeTaintDetector` + `ingest/upstream.py`）**
   - **純函式基準線計算**：以目標地址最新已確認交易時間 $T_{\text{ref}}$ 為基準（不讀系統時鐘，維持純函式可重現性），比較過去 30 日（`[T_ref - 31d, T_ref - 24h)`，至少 3 筆）之 `Decimal` 平均交易金額與最近 24 小時單筆峰值；單筆達 `>= 10` 倍且逾最低門檻即判定為基準線突變。
   - **受限多層上游溯源（2～3 Hops）**：`enrich_bundle_with_upstream_hops` 依入金金額排序往上追溯每層關鍵上游來源（預設 Top-3、深度 2～3 層），嚴格控制免費層 API 請求預算，並依時間先後順序執行反向污點搜尋。
   - **合規用語與可追溯污染源（遵守 `SKILL.md` §4-A-2 & §4-A-4）**：嚴禁使用確定性身分指控（不稱「受污染人頭戶」或編造標籤），統一採用中性合規警示詞「**疑似基準線突變且上游涉混幣／高風險觀察地址（待人工複核）**」（加權 `+55`；若單純 10 倍突變未命中上游清單則觸發 `baseline_spike` 加權 `+25`）。高風險源嚴格限定於美國財政部 OFAC SDN 公開清單（含 Tornado Cash／Sinbad 混幣器等）、本機專責人員自訂觀察清單與 BTC 疑似 CoinJoin 等額混幣特徵。
   - **紅色視覺警示**：命中時將整條上游污染路徑之地址與 `TxHash` 寫入 `Finding`，使 PyVis 資金圖譜自動將污染鏈路節點與連線標為醒目紅色（`#dc2626`），並於介面頂端呈現紅色高風險警示卡。

## 被放棄的選項

- **無上限遞迴抓取所有上游 3 層對手交易**：在 Etherscan 3 RPS 限流下會造成數百次請求與長時間逾時；改採依入金規模排序之 Top-K 受限溯源兼顧精準度與即時性。
- **在偵測器內直接呼叫 `datetime.now()` 計算「今日」與「24 小時內」**：違反 `architecture-and-contracts.md` §4 純函式與離線測試可重現原則。
