# ADR-0009：進階鏈上鑑識分析、離線制裁比對、案件追問與標準化數位證據包

- **日期**：2026-11-24
- **狀態**：已由人類依 `SKILL.md` §8 決議核准並實施

## 背景

為補強鏈上可疑金流輔助複核系統於實務審查所需之視覺化與稽核功能，使用者核准在不破壞 `contracts/VERSION`（維持 v1 契約向下相容）之前提下，新增 7 項進階輔助複核能力：
1. 時間軸／資金流速時序圖（Timeline / Burst Chart，UTC+8）
2. 多維度交易過濾器（幣別、方向、最低金額、濾除零元／粉塵／投毒雜訊）
3. 地址投毒与零元／粉塵轉帳雜訊偵測（Address Poisoning / Zero-Value / Dusting）
4. 標準化數位證據包匯出（UTF-8 BOM CSV 明細 ＋ SHA-256 證物校驗清單 ＋ ZIP 打包）
5. 互動式案件統計追問（Case Q&A：確定性程式統計優先 ＋ Grounding 證據核對閘門）
6. 資金比例追蹤（Proportional / Haircut Flow Share）與 BTC 多輸入同源啟發式聚類（排除疑似 CoinJoin）
7. 官方公開制裁名單離線比對（美國財政部 OFAC SDN 公開地址 ＋ 本機自訂觀察清單）

## 決策

1. **維持 v1 資料契約凍結**
   - `tracecopilot/domain/` 與 `contracts/*.schema.json` 維持 v1 不變，既有保存於 `data/cases/*.json` 之案件可直接載入並即時套用新鑑識分析模組。
2. **確定性推導方法與暫定閾值管理（`config/forensics.toml`）**
   - 粉塵門檻與首尾同碼長度（預設前後各 4 碼）及 CoinJoin 排除門檻統一集中於 `config/forensics.toml`，並標註 `provisional = true` 待專責合規人員確認。
   - 資金比例追蹤採**按金額比例法（Proportional / Haircut）**，全程使用 `Decimal` 精確計算，禁用 `float`。
   - BTC 聚類採**多輸入共同簽章啟發式（Common-Input-Ownership）**，並先排除疑似 CoinJoin（多輸入且多筆等額輸出）交易；所有輸出均明確標示啟發式依據，絕不改寫原始 UTXO 結構或推斷真實身分。
3. **純離線官方公開清單比對（`config/ofac_sdn.toml` + `data/custom_watchlist.json`）**
   - 嚴格遵守 `SKILL.md` §4-B-9（不將案件地址送往清單外第三方網路服務）：比對完全於本機離線執行，預載項目皆附美國財政部 OFAC SDN 官方公報日期與來源網址，並允許分析師於本機 `data/custom_watchlist.json`（受 `.gitignore` 保護）手動新增觀察地址。
   - 命中時僅以中性合規用語提示「供專責人員複核比對，系統不自動認定」。
4. **確定性統計優先 ＋ 證據核對閘門之案件追問（`llm/qa.py` + `grounding/verifier.py`）**
   - 遵守 `SKILL.md` §4-C-12 與 §4-C-13：所有金額加總、對手排序、密集時段均先由 Python 確定性計算並直接顯示（`LLM_PROVIDER=none` 時仍可完整問答）。
   - 當啟用 LLM 輔助敘述時，模型輸出之 `CaseQAAnswer` 必須通過 `grounding/verifier.py` 的逐筆 `EvidenceRef` 與內文 64 位雜湊核對後，才可標示為「已核對回答」；否則一律降級標示為「待人工複核」並僅保留確定性統計數據。

## 被放棄的選項

- **直接擴充 `Finding.pattern` 列舉並升級 `contracts/VERSION` 至 v2**：會影響既有 golden 期望檔與已存 v1 案件相容性；以獨立鑑識報告模型呈現能兼顧模組清晰度與零破壞性。
- **即時連線外部制裁 API 查詢地址**：違反「不得將案件地址送往清單外第三方服務」與離線可重現原則。
