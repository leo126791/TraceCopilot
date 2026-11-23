# ADR-0002：可疑態樣偵測規則暫定定義與閾值（PROVISIONAL）

* **狀態**：Proposed / PROVISIONAL（2026-11-23，待人類專責人員審核確認）
* **相關規範**：`.agent/skills/tracecopilot-dev/SKILL.md` §4-A、§8；`references/architecture-and-contracts.md` §4、§9

## 背景

`tracecopilot/detect/` 須以純函式實作四種鏈上可疑態樣偵測規則（`smurfing`、`rapid_aggregation`、`pass_through`、`peel_chain`），並由規則引擎確定性計算風險分數（LLM 僅負責產出說明，不得覆寫分數）。依 `SKILL.md` §8，業務閾值屬於須由人類確認之決策，實作階段先於 `config/rules.toml` 標註 `provisional = true` 並於本 ADR 紀錄暫定定義與取捨。

## 選擇（暫定規則定義與參數）

所有比較皆採 `Decimal`（EVM）或整數 `satoshi`（BTC），禁用 `float`；時間窗口均採閉區間（`<=`），不讀系統時鐘；未確認之 BTC 交易（`block_time = None`）於時間窗口規則中略過並由 `Coverage` 呈現。

| 規則 | 暫定權重 | 暫定核心閾值（`config/rules.toml`） | 暫定判定定義 |
|---|---|---|---|
| `smurfing`（拆分打散） | `30` | `window_minutes = 60`、`min_tx_count = 4`、`min_unique_recipients = 4`、`min_single_amount_evm = "10"`、`min_single_sat_btc = 10000` | 同資產於 60 分鐘滑動窗內，目標地址轉出達 4 筆且分散至至少 4 個不同收款地址（排除零額／粉塵）。BTC 採目標出現在 `inputs` 且排除找零回目標自身之外部 `outputs`。 |
| `rapid_aggregation`（快速歸集） | `25` | `window_minutes = 60`、`min_tx_count = 4`、`min_unique_senders = 4`、`min_single_amount_evm = "10"`、`min_single_sat_btc = 10000` | 同資產於 60 分鐘滑動窗內，目標地址自至少 4 個不同來源地址收款達 4 筆。BTC 採目標出現在 `outputs` 且排除目標自身已在 `inputs` 之找零交易，計算不重複外部 `inputs` 地址。 |
| `pass_through`（快進快出） | `25` | `window_minutes = 30`、`min_total_amount_evm = "100"`、`min_total_sat_btc = 100000`、`min_out_to_in_ratio = "0.80"`、`max_out_to_in_ratio = "1.05"` | 同資產於 30 分鐘內，目標地址收款後旋即轉出，入帳總額達門檻且轉出／轉入比率落於 `[0.80, 1.05]`（避免把極小入帳誤判成大額提領之快進快出）。 |
| `peel_chain`（剝離鏈） | `30` | `min_hops = 3`、`max_hop_minutes = 60`、`min_retention_ratio = "0.50"`、`max_retention_ratio = "0.99"`、`min_initial_amount_evm = "100"`、`min_initial_sat_btc = 100000` | 依時間順序連續至少 3 跳，每跳間隔 `<= 60` 分鐘且下一跳金額維持於前一跳之 `50%～99%`（遞減剝離）。BTC 採每跳具至少 2 個輸出、保留主幹輸出延續至下一筆交易 `inputs`，不將 UTXO 壓扁為單一 `from→to`。 |

* **風險分數彙總**：`risk_score = min(100, sum(f.score_contribution for f in findings))`，無命中時為 `0`。
* **規則版本與暫定旗標**：每筆 `Finding` 皆由設定檔帶入 `provisional = true` 與偵測器 `version = "0.1.0"`。

## 被放棄的選項

* **由 LLM 直接判定態樣與風險分數**：無法重現且難以驗證邊界，違背 `SKILL.md` §8 預設決議。
* **將 BTC 多輸入多輸出強行壓扁成單一 `from→to`**：會扭曲 UTXO 找零與合併交易語意，違背 `references/architecture-and-contracts.md` §3。
* **以浮點數計算比率與金額門檻**：存在二進位精度誤差，違背 `SKILL.md` §4-C-15。
