# ADR-0012：離線公開跨鏈橋合約檢核與 Etherscan V2 同地址多鏈快篩

- **日期**：2026-12-02
- **狀態**：已採納（Accepted）

## 背景

鏈上可疑金流常透過跨鏈橋（Cross-chain Bridge）將資產自 Ethereum L1 轉往 Polygon、Arbitrum、Linea、Scroll、Mantle 等 EVM 網路以切斷單鏈追蹤視角。若系統僅查詢單一指定鏈，專責人員不易察覺：
1. 涉案地址是否曾與已知官方跨鏈橋合約發生入金／出金互動；
2. 同一個 `0x` 錢包地址是否已在其他 EVM 公鏈產生後續移轉活動。

## 決策

在不更動 `domain/` 跨模組契約（維持 `contracts/VERSION = 3`）且不引入任何新套件或第三方橋接追蹤 API（遵守 `SKILL.md` §4-B-9 白名單限制）的前提下，實作雙層跨鏈輔助能力：

1. **離線官方公開跨鏈橋合約檢核（`config/evm_bridges.toml` ＋ `detect_bridge_interactions`）**：
   - 僅收錄各公鏈官方文件明載之標準跨鏈橋合約地址（附 `source_url` 與查證日期），於 `tracecopilot/detect/forensics.py` 執行純離線確定性比對與 `Decimal` 金額加總，並納入數位證物包 `forensic_alerts_*.csv`。
2. **Etherscan V2 同地址多鏈活動快篩（`probe_evm_multichain_activity`）**：
   - 共用單一 `RetryingHttpClient`（遵守 `ETHERSCAN_RPS` 限流與重試），對免費層支援之 6 條 EVM 主網執行 `offset=5` 輕量探測，回傳各鏈近期交易筆數、涉及代幣、最新交易時間（UTC 儲存、UI 轉 UTC+8 顯示）與一鍵切換目標鏈深入分析按鈕。

## 放棄的選項

- **呼叫第三方跨鏈橋 Explorer API（如 LayerZero Scan／Socket／Wormhole API）**：違反 `SKILL.md` §4-B-9「只允許 Etherscan、Blockstream 與已設定的 LLM provider，不得將案件地址送往清單外服務」。
- **自動將不同鏈之交易合併進同一張單鏈 `CaseBundle`**：會破壞 `CaseBundle` 單鏈契約與小數位數／原生幣一致性，改以「跨鏈快篩提示 ＋ 一鍵切換目標鏈產出獨立稽核報告」維持證據邊界清晰。
