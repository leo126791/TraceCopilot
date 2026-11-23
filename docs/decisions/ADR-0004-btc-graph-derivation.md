# ADR-0004：比特幣（UTXO）圖譜構圖方式（`utxo_tx_hub`）

* **狀態**：Accepted（2026-11-23，經使用者依 `SKILL.md` §8 核准）
* **相關規範**：`references/architecture-and-contracts.md` §3、§7；`SKILL.md` §2、§4-A-4、§4-B-10、§8

## 背景

比特幣採 UTXO 模型，單筆交易可同時具備多個輸入（`vin`）與多個輸出（`vout`），不同於以太坊帳戶模型的單一 `from → to` 移轉。`references/architecture-and-contracts.md` §3 禁止將多輸入多輸出交易硬轉成單一 `from → to`，並要求圖譜的 `edge_derivation` 方式經 §8 決議並明確標示。

## 選擇

採用 **交易中繼節點二分圖（`edge_derivation = "utxo_tx_hub"`）**：

* 每筆 `BtcTransaction` 建立一個交易中繼節點 `tx:<tx_hash>`（方塊形狀，標籤為交易雜湊前綴）。
* 每個輸入 leg 建立有向邊 `input_addr → tx:<tx_hash>`；每個輸出 leg 建立有向邊 `tx:<tx_hash> → output_addr`（無地址腳本如 `OP_RETURN` 以 `<non-standard-script>` 節點呈現）。
* 所有 BTC 邊均標記 `edge_derivation = "utxo_tx_hub"`、`derived = True`、虛線樣式（`dashes = True`），並於邊 `title` 與 `GraphMetadata.legend_items` 明示「UTXO 關聯邊（推導檢視）」。
* 圖譜節點顏色與邊寬完全由 `CaseBundle` 與 `Finding` 確定性計算（`Decimal.adjusted()` 對數級距，零 `float`、不由 LLM 決定）；節點標籤僅顯示地址或交易前綴，所有工具提示經白名單清洗與 `html.escape` 跳脫。

## 被放棄的選項

* **輸入輸出全配對有向邊（`utxo_derived_pairs`）**：$M$ 輸入配 $N$ 輸出會產生 $M \times N$ 條推導邊，易造成「某輸入直接支付某輸出」的視覺誤解且在大筆合併交易中造成圖譜爆炸。
* **硬壓扁成單一 `from → to`**：違反 `references/architecture-and-contracts.md` §3，扭曲 UTXO 找零與多方輸入事實。
