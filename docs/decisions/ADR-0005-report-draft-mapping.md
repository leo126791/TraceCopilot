# ADR-0005：STR 初審草稿報告結構、暫定欄位對照與字型策略

* **狀態**：Proposed / PROVISIONAL（2026-11-23，待專責人員確認法規對照欄位與字型檔）
* **相關規範**：`.agent/skills/tracecopilot-dev/SKILL.md` §2、§4-A、§4-B-10、§4-C-12、§8；`references/architecture-and-contracts.md` §7；`references/llm-integration.md` §4

## 背景

`tracecopilot/report/` 須以 Jinja2 + WeasyPrint 產出供專責人員複核之「欄位對照初審草稿 PDF」。依規範，本系統不得宣稱符合主管機關正式 STR 格式、不得自動送件、不得讓 LLM 自行編造法規條文編號，且未通過 `grounding/` 核對之 LLM 文字不得寫入報告。

## 選擇

1. **固定七段草稿結構與固定頁尾**：
   * 固定包含：案件摘要、異常態樣、交易佐證（TxHash）、資料來源與擷取時間、資料涵蓋範圍、待確認事項、簽核欄位。
   * 每一頁固定頁尾與文件尾段皆強制輸出：`內部輔助文書，非正式申報，須經專責人員複核`。
   * Ethereum 案件頁尾固定加註 `Powered by Etherscan`（依 `SKILL.md` §8 預設條款提示）。
2. **嚴格 Grounding 閘門**：
   * 當 `explanation` 存在但 `grounding` 為 `None` 時，拒絕寫入任何 LLM 原文並列入「待確認事項」。
   * 僅 `verdict == "verified"` 之紅旗敘述顯示於「已核對」；任何非 `verified` 紅旗或摘要不呈現為已核對敘述，統一標註「待人工複核」並彙整至「待確認事項」。
   * 所有金額、筆數與時間一律直接取自 `CaseBundle` 與 `Finding`（UTC 轉 `Asia/Taipei` UTC+8 顯示），不從 LLM 文字抽取數字。
3. **態樣對照表（`config/typology_reference.toml`，PROVISIONAL）**：
   * 由程式依 `Finding.pattern` 查表帶入中性中文名稱與待確認編號，避免 LLM 幻覺引用法條。
4. **模板安全與中文字型**：
   * Jinja2 一律開啟 `autoescape=True`，模板禁用 `|safe`。
   * 若 `tracecopilot/report/fonts/` 內置入 `Noto Sans CJK TC`（`.otf`／`.ttf`）字型檔，CSS `@font-face` 會自動優先內嵌；未置入前暫以系統 CJK 字型回退（`Noto Sans CJK TC` → `Microsoft JhengHei` → `PingFang TC` → `sans-serif`）。正式 CI／交付前須將 `Noto Sans CJK TC` 字型檔連同 OFL 授權納入 `tracecopilot/report/fonts/`。

## 被放棄的選項

* **引入第二套 PDF 引擎（reportlab）**：違反 `SKILL.md` §2 單一引擎約束。
* **允許未核對 LLM 敘述直接印入報告並加小字免責**：違反 `SKILL.md` §4-C-12「未通過 grounding 核對前，不得顯示、不得寫入報告」。
* **於程式中寫死特定主管機關申報書表法條編號**：違反 `SKILL.md` §4-A-3 與 §8（法規用語與欄位對照須經專責人員確認）。
