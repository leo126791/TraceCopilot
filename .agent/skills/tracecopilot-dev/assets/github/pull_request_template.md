## 這個 PR 改了什麼

## 涉及的模組（一個 PR 只動一個模組）

## 驗證
- [ ] `make verify` 全綠（貼輸出摘要）
- [ ] 動到 `domain/`：已執行 `check_contracts.py --update`，並說明契約版本變動
- [ ] 動到 import：`make layers` 通過
- [ ] 新行為有測試，且包含至少一個負面案例

## 護欄檢查（沒有就寫「無」）
- [ ] 未觸碰 SKILL.md 第 4 節的禁區
- [ ] 未新增依賴（或已依第 7 節流程說明）
- [ ] 未修改 `tests/golden/expected/` 或 `contracts/`（或已說明理由）
- [ ] 閾值與用語決定若為暫定，已標 PROVISIONAL 並寫 ADR
