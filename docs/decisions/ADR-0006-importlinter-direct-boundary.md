# ADR-0006：`import-linter` 禁止外部套件契約啟用 `allow_indirect_imports`

* **狀態**：Accepted（2026-11-23）
* **相關規範**：`references/architecture-and-contracts.md` §2、`pyproject.toml` `[tool.importlinter]`

## 背景

在實作 `tracecopilot/pipeline/` 串接各中間層（`ingest`、`detect`、`llm`、`grounding`、`graph`、`report`）時，`make layers`（`import-linter 2.17`）對兩條 `type = "forbidden"` 契約回報違規：

* `pipeline.runner -> llm -> llm.providers.gemini -> google`（以及 `openai`）
* `pipeline.runner -> ingest -> ingest.http -> requests`

原因為 `import-linter` 的 `forbidden` 契約預設檢查**傳遞性（indirect）** import 路徑；一旦上層編排模組 `pipeline`（及日後的 `ui`）合法呼叫 `ingest` 與 `llm`，就會因 `ingest` 內部使用 `requests`、`llm` 內部使用 `google`/`openai` 而被誤判違規（任務 0 骨架階段尚未產生該路徑）。

## 選擇

於 `pyproject.toml` 的兩條 `forbidden` 契約（`LLM SDKs only inside llm` 與 `Network client only inside ingest`）加上 `allow_indirect_imports = true`：

* **護欄強度未削弱**：任何非 `llm/` 模組仍嚴禁直接 import `openai` 或 `google`；任何非 `ingest/` 模組仍嚴禁直接 import `requests`。
* **中間層與底層之隔離仍由第一條契約結構性保證**：`Layered architecture` 契約禁止 `report | graph | grounding | detect | domain | config` 彼此或向上 import `llm` 與 `ingest`，因此 `grounding`、`detect` 等模組在結構上仍完全無法觸及 LLM SDK 或 `requests`。

## 被放棄的選項

* **將 `pipeline` 與 `ui` 自 `source_modules` 移除**：會讓 `pipeline` 或 `ui` 得以直接 import `requests`／`openai`／`google`，削弱邊界防護。
* **透過動態 `importlib` 規避靜態分析**：屬於繞過護欄的反模式，明文違背 `SKILL.md` 開發原則。
