# ADR-0001：TraceCopilot 技術棧鎖定與任務 0 骨架基準

* **狀態**：Accepted（2026-11-22）
* **相關規範**：`.agent/skills/tracecopilot-dev/SKILL.md` §2、§3、§8

## 背景

TraceCopilot 由多位成員與多個 agent 分批平行開發。為避免模型 SDK、相依套件與介面契約漂移，任務 0 須建立統一的專案骨架、分層規則（`import-linter`）、JSON Schema 契約快照（`contracts/`），並將鎖定的依賴寫入 `uv.lock` 納入版控。

## 選擇

### 1. 核心技術棧與 `uv.lock` 版本紀錄（2026-11-22 解析，Python 3.12.16 / uv 0.13.8）

| 套件 | SKILL.md 基準（2026-11-14） | `uv.lock` 實鎖版本（2026-11-22） | 差異說明 |
|---|---|---|---|
| `streamlit` | 1.67.0 | 1.67.0 | 一致 |
| `requests` | 2.34.2 | 2.34.2 | 一致 |
| `tenacity` | 9.1.x | 9.1.4 | 一致（避開 9.2.x 以相容 `google-genai`） |
| `pandas` | 3.1.1 | 3.1.1 | 一致 |
| `pydantic` | 2.14.3 | 2.14.4 | 相容範圍內 patch 升級 |
| `networkx` | 3.7 | 3.7 | 一致 |
| `pyvis` | 0.3.2 | 0.3.2 | 一致 |
| `jinja2` | 3.1.6 | 3.1.6 | 一致 |
| `weasyprint` | 70.0 | 70.0 | 一致 |
| `google-genai` | 3.3.0 | 3.6.1 | 相容範圍（`>=3.3,<4`）內 minor 升級 |
| `openai` | 3.51.0 | 3.57.0 | 相容範圍（`>=3.51,<4`）內 minor 升級 |
| `python-dotenv` | 1.2.4 | 1.2.4 | 一致 |
| `pytest` / `pytest-cov` | 9.2.0 / 7.1.0 | 9.2.0 / 7.1.0 | 一致 |
| `responses` | 0.26.3 | 0.26.3 | 一致 |
| `ruff` | 0.17.5 | 0.17.6 | 相容範圍內 patch 升級 |
| `mypy` | 2.4.1 | 2.4.1 | 一致 |
| `import-linter` | 2.16 | 2.17 | 相容範圍（`>=2.16,<3`）內 minor 升級 |

* **Ruff 排除設定**：`ruff 0.17.6` 預設會檢查與格式化 Markdown 內程式碼區塊；為避免改動唯讀的 `.agent/` skill 模板，於 `pyproject.toml` `[tool.ruff]` 加上 `extend-exclude = [".agent"]`，所有專案程式碼、腳本與測試均維持原嚴格規則。

### 2. WeasyPrint 與中文字型環境查證（2026-11-22）

* 本機環境（Windows + MSYS2 `C:\msys64\ucrt64\bin` Pango/Cairo 系統庫）已實測 `weasyprint 70.0` 可正常匯入並輸出含繁體中文 HTML 之 `%PDF-1.7`（12,060 bytes）。
* 後續實作 `report/` 與設定 CI 時，仍須依 §8 預設值將 `Noto Sans CJK TC` 字型檔與授權隨 repo 內嵌於 `tracecopilot/report/fonts/`，並於 CI 安裝 Pango 系統套件，確保跨作業系統 PDF 排版一致。

### 3. 地址格式驗證候選函式庫查證（待 §7／§8 核准後引入 `ingest/`）

依 §8 決議表「不手刻密碼學地址檢查」，於 2026-11-22 查證 PyPI 候選成熟套件（任務 0 尚未寫入 `pyproject.toml`，將於 `ingest/` PR 依 §7 新增依賴流程提報核准）：

* **ETH（keccak / EIP-55）**：`eth-utils` `6.0.0`（MIT）搭配 `eth-hash` `0.8.0`（MIT）與 `pycryptodome`（BSD／Public Domain／Apache-2.0）。
* **BTC（Base58Check / Bech32）**：`base58` `2.1.1`（MIT）與 `bech32` `1.2.0`（MIT）。

## 被放棄的選項

* **Web 框架（Flask / FastAPI / Django）**：MVP 為單人本機輔助複核原型，Streamlit 已涵蓋 UI 與圖譜內嵌，避免額外前後端維護成本。
* **LLM 編排框架（LangChain / LlamaIndex）**：抽象層重、版本變動頻繁，不利確定性 schema 解析與 grounding 控制，改採薄 `LLMClient` adapter。
* **第二套 PDF 引擎（reportlab）**：統一由 Jinja2 + WeasyPrint 產出，減少樣式與維護分裂。
* **自架節點 / `web3.py` / 資料庫（Redis、SQL、Celery）**：超出 MVP 唯讀公開 API 與本機 JSON 範圍。
