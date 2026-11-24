# ADR-0007：接入 NKUST IAI AI Hub（`Furen-max` + `Embedding` + `Furen-reranker`）

- **日期**：2026-11-24
- **狀態**：已由人類核准並實施（依 `SKILL.md` §8 與 `references/llm-integration.md` §9）

## 背景

使用者提供高科大 IAI AI Hub（`https://www.iai.nkust.edu.tw/aihub/v1`）之 OpenAI 相容端點，並希望同時善用：
1. 大型語言模型 `Furen-max`（`nvidia-nemotron-3-ultra-550b-a55b`）作為紅旗證據輔助解釋提供者。
2. 向量模型 `Embedding`（`bge-m3-embedding`）與重排模型 `Furen-reranker`，補強 AML 參考指引與歷史相似案件之語意檢索能力。

## 決策

1. **新增 `iai` provider 並複用既有 `openai` SDK（零新依賴）**
   - 在 `config/models.toml` 新增 `[providers.iai]`，由設定檔管理預設高速模型 `model = "Furen-std"`、已查證清單 `allowed_models = ["Furen-std", "Furen-omni", "Furen-max"]`、`verified_on = "2026-11-24"`、`base_url`、`embedding_model = "Embedding"`、`reranker_model = "Furen-reranker"`、`use_response_format = false`、`disable_thinking = true` 與 `max_input_items = 25`（因 2026-11-24 實測 550B `Furen-max` 於 50 筆交易容易超過 45 秒逾時，而 `Furen-std` 於 50 筆／11 態樣重載仍可穩定完成並 100% 通過確定性證據核對）。
   - `OpenAILLMClient` 擴充支援可選 `base_url`、`provider_name`、`use_response_format` 與 `disable_thinking`；當 `use_response_format = false` 時，改將 JSON Schema 附於系統提示詞並以既有 Pydantic 嚴格解析＋單次修復重試確保輸出合法（因 2026-11-24 實測 `Furen-max` 開啟伺服器端 `response_format` 會觸發語法損毀），並於 `disable_thinking = true` 時傳遞 `extra_body={"chat_template_kwargs": {"enable_thinking": False}}` 避免推理 token 耗盡卡頓。
   - 所有 SDK 呼叫與 HTTP 傳輸（包含 `/v1/embeddings` 與 `/v1/rerank`）均透過 `openai.OpenAI` 執行，嚴格限制於 `tracecopilot/llm/` 內，維持 `make layers` 全綠且不引入任何新套件或向量資料庫。

2. **嚴格限定向量檢索範圍（不觸碰確定性規則與 Grounding）**
   - 鏈上交易明細、金額計算、時間窗口、可疑態樣偵測（`detect/`）與逐筆 `TxHash` 核對（`grounding/`）維持 100% 確定性演算法，絕不改由向量檢索處理。
   - 向量化（`Embedding`）與重排（`Furen-reranker`）僅用於「本機 AML 參考指引（`config/aml_references.toml`，標記 `PROVISIONAL`）」與「本機已保存案件（`data/cases/`）」之語意檢索，以純 Python 餘弦相似度＋重排序回傳輔助參考清單供專責人員複核。
   - 不改動 `domain/` 既有跨模組契約（`contracts/VERSION` 維持不變），檢索功能以獨立唯讀結果模型由 `pipeline/retrieval.py` 提供給 `ui/` 隨需觸發。

3. **金鑰與範圍紀律**
   - 本機金鑰僅存放於受 `.gitignore` 保護之 `.env`（絕不寫入受版控之 `config/*.toml`）；Streamlit 啟動時可自動從本機 `.env` 預帶預設金鑰與提供者（以密碼遮罩顯示，使用者亦可於工作階段手動修改覆寫），且絕不將金鑰印出或寫入案件 JSON。
   - 語音（`Asr`、`Speaker`）與生圖（`Pic-*`）超出鏈上金流鑑識專案範圍，不予接入。

## 被放棄的選項

- **引入 Chroma／FAISS／Qdrant 等外部向量資料庫**：違反 MVP「不引入資料庫」與最小依賴原則；本機參考條文與歷史案件規模僅數十至數百筆，純 Python 餘弦相似度搭配 `Furen-reranker` 即可直接檢索且零維運負擔。
- **把鏈上原始交易丟進向量庫做 RAG**：向量近似檢索無法保證精確數值加總與 100% `TxHash` 召回，會破壞可稽核性。
