# ADR-0011：Etherscan API V2 多鏈 EVM 擴充與 v3 資料契約

- **狀態**：已採納（經使用者依 `SKILL.md` §8 決議核准）
- **日期**：2026-11-29

## 背景

實務鏈上金流追查中，同一組 `0x` 私鑰控制之外部帳戶（EOA）常跨多條 EVM 公鏈（如 Polygon、Arbitrum、BNB Smart Chain、Base、OP Mainnet、Linea 等）移轉穩定幣（USDT／USDC）與原生代幣。本系統原已採用 Etherscan API V2 統一端點（`https://api.etherscan.io/v2/api`），僅將 `chainid` 預設為 `1`（Ethereum 主網）。使用者決議採「路線 A」擴充多鏈 EVM 追查能力，無須引入新第三方套件或額外 API 服務。

## 決策

1. **集中式 EVM 鏈別設定檔（`config/evm_chains.toml`）**：
   - 依 2026-11-29 查證之 Etherscan V2 官方文件，收錄免費層直接支援之 6 條主網（Ethereum `1`、Polygon PoS `137`、Arbitrum One `42161`、Linea `59144`、Scroll `534352`、Mantle `5000`）與 4 條常見需付費金鑰之主網（BNB Smart Chain `56`、Base `8453`、OP Mainnet `10`、Avalanche C-Chain `43114`），明確標記 `free_tier` 與各鏈原生代幣代號（`ETH`、`POL`、`BNB`、`AVAX`、`MNT`）。
   - 當免費層金鑰呼叫需付費方案之 `chainid` 時，Etherscan V2 回傳 `Free API access is not supported for this chain`；`ingest/etherscan.py` 直接轉譯為可讀性高之中文說明錯誤，不進行無效退避重試。
2. **`v3` 資料契約（向後相容）**：
   - `CaseBundle.chain` 維持 `Chain.ETHEREUM`（代表 EVM 帳戶模型家族）與 `Chain.BITCOIN`（代表 UTXO 模型），確保既有偵測規則、離線 OFAC／自訂觀察清單（同 `0x` 地址跨 EVM 鏈共用比對）、證據核對與圖譜零破壞重用。
   - 於 `CaseBundle` 新增選填欄位 `evm_chain_id: int | None = None` 與 `evm_network: str | None = None`，並執行 `python scripts/check_contracts.py --update` 升版至 `contracts/VERSION` `version: 3`。舊版 `v1`／`v2` 案件 JSON 載入時預設為 `None`（視為 Ethereum 主網 `chainid=1`）。
   - 非 Ethereum 主網（`chain_id != 1`）之預設 `case_id` 採用 `evm<chain_id>-<addr[:8]>`（`chain_id == 1` 維持 `eth-<addr[:8]>`），避免同一 `0x` 地址在不同 EVM 鏈之調查存檔互相覆蓋；跨頁歷史關聯邊（Bridge Transactions）亦僅於相同 `evm_chain_id` 間補齊。

## 捨棄的替代方案

- **為每條 EVM 鏈新增獨立 `Chain` 列舉值（如 `Chain.POLYGON`、`Chain.ARBITRUM`）**：會迫使所有判斷帳戶模型 vs UTXO 模型之模組與 `ofac_sdn.toml` 重複展開多組枚舉，卻無任何帳本結構差異。
- **不修改 `CaseBundle` 契約而僅寫入 `Coverage.notes`**：無法在圖譜點擊「調查此地址」、上下頁瀏覽與載入歷史案件時精確還原所屬 `chainid`。
