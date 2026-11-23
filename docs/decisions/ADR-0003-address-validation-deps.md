# ADR-0003：引入 ETH／BTC 地址校驗函式庫（依 §7／§8 核准）

* **狀態**：Accepted（2026-11-23，經使用者依 `SKILL.md` §7／§8 核准）
* **相關規範**：`.agent/skills/tracecopilot-dev/SKILL.md` §7、§8；[ADR-0001-stack.md](ADR-0001-stack.md)

## 背景

`tracecopilot/ingest/` 須於送出 API 請求前驗證使用者輸入之鏈上地址，並於顯示時將以太坊地址格式化為 EIP-55 checksum。依 `SKILL.md` §8 決議表，不得手刻 Keccak-256／EIP-55、Base58Check 或 Bech32／Bech32m 密碼學演算法；而現有 `pyproject.toml` 尚無相應套件（Python 標準庫 `hashlib.sha3_256` 為 NIST SHA-3，非以太坊 Keccak-256）。

## 選擇（2026-11-23 `uv lock` 實鎖版本）

| 套件 | 實鎖版本 | 授權 | 用途與維護狀態 |
|---|---|---|---|
| `eth-utils` | `6.0.0` | MIT | ETH 地址驗證與 EIP-55 `to_checksum_address`／`is_checksum_address`（2026-03 發布，官方 Python Ethereum 生態套件） |
| `eth-hash[pycryptodome]` | `0.8.0`（`pycryptodome 3.24.1`） | MIT／BSD／Apache-2.0 | 提供 `eth-utils` 所需 Keccak-256 後端（2026-03 發布，支援 Python 3.12） |
| `base58` | `2.1.1` | MIT | BTC Legacy（P2PKH `1...`／P2SH `3...`）Base58Check 解碼與校驗（穩定成熟、零外部依賴） |
| `bech32m` | `1.0.0` | MIT | BTC SegWit v0（`bc1q...`，BIP-173）與 Taproot v1（`bc1p...`，BIP-350）校驗（2023-06 發布） |

## 被放棄的選項

* **手刻 Keccak-256 / Base58Check / Bech32 檢查**：容易出現邊界漏洞，且明文違反 `SKILL.md` §8 護欄。
* **原 `bech32` 套件（1.2.0，2020-02）**：不支援 BIP-350 Bech32m（Taproot `bc1p...` 地址）。
* **`web3.py`**：包含節點 RPC 等非 MVP 範圍重型依賴，違反 `SKILL.md` §2 禁令。
