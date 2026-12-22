# Ingridge OS × AtgreSQL Integration Contract (`v0.1.0`)

**Governance:** `HOLD` | `HUMAN_ONLY`  
**R028 Audit Closure Reference:** `r028_remediation_closure/R028_SHA256SUMS.txt` (`SHA256: f546a4250a4f3ac6de3a35238f2c7c67de7375f0273908f3785e3a558c2fbb44`)  
**Canonical Engine Reference:** `Yamrail/atgresql` (`v0.1.0` @ `01893fee8f49a385083bba0f852e2c2fd8663d29`, `SPDX: PostgreSQL`)  
**Integration Adapter License:** `Apache-2.0` (strict out-of-process boundary; `0` crate linking)

## 1. Process & Wire Contract (English — Primary)
- **Mode A (Edge / Local LLM IPC):** Strict NDJSON over `stdin`/`stdout` (or UDS/Named Pipe). Exit code boundary `{0, 10, 11, 12, 13}`. `verify_checksum=true` mandatory.
- **Mode B (Federated / Zetaris Connector):** PostgreSQL Wire Protocol v3.0 (`TCP_NODELAY`, coalesced response buffer). Unsupported SQL returns `SQLSTATE 0A000`; unbounded results exceeding `16 MiB` return `SQLSTATE 53200` (`TRIP_RESULT_BUFFER_EXCEEDED = 212`) with `0` partial rows exposed.
- **Snapshot Pinning:** OS kernel `flock(LOCK_SH / LOCK_EX|LOCK_NB)` (Linux) / `LockFileEx` (Windows) prevents live-reader segment reclamation and eliminates orphan-pin deadlocks.
- **Grounding Loop Guard:** `yr-gates` enforces token-bucket rate limiting and `CIRCUIT_OPEN -> exit 13` on retry storms.

## 2. 日本語要約（Secondary — 副次要約）
Ingridge OS（`Apache-2.0`）と AtgreSQL 単体（`PostgreSQL License`）は厳格なプロセス外境界（Mode A: Strict NDJSON IPC / Mode B: PG Wire v3）で分離結合します。`verify_checksum=true`・`16 MiB` 有界出力（超過時 `exit 11` / `SQLSTATE 53200`）・OS カーネルファイルロックによるスナップショット保護・`yr-gates` 終了コード `{0, 10, 11, 12, 13}` は R028 監査閉塞マニフェスト（`f546a425...`）で実証封印済みです。
