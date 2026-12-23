# Architecture Overview / アーキテクチャ概要 (v0.5.0-r005)

**Author / Copyright**: Takehiro Otsu / YamRail  
**License**: Apache-2.0 | **Claim Boundary**: Proof of static identity and fail-closed detection of degradation / 静的同一性の証明と劣化の Fail-closed 検知

---

## 1. End-to-End Deterministic Pipeline / 決定論的パイプライン全体構造

```text
                ┌──────────────────────────────────────────────────────────┐
                │   Human Gate (HITL) — Sole Decision & Approval Authority │
                │   人間ゲート — 価値判断・鍵管理・承認・最終採択の唯一主体   │
                └───────────────────────┬────────────────────────▲─────────┘
                                        │ Policy / Rollback      │ Advisory / Receipts
                                        ▼                        │ (authority_effect: NONE)
[External Inputs / CAD / Files]                                  │
   │                                                             │
   ├─► 1. yr-utf8-geom      (AVX2+scalar UTF-8, NUL/CRLF/Bidi)   │
   ├─► 2. yr-bandog         (3-stage JSON / ZIP bomb / XXE)      │
   ├─► 3. yr-cad-quarantine (DXF/P21/SFC/JWW + injection guard)  │
   ▼                                                             │
[Pre-Boot & Fleet Control / 起動前検証・制御]                      │
   ├─► 4. mcaf-router       (Fleet router, GENKA, HITL sign-off) │
   ├─► 5. yr-env-gate       (N-01: manifest + snapshot gate)     │
   ▼                                                             │
[OS-Isolated Execution & Audit Ledger / OS隔離監督・監査台帳]       │
   ├─► 6. yr-gen-supervisor (RO bundle, Linux/Win isolation,     │
   │                         atomic rollback on fault)           │
   ├─► 7. factory-gate      (Campaign budget + N-02 hash chain)  │
   ▼                                                             │
[Monitoring, Numeric Gates & Control Board / 監視・盤面]           │
   ├─► 8. yr-gates          (122 deterministic rules)            │
   ├─► 9. yr-calc-gate      (Safety factor, stress, budget, prob)│
   ├─►10. yr-cvss4          (DISPLAY_GRADE CVSS v4.0 sensor)     │
   ├─►    board-dag R003    (Severity FSM, fence, publish gate)──┤
   ▼                                                             │
[Public Release Egress Quarantine / 出口公開検疫]                  │
   └─►11. yr-pub-quarantine (12 rules, SHA-256 non-echo) ────────┘
```

---

## 2. Layer & Module Responsibilities / 各レイヤーおよびモジュール責務

### Stage 1: Ingress Quarantine / 入口検疫
1. **`yr-utf8-geom` (`crates/yr-utf8-geom`)**
   - **EN**: Strict RFC 3629 UTF-8 validation (overlong encodings, UTF-16 surrogates, `> U+10FFFF`) plus NUL, CRLF, C0/DEL control characters, and Unicode Bidi control rejection. Features x86_64 AVX2 fast path with scalar parity verification.
   - **JA**: RFC 3629 準拠の厳格 UTF-8 検証（過長エンコード・UTF-16 サロゲート・`U+10FFFF` 超遮断）および NUL・CRLF・制御文字・Bidi 制御文字の拒否。x86_64 AVX2 高速経路とスカラー参照経路の完全一致を検証済み。
2. **`yr-bandog` (`crates/yr-bandog`)**
   - **EN**: 3-stage deterministic file quarantine: Stage 1 text/UTF-8 hygiene, Stage 2 strict JSON (duplicate keys, nesting depth, Bidi), Stage 3 pure-Rust ZIP Central Directory inspection (zip bombs, path traversal, Unix symlinks, embedded macros) and XML XXE / active script blocking.
   - **JA**: 3 段階の決定論的ファイル搬入検疫。Stage 1 文字コード衛生、Stage 2 厳格 JSON（重複キー・深度・Bidi）、Stage 3 純粋 Rust ZIP 中央ディレクトリ解析（ZIP ボム・パストラバーサル・symlink・マクロ）および XML XXE / スクリプト遮断。
3. **`yr-cad-quarantine` (`crates/yr-cad-quarantine`)**
   - **EN**: Pre-ingress quarantine for CAD drawings (DXF, STEP P21, SXF SFC, JWW). Enforces balanced sections, EOF markers, finite coordinate values (blocking NaN/Inf), JWW version check, and prompt-injection / Bidi filtering on annotation text.
   - **JA**: CAD 図面（DXF / STEP P21 / SXF SFC / JWW）の搬入前検疫。セクション整合・EOF 終端・有限座標値（NaN/Inf 遮断）・JWW バージョン検査・図面注記内のプロンプト注入および Bidi 制御遮断を強制。

### Stage 2: Pre-Boot Control & Audit Ledger / 起動前検証・監査台帳
4. **`mcaf-router` (`crates/mcaf-router`)**
   - **EN**: Deterministic fleet router, GENKA budget accounting, HITL sign-off verifier (`CASE_DECISION`, `TWO_PERSON`, `SOLO_TWO_STEP`), and `ACCOMPANY`/`REFUSE` mode machine.
   - **JA**: Fleet 層の決定論的ルーター、GENKA 計算、HITL 署名検証、および `ACCOMPANY`/`REFUSE` 状態機械。
5. **`yr-env-gate` (`prototypes/yr-env-gate`)**
   - **EN**: Pre-boot environment manifest gate (N-01). Verifies artifact SHA-256 digests, deterministic decode profile (`temperature == 0.0`, `prefix_cache == false`), and live `runtime_snapshot` match before emitting `boot_eligible: true`.
   - **JA**: 起動前環境マニフェスト強制ゲート（N-01）。アーティファクト SHA-256・デコード条件（`temperature == 0.0`, `prefix_cache == false`）・実測 `runtime_snapshot` の完全一致を検証し、通過時のみ `boot_eligible: true` を発行。
6. **`factory-gate` (`.` root)**
   - **EN**: Campaign-level parent budget ledger, spec dedup, lease sweep, Ed25519/HMAC-SHA256 signed authority, freeze/thaw workflow, and N-02 hash-chained generation audit ledger (`generation_id`, `previous_generation_id`, `environment_manifest_sha256`, `isolation_profile`).
   - **JA**: キャンペーン親予算台帳・仕様 dedup・リース監視・Ed25519/HMAC 署名検証・凍結/解凍稟議に加え、世代遷移と環境ハッシュを連鎖記録する N-02 監査台帳を提供。

### Stage 3: OS-Isolated Supervisor & Atomic Rollback / OS 強制隔離・原子ロールバック
7. **`yr-gen-supervisor` (`prototypes/yr-gen-supervisor`)**
   - **EN**: Manages Read-Only immutable generation bundles (`artifacts/`, `oracles/`, `rules/`, `env_manifest.yaml`), probes live host snapshots, invokes `yr-env-gate`, isolates the inference worker via Linux namespaces + `setpriv` or Windows JobObject + kernel locks + ACLs, runs BC-D01 fixed oracles and BC-D02 invariants, and performs atomic `current -> previous` rollback on any failure.
   - **JA**: 不変 Read-Only 世代束を管理し、実測スナップショット生成・`yr-env-gate` 強制・Linux/Windows OS 権限分離下での推論起動・BC-D01 固定オラクル/BC-D02 不変条件検査を実行。異常時は推論プロセス強制終了・揮発区画破棄・`current -> previous` 原子切戻し・N-02 台帳追記を自動実行。

### Stage 4: Deterministic Monitoring, Display Sensors & Control Board / 決定論監視・センサー・盤面
8. **`yr-gates` (`crates/yr-gates`)**
   - **EN**: Deterministic rule registry covering mathematical bounds, safety DAGs, sandbox boundary checks, and syntax sets with monotonic exit precedence.
   - **JA**: 数値境界・安全 DAG・サンドボックス境界・構文集合を評価する決定論ルールエンジン群。
9. **`yr-calc-gate` (`crates/yr-calc-gate`)**
   - **EN**: Fail-closed engineering and budget calculation checkpoint (safety factor, allowable stress, dimensional tolerance, checked `u128` budget ceiling, probability distribution bounds, strict unit matching; rejects NaN/Inf/div-by-zero/overflow).
   - **JA**: 安全率・許容応力・寸法公差・`u128` オーバーフロー検査付き予算上限・確率分布境界・単位整合を厳密検証する確定計算ゲート（NaN/Inf/ゼロ除算/単位不整合を即拒否）。
10. **`yr-cvss4` (`crates/yr-cvss4`)**
    - **EN**: Zero-dependency CVSS v4.0 calculator (270 MacroVectors, FIRST.org oracle parity verified) operating strictly as a `DISPLAY_GRADE` sensor (`authority_effect: NONE`).
    - **JA**: FIRST.org 公式オラクルと完全一致するゼロ依存 CVSS v4.0 算出器。判断権限を持たない表示センサー（`DISPLAY_GRADE`）として動作。
11. **`board-dag` R003 + `yr_cvss4_bridge.py` (`board_control/`)**
    - **EN**: Stdlib-only Python control board implementing asymmetric severity discipline, flash vs confirmed estimate policy (D1/D3/F7), color-cone fencing, 13-dimension unfence whitelist, cumulative Sieve findings, and publish gate integration with `yr-pub-quarantine`.
    - **JA**: Python 標準ライブラリのみで実装された制御盤面。非対称深刻度規律・速報/確定格（D1/D3/F7）・カラーコーン囲い札・13 次元札外しホワイトリスト・累積 Sieve finding 管理・`yr-pub-quarantine` 連動公開ゲートを提供。

### Stage 5: Public Release Egress Quarantine / 出口公開検疫
12. **`yr-pub-quarantine` (`crates/yr-pub-quarantine`)**
    - **EN**: 12-rule deterministic public-release quarantine gate (`PQ01..PQ12`: private keys, VCS/cloud/LLM tokens, Bearer/JWT, secret literals, Windows/Unix local user paths, emails, CRLF, JSON/JSONL syntax, Apache-2.0 license policy, unapproved GPL headers). Never echoes raw matched values (records `match_sha256` only) and enforces hash-pinned allowlists (`quarantine_allowlist.tsv`).
    - **JA**: 12 ルールの決定論的公開検疫ゲート（秘密鍵・トークン・ローカルパス・メール・CRLF・JSON 構文・Apache-2.0 整合・未承認 GPL 拒否）。検出生値を一切出力せず `match_sha256` のみ記録し、SHA-256 固定 allowlist でドリフトを fail-closed 遮断。

---

## 3. Standardized Exit Codes / 標準終了コード

| Exit Code | Verdict | Meaning (EN / JA) |
|-----------|---------|-------------------|
| `0` | `ACCEPT` / `PASS` | Quarantine or verification passed / 検疫・検証通過 |
| `10` | `REJECT` / `HOLD` | Deterministic rule violation or boundary breach / 規則違反・境界逸脱による遮断 |
| `12` | `INCONCLUSIVE` | I/O error, malformed CLI usage, or undecidable input (fail-closed) / I/O異常・引数不正（Fail-closed） |

---

## 4. Step-2 Kernel-Boundary Gate & Dual-OS Watchdog (`v0.5.2-pre.2` — `16203d62...`)

### English — Authoritative

- **Components Added/Wired:** `src/kern_boundary.rs` + `src/bin/yr_kern_gate.rs` (5-predicate fail-closed gate: `CONTROL_READY`, `TELEMETRY_READY`, `ENFORCEMENT_READY`, `POLICY_BOUND`, `WORKLOAD_START_AUTHORIZED`; Ed25519 `INGRIDGE_STEP2_POLICY_V1`, `policy_sha256`, monotonic `policy_epoch`, `300 s` freshness window) and `src/bin/yr_kern_watchdog.rs` (zero external crates).
- **Four Separated Domains:**
  1. **Userspace Watchdog (`PROCESS_LIFECYCLE_CONTROL`):** Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and Linux `PR_SET_PDEATHSIG(SIGKILL)` with post-`prctl` `getppid()` check on the single-threaded main OS thread. On Linux, `PR_SET_PDEATHSIG` covers the direct child only (grandchildren require cgroup v2 `cgroup.kill`; `fs/exec.c` clears `pdeath_signal` across `setuid`/`setgid`/file-cap `execve`).
  2. **Kernel Telemetry (`OBSERVATION_ONLY`):** `SHADOW_ONLY` structurally forces `ENFORCEMENT_READY == false`.
  3. **Kernel Enforcement (`PRIVILEGED_LSM_ENFORCEMENT`):** `UNVERIFIED` (`NOT_EXECUTED_UNPRIVILEGED_ENV`).
  4. **Live Zone 3 Ingestion (`END_TO_END_TELEMETRY_INGESTION`):** `REQUIRES_PRIMARY_EVIDENCE` (userspace bounded queue verified only; privileged live kernel eBPF ringbuf daemon unverified).

### 日本語 — 副次訳

- **追加・配線コンポーネント:** `src/kern_boundary.rs`＋`src/bin/yr_kern_gate.rs`（5 述語 Fail-Closed ゲート：`CONTROL_READY`、`TELEMETRY_READY`、`ENFORCEMENT_READY`、`POLICY_BOUND`、`WORKLOAD_START_AUTHORIZED`、Ed25519 `INGRIDGE_STEP2_POLICY_V1`、`policy_sha256`、単調 `policy_epoch`、`300 s` 鮮度窓）および `src/bin/yr_kern_watchdog.rs`（外部クレート追加ゼロ）。
- **分離された 4 領域:**
  1. **ユーザー空間ウォッチドッグ（`PROCESS_LIFECYCLE_CONTROL`）:** Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` および Linux `PR_SET_PDEATHSIG(SIGKILL)`（シングルスレッドのメインスレッド上での `prctl` 後 `getppid()` 検査付き）。Linux では `PR_SET_PDEATHSIG` は直接子プロセスのみ対象（孫プロセスには cgroup v2 `cgroup.kill` が必要。`fs/exec.c` は `setuid`/`setgid`/file-cap `execve` 時に `pdeath_signal` をクリアする）。
  2. **カーネルテレメトリ（`OBSERVATION_ONLY`）:** `SHADOW_ONLY` は構造的に `ENFORCEMENT_READY == false` を強制する。
  3. **カーネル強制（`PRIVILEGED_LSM_ENFORCEMENT`）:** `UNVERIFIED`（`NOT_EXECUTED_UNPRIVILEGED_ENV`）。
  4. **ライブ Zone 3 取り込み（`END_TO_END_TELEMETRY_INGESTION`）:** `REQUIRES_PRIMARY_EVIDENCE`（ユーザー空間有界キューのみ検証済み。特権ライブカーネル eBPF ringbuf デーモンは未検証）。
