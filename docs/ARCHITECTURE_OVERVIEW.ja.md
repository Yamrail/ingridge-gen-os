# アーキテクチャ概要 (`docs/ARCHITECTURE_OVERVIEW.ja.md`)

> **言語権限規則:** 英語正本は [`docs/ARCHITECTURE_OVERVIEW.md`](./ARCHITECTURE_OVERVIEW.md) です。本書はその意味・条件・制限事項を忠実に反映する日本語副本です。  
> **著者 / 著作権**: Takehiro Otsu / YamRail  
> **ライセンス**: Apache-2.0（`core/yr-gen-supervisor` は Option 2 境界に基づき `AGPL-3.0-only`） | **主張境界**: 静的同一性の証明と劣化の Fail-closed 検知

---

## 1. 決定論的パイプライン全体構造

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
[起動前検証・制御]                                                 │
   ├─► 4. mcaf-router       (Fleet router, GENKA, HITL sign-off) │
   ├─► 5. yr-env-gate       (N-01: manifest + snapshot gate)     │
   ▼                                                             │
[OS隔離監督・監査台帳]                                             │
   ├─► 6. yr-gen-supervisor (RO bundle, Linux/Win isolation,     │
   │                         atomic rollback on fault)           │
   ├─► 7. factory-gate      (Campaign budget + N-02 hash chain)  │
   ▼                                                             │
[監視・数値ゲート・制御盤面]                                       │
   ├─► 8. yr-gates          (122 deterministic rules)            │
   ├─► 9. yr-calc-gate      (Safety factor, stress, budget, prob)│
   ├─►10. yr-cvss4          (DISPLAY_GRADE CVSS v4.0 sensor)     │
   ├─►    board-dag R003    (Severity FSM, fence, publish gate)──┤
   ▼                                                             │
[出口公開検疫]                                                    │
   └─►11. yr-pub-quarantine (12 rules, SHA-256 non-echo) ────────┘
```

---

## 2. 各レイヤーおよびモジュール責務

### Stage 1: 入口検疫
1. **`yr-utf8-geom` (`crates/yr-utf8-geom`)**: RFC 3629 準拠の厳格 UTF-8 検証（過長エンコード・UTF-16 サロゲート・`U+10FFFF` 超遮断）および NUL・CRLF・C0/DEL 制御文字・Bidi 制御文字の拒否。x86_64 AVX2 高速経路とスカラー参照経路の完全一致を検証済み。
2. **`yr-bandog` (`crates/yr-bandog`)**: 3 段階の決定論的ファイル搬入検疫。Stage 1 文字コード衛生、Stage 2 厳格 JSON（重複キー・深度・Bidi）、Stage 3 純粋 Rust ZIP 中央ディレクトリ解析（ZIP ボム・パストラバーサル・Unix symlink・マクロ）および XML XXE / アクティブスクリプト遮断。
3. **`yr-cad-quarantine` (`crates/yr-cad-quarantine`)**: CAD 図面（DXF / STEP P21 / SXF SFC / JWW）の搬入前検疫。セクション整合・EOF 終端・有限座標値（NaN/Inf 遮断）・JWW バージョン検査・図面注記内のプロンプト注入および Bidi 制御遮断を強制。

### Stage 2: 起動前検証・監査台帳
4. **`mcaf-router` (`crates/mcaf-router`)**: Fleet 層の決定論的ルーター、GENKA 予算計算、HITL 署名検証（`CASE_DECISION`, `TWO_PERSON`, `SOLO_TWO_STEP`）、および `ACCOMPANY`/`REFUSE` 状態機械。
5. **`yr-env-gate` (`prototypes/yr-env-gate`)**: 起動前環境マニフェスト強制ゲート（N-01）。アーティファクト SHA-256・デコード条件（`temperature == 0.0`, `prefix_cache == false`）・実測 `runtime_snapshot` の完全一致を検証し、通過時のみ `boot_eligible: true` を発行。
6. **`factory-gate` (`.` root)**: キャンペーン親予算台帳・仕様 dedup・リース監視・Ed25519/HMAC-SHA256 署名検証・凍結/解凍稟議に加え、世代遷移と環境ハッシュを連鎖記録する N-02 監査台帳（`generation_id`, `previous_generation_id`, `environment_manifest_sha256`, `isolation_profile`）を提供。

### Stage 3: OS 強制隔離・原子ロールバック
7. **`yr-gen-supervisor` (`core/yr-gen-supervisor`)**: 不変 Read-Only 世代束（`artifacts/`, `oracles/`, `rules/`, `env_manifest.yaml`）を管理し、実測スナップショット生成・`yr-env-gate` 強制・Linux namespace＋`setpriv` または Windows JobObject＋カーネルハンドルロック＋NTFS ACL による OS 権限分離下での推論起動・BC-D01 固定オラクル/BC-D02 不変条件検査を実行。異常時は推論プロセス強制終了・揮発区画破棄・`current -> previous` 原子切戻し・N-02 台帳追記を自動実行。

### Stage 4: 決定論監視・表示センサー・制御盤面
8. **`yr-gates` (`crates/yr-gates`)**: 数値境界・安全 DAG・サンドボックス境界・構文集合を単調終了コード優先順で評価する決定論ルールエンジン群。
9. **`yr-calc-gate` (`crates/yr-calc-gate`)**: 安全率・許容応力・寸法公差・`u128` オーバーフロー検査付き予算上限・確率分布境界・単位整合を厳密検証する確定計算ゲート（NaN/Inf/ゼロ除算/オーバーフローを即拒否）。
10. **`yr-cvss4` (`crates/yr-cvss4`)**: FIRST.org 公式オラクルと完全一致するゼロ依存 CVSS v4.0 算出器（270 MacroVectors）。判断権限を持たない表示センサー（`DISPLAY_GRADE`, `authority_effect: NONE`）として動作。
11. **`board-dag` R003 + `yr_cvss4_bridge.py` (`board_control/`)**: Python 標準ライブラリのみで実装された制御盤面。非対称深刻度規律・速報/確定格（D1/D3/F7）・カラーコーン囲い札・13 次元札外しホワイトリスト・累積 Sieve finding 管理・`yr-pub-quarantine` 連動公開ゲートを提供。

### Stage 5: 出口公開検疫
12. **`yr-pub-quarantine` (`crates/yr-pub-quarantine`)**: 12 ルール（`PQ01..PQ12`）の決定論的公開検疫ゲート（秘密鍵・トークン・Bearer/JWT・シークレット文字列・ローカルパス・メール・CRLF・JSON 構文・Apache-2.0 整合・未承認 GPL 拒否）。検出生値を一切出力せず `match_sha256` のみ記録し、SHA-256 固定 allowlist（`quarantine_allowlist.tsv`）でドリフトを fail-closed 遮断。

---

## 3. 標準終了コード

| 終了コード | 判定 | 意味 |
|-----------|------|------|
| `0` | `ACCEPT` / `PASS` | 検疫・検証通過 |
| `10` | `REJECT` / `HOLD` | 規則違反・境界逸脱による遮断 |
| `12` | `INCONCLUSIVE` | I/O 異常・引数不正・判定不能入力（Fail-closed） |

---

## 4. Step-2 カーネル境界ゲートおよびデュアル OS ウォッチドッグ（`v0.5.2-pre.2` — `16203d62...`）

- **追加・配線コンポーネント:** `src/kern_boundary.rs`＋`src/bin/yr_kern_gate.rs`（5 述語 Fail-Closed ゲート：`CONTROL_READY`、`TELEMETRY_READY`、`ENFORCEMENT_READY`、`POLICY_BOUND`、`WORKLOAD_START_AUTHORIZED`、Ed25519 `INGRIDGE_STEP2_POLICY_V1`、`policy_sha256`、単調 `policy_epoch`、`300 s` 鮮度窓）および `src/bin/yr_kern_watchdog.rs`（外部クレート追加ゼロ）。
- **分離された 4 領域:**
  1. **ユーザー空間ウォッチドッグ（`PROCESS_LIFECYCLE_CONTROL`）:** Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` および Linux `PR_SET_PDEATHSIG(SIGKILL)`（シングルスレッドのメイン OS スレッド上での `prctl` 後 `getppid()` 検査付き）。Linux では `PR_SET_PDEATHSIG` は直接子プロセスのみ対象（孫プロセスには cgroup v2 `cgroup.kill` が必要。`fs/exec.c` は `setuid`/`setgid`/file-cap `execve` 時に `pdeath_signal` をクリアする）。
  2. **カーネルテレメトリ（`OBSERVATION_ONLY`）:** `SHADOW_ONLY` は構造的に `ENFORCEMENT_READY == false` を強制する。
  3. **カーネル強制（`PRIVILEGED_LSM_ENFORCEMENT`）:** `UNVERIFIED`（`NOT_EXECUTED_UNPRIVILEGED_ENV`）。
  4. **ライブ Zone 3 取り込み（`END_TO_END_TELEMETRY_INGESTION`）:** `REQUIRES_PRIMARY_EVIDENCE`（ユーザー空間有界キューのみ検証済み。特権ライブカーネル eBPF ringbuf デーモンは未検証）。
