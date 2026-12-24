# Ingridge Generation OS — Step-2 Boundary Gate & Dual-OS Watchdog (`v0.5.2-pre.2`)

> **Language Authority Rule (`English — Authoritative` / `日本語 — 副次訳`)**  
> English normative documentation (`English — Authoritative`) is the authoritative source for technical definitions, requirements, state transitions, verification conditions, and governance boundaries. Japanese documentation (`日本語 — 副次訳`) MUST preserve the complete meaning of the English source. If a discrepancy exists, the English normative definition governs until the discrepancy is corrected.

---

## English — Authoritative

### 1. Respect & Scope Notice

We did not build Ingridge Generation OS to surpass Linux, POSIX, or the decades of operating-system, namespace, cgroup, and immutable-infrastructure engineering built by our predecessors. We built it because operating AI safely requires explicit, fail-closed control and verification boundaries on top of those great foundational assets. Both the necessity and the safety of these boundaries remain open to ongoing empirical verification and falsification.

### 2. Canonical Release & Documentation Identity Separation

- **Release Tag:** `v0.5.2-pre.2` (Prerelease; annotated tag object SHA: `75111bbb02458ff0e46a52eb12f604a0d3118176`)
- **Release Code Commit SHA (peeled tag target):** `16203d621fd77eb35e47b0089c9e5335ca6c955e` (GitHub primary: `https://github.com/Yamrail/ingridge-gen-os`)
- **Pinned Kernel-Boundary Companion Revision:** `Yamrail/ingridge-kern @ f0a953e6f940abd2744ebedbaa3a2720a6f95d16` (`v0.1.0-pre.3`, verified read-only; not mutated by this release)
- **Identity Rule:** Documentation-only commits on `main` and one-way mirror revisions on Hugging Face (`https://huggingface.co/datasets/YamRail/ingridge-gen-os`) MUST NOT be represented as release code identity, and release tag `v0.5.2-pre.2` MUST remain pinned to `16203d621fd77eb35e47b0089c9e5335ca6c955e`.
- **Governance Status:** `HOLD` / `HUMAN_ONLY` for production promotion and root-key ratification (`authority_effect: NONE` for documentation and advisory artifacts).

### 3. Primary-Evidence-Bounded Verified Results (Release Code `16203d62...`)

All claims below are bounded by sealed local verification artifacts on `ENV_BASELINE_HOST` (Windows native + unprivileged WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`). Local verification MUST NOT be interpreted as global production assurance.

1. **`DOC-CLAIM-01` (STEP1-B01 RFC 8259 Parser Replacement):** Replaced substring-based `extract_json_str` / `extract_json_bool` in `prototypes/yr-gen-supervisor/src/supervisor.rs` with a zero-dependency strict RFC 8259 recursive-descent parser (`9/9` differential parity cases, `0` divergences vs Python 3.12 `json.loads`, `0` residual legacy callers).
2. **`DOC-CLAIM-02` (STEP1-B02 SHA-256 Implementations):** Independently verified `7/7` repository `sha256.rs` copies against `10` FIPS 180-4 test vectors (including `1,000,000 x 'a'`), with `0` mismatches.
3. **`DOC-CLAIM-03` (Ed25519 Policy Verification & Epoch Boundary):** Enforced RFC 8032 Ed25519 verification across `5` domain boundaries (`INGRIDGE_STEP2_POLICY_V1`), `policy_sha256` payload digest check, `300 s` freshness window (including backward clock-skew rejection), monotonic `policy_epoch` rollback rejection (`10 -> 9`), and explicit rejection of R007 dummy HMAC keys (`TEST_ONLY` quarantine).
4. **`DOC-CLAIM-04` (Dual-OS Watchdog & Gate Wiring):** Wired `yr_kern_gate` (evaluating `CONTROL_READY`, `TELEMETRY_READY`, `ENFORCEMENT_READY`, `POLICY_BOUND`, and `WORKLOAD_START_AUTHORIZED`) into `yr-gen-supervisor` (`step2_ce06_live_gate` `rc=0`), and verified `yr_kern_watchdog` independently on Windows (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `TerminateProcess` `worker_orphaned=false`, `3/3` heartbeats + `CLEAN_STOP` `rc=0`) and WSL2 Linux (`prctl(PR_SET_PDEATHSIG, SIGKILL)` with post-`prctl` `getppid()` check in single-threaded async-signal-safe `pre_exec`, `PR_GET_PDEATHSIG=9`, daemon `SIGKILL` `worker_orphaned=false` in `1.37-1.53 ms`, non-root `nobody` `uid=65534` `worker_orphaned=false`, `4/4` heartbeats + `CLEAN_STOP` `rc=0`).
5. **`DOC-CLAIM-05` (`CE-01` through `CE-08` Counterexamples):** Verified `16/16` live fail-closed rejections across `CE-01` through `CE-08` with `0` false PASS.
6. **`DOC-CLAIM-06` (Heterogeneous Stress & Fault-Injection Workloads):** Executed `5` distinct stress workloads in `R006` (`false_pass=0`, `panics=0`, `deadlocks=0`). Because these workloads measure **heterogeneous execution units**, they MUST NOT be presented as homogeneous trials or as a proof of state-space coverage:
   - `STRESS-01_CONCURRENCY`: `20,000` concurrent evaluations (`8` threads, `p99 = 1.4490 ms`, `false_pass = 0`)
   - `STRESS-02_PARSER_AND_ENVELOPE_FUZZ`: `50,000` parser/envelope fuzz inputs (`false_pass = 0`)
   - `STRESS-03_IPC_AND_QUEUE_FLOOD`: `100,000` bounded telemetry queue flood messages (`11,024` enqueued, `88,976` dropped, sticky `observability_degraded_latch = true`, `false_pass = 0`)
   - `STRESS-04_FAULT_INJECTION`: `10,000` fault-injection trials (`orphan_workers = 0`, `false_pass = 0`)
   - `STRESS-05_RESTART_SOAK`: `500` restart soak cycles (`500/500` OK, bounded Win32 RSS/handles measured in `R007`, `false_pass = 0`)
   - *Arithmetic total (heterogeneous units combined for accounting only):* `180,500` heterogeneous execution units.
7. **`DOC-CLAIM-07` (Sieve Mutant Falsification):** Verified `R006` `9/9` (`MUT-01`..`MUT-09`) and `R008` `5/5` (`MUT-10`..`MUT-14`) valid mutants `KILLED` by intended assertions (`0` compile-error kills, `0` survivors). Note: `MUT-14_FALSE_GRANDCHILD_TERMINATION` is a **refutation test** proving `PR_SET_PDEATHSIG` does NOT terminate forked grandchildren, not a subtree-kill PASS.
8. **`DOC-CLAIM-10` (License & Dependency Boundaries):** Strict separation preserved (`GPL-2.0-only` / `Apache-2.0` / `MIT`), `0` stale `GPL-2.0-or-later` references, `0` new external crates in `Cargo.toml` / `Cargo.lock`, and pure LF patch compliance (`0` CR `0x0D` bytes).

### 4. Enforcement & Telemetry Domain Separation (`DOC-CLAIM-09`)

The following four domains MUST remain strictly separated in all technical claims:

| Domain | Mechanism | Claim Scope | Current Verification Status |
|---|---|---|---|
| **Userspace Watchdog** | Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; Linux `PR_SET_PDEATHSIG` | `PROCESS_LIFECYCLE_CONTROL` | **Verified locally** (Linux covers **direct child only**; grandchildren require Linux cgroup v2 `cgroup.kill`; Linux kernel `fs/exec.c` clears `pdeath_signal` on `setuid`/`setgid`/file-capability `execve`) |
| **Kernel Telemetry** | eBPF shadow observation | `OBSERVATION_ONLY` | `SHADOW_ONLY` structurally forces `ENFORCEMENT_READY == false`; observation MUST NOT be equated with denial |
| **Kernel Enforcement** | Privileged Linux LSM blocking hooks (`CAP_BPF` / `CAP_SYS_ADMIN`) | `PRIVILEGED_LSM_ENFORCEMENT` | **`UNVERIFIED`** (`NOT_EXECUTED_UNPRIVILEGED_ENV`) |
| **Live Zone 3 Ingestion** | Continuous kernel eBPF ringbuf consumer daemon | `END_TO_END_TELEMETRY_INGESTION` | **`REQUIRES_PRIMARY_EVIDENCE`** (`PARTIAL_REDUCED` via userspace bounded queue only; privileged live kernel daemon unverified) |

### 5. Status of Eight Previously Registered Unknowns (`DOC-CLAIM-08`)

Summary counts across the `8` previously registered `EXPLICIT_UNKNOWN` items (`R006` ledger): **`3` closed with scoped live evidence**, **`4` partially reduced**, and **`1` remains `EXPLICIT_UNKNOWN`**.

| Identifier | Status | Scoped Evidence & Remaining Limitation |
|---|---|---|
| `CE-06` | `PARTIAL_REDUCED` | `yr-gen-supervisor` wired to `yr_kern_gate` (`step2_ce06_live_gate` PASS; `HOLD` & Zone 1 -> Zone 3 blocked live). Privileged Linux cgroup v2 / LSM blocking hook remains `UNVERIFIED`. |
| `CE-07` | `PARTIAL_REDUCED` | Dual-OS `yr_kern_watchdog` verified on Windows (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and WSL2 Linux (`PR_SET_PDEATHSIG`, direct child only). Privileged non-shadow kernel LSM survival under root VM remains `UNVERIFIED`. |
| `CE-09` | `PARTIAL_REDUCED` | `BoundedTelemetryQueue` + sticky `OBSERVABILITY_DEGRADED` latch verified under `100,000`-message flood. Privileged continuous kernel eBPF ringbuf consumer daemon remains `UNVERIFIED`. |
| `CE-10` | `CLOSED_WITH_SCOPED_EVIDENCE` | `20,000` concurrent `8`-thread evaluations (`0` races) + monotonic `policy_epoch` rollback rejection (`10 -> 9`, `MUT-03` killed). |
| `CE-11` | `CLOSED_WITH_SCOPED_EVIDENCE` | Coupled live supervisor + `yr_kern_gate` + `yr_kern_watchdog` suite + mutant falsification (`0` false PASS). |
| `CE-12` | `CLOSED_WITH_SCOPED_EVIDENCE` | `R006` `9/9` and `R008` `5/5` valid disposable mutants killed by intended assertions (`0` compile-error kills). |
| `UNK-R007-01` | `EXPLICIT_UNKNOWN` | Physical non-virtualized bare-metal CPU FPU crossover threshold (`kernel_fpu_begin/end`) cannot be measured on virtualized Windows/WSL2 host. |
| `UNK-R009_1-LIVE-DAEMON-INGEST` | `PARTIAL_REDUCED` | Userspace watchdog + `100,000`-message bounded queue flood verified; privileged live kernel eBPF ringbuf daemon ingest remains `UNVERIFIED`. |

### 6. Deferred Items & Non-Goals

- **`R007-OBS-01` (Deferred):** `SupervisorConfig::kern_gate_bin: Option<PathBuf>` defaults to `None` in `prototypes/yr-gen-supervisor/src/main.rs` for legacy test compatibility.
- **Production HSM Custody (`HUMAN_ONLY`):** Production Ed25519 root-key custody ratification remains `EXPLICIT_UNKNOWN` and `HOLD`.
- **Historical Artifacts:** Historical release manifests, audit reports, and sealed evidence bundles are immutable and MUST NOT be rewritten.

---

## 日本語 — 副次訳

### 1. 尊重と適用範囲の宣言

私たちは、Linux や POSIX、そして先人たちが築き上げてきた OS・namespace・cgroup・不変基盤の偉大な技術資産を超えるために Ingridge Generation OS を作ったのではありません。それらを最大限に尊重したうえで、AI を安全に運用するためには明示的で Fail-Closed な統治・検証境界が必要だと考えたからです。その必要性も、安全性も、今後の実証と反証によって問い続けます。

### 2. 正本リリース識別子と文書識別子の分離

- **リリースタグ:** `v0.5.2-pre.2`（プレリリース、注釈付きタグオブジェクト SHA: `75111bbb02458ff0e46a52eb12f604a0d3118176`）
- **リリースコードコミット SHA（タグ参照先）:** `16203d621fd77eb35e47b0089c9e5335ca6c955e`（GitHub 正本: `https://github.com/Yamrail/ingridge-gen-os`）
- **固定カーネル境界コンパニオン版:** `Yamrail/ingridge-kern @ f0a953e6f940abd2744ebedbaa3a2720a6f95d16`（`v0.1.0-pre.3`、読み取り専用検証済み、本リリースでは無改変）
- **識別子規則:** `main` 上の文書専用コミットおよび Hugging Face（`https://huggingface.co/datasets/YamRail/ingridge-gen-os`）上の片方向ミラーリビジョンをリリースコード識別子として表現してはならない（MUST NOT）。またリリースタグ `v0.5.2-pre.2` は `16203d621fd77eb35e47b0089c9e5335ca6c955e` に固定したまま維持しなければならない（MUST）。
- **統治状態:** 本番昇格およびルート鍵承認については `HOLD` / `HUMAN_ONLY`（文書および助言成果物は `authority_effect: NONE`）。

### 3. 一次証拠に境界付けられた検証済み結果（リリースコード `16203d62...`）

以下の主張はすべて `ENV_BASELINE_HOST`（Windows ネイティブおよび非特権 WSL2 Linux `6.18.58.1-microsoft-standard-WSL2`）上の封印済みローカル検証成果物に境界付けられています。ローカル検証をグローバルな本番保証と解釈してはならない（MUST NOT）。

1. **`DOC-CLAIM-01`（STEP1-B01 RFC 8259 パーサ置換）:** `prototypes/yr-gen-supervisor/src/supervisor.rs` 内の部分文字列ベース `extract_json_str` / `extract_json_bool` を、外部依存ゼロの厳格 RFC 8259 再帰下降パーサへ置換した（差分パリティ `9/9` 件、Python 3.12 `json.loads` との乖離 `0` 件、旧呼び出し残存 `0` 件）。
2. **`DOC-CLAIM-02`（STEP1-B02 SHA-256 実装群）:** リポジトリ内の `7/7` 個の `sha256.rs` コピーを `10` 本の FIPS 180-4 テストベクタ（`1,000,000 x 'a'` を含む）で独立検証し、不一致 `0` 件を確認した。
3. **`DOC-CLAIM-03`（Ed25519 ポリシー検証およびエポック境界）:** `5` つのドメイン境界（`INGRIDGE_STEP2_POLICY_V1`）にわたる RFC 8032 Ed25519 検証、`policy_sha256` ペイロードダイジェスト照合、`300 s` 鮮度窓（逆行クロックスキュー拒否を含む）、単調増加 `policy_epoch` ロールバック拒否（`10 -> 9`）、および R007 ダミー HMAC 鍵の明示的拒否（`TEST_ONLY` 隔離）を強制した。
4. **`DOC-CLAIM-04`（デュアル OS ウォッチドッグおよびゲート配線）:** `yr_kern_gate`（`CONTROL_READY`、`TELEMETRY_READY`、`ENFORCEMENT_READY`、`POLICY_BOUND`、`WORKLOAD_START_AUTHORIZED` を評価）を `yr-gen-supervisor` へ配線し（`step2_ce06_live_gate` `rc=0`）、`yr_kern_watchdog` を Windows（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`、`TerminateProcess` 時 `worker_orphaned=false`、`3/3` ハートビート＋`CLEAN_STOP` `rc=0`）および WSL2 Linux（シングルスレッドの async-signal-safe な `pre_exec` 内で `prctl(PR_SET_PDEATHSIG, SIGKILL)` および `prctl` 後 `getppid()` 検査を実施、`PR_GET_PDEATHSIG=9`、デーモン `SIGKILL` 時 `worker_orphaned=false`・終了レイテンシ `1.37-1.53 ms`、非 root `nobody` `uid=65534` `worker_orphaned=false`、`4/4` ハートビート＋`CLEAN_STOP` `rc=0`）で独立検証した。
5. **`DOC-CLAIM-05`（`CE-01`〜`CE-08` 反例）:** `CE-01`〜`CE-08` にわたる `16/16` 件のライブ Fail-Closed 拒否を偽陽性 `0` 件（`false_pass=0`）で検証した。
6. **`DOC-CLAIM-06`（異種ストレスおよび障害注入ワークロード）:** `R006` で `5` 種類のストレスワークロードを実行した（`false_pass=0`、`panics=0`、`deadlocks=0`）。これらは**異種の実行単位（heterogeneous execution units）**を計測しているため、同質の試行回数や状態空間網羅の証明として提示してはならない（MUST NOT）：
   - `STRESS-01_CONCURRENCY`: `20,000` 並列評価（`8` スレッド、`p99 = 1.4490 ms`、`false_pass = 0`）
   - `STRESS-02_PARSER_AND_ENVELOPE_FUZZ`: `50,000` パーサ／エンベロープファズ入力（`false_pass = 0`）
   - `STRESS-03_IPC_AND_QUEUE_FLOOD`: `100,000` 有界テレメトリキュー洪水メッセージ（`11,024` 件キュー投入、`88,976` 件ドロップ、ステッキー `observability_degraded_latch = true`、`false_pass = 0`）
   - `STRESS-04_FAULT_INJECTION`: `10,000` 障害注入試行（`orphan_workers = 0`、`false_pass = 0`）
   - `STRESS-05_RESTART_SOAK`: `500` 再起動ソークサイクル（`500/500` OK、`R007` で Win32 RSS／ハンドル有界性を実測、`false_pass = 0`）
   - *算術合計（集計目的のみの異種単位合算）:* `180,500` 異種実行単位。
7. **`DOC-CLAIM-07`（Sieve ミュータント反証）:** `R006` の `9/9` 件（`MUT-01`..`MUT-09`）および `R008` の `5/5` 件（`MUT-10`..`MUT-14`）の有効ミュータントが意図したアサーションにより `KILLED` されたことを確認した（コンパイルエラー殺害 `0` 件、生存 `0` 件）。注記：`MUT-14_FALSE_GRANDCHILD_TERMINATION` は `PR_SET_PDEATHSIG` が `fork()` された孫プロセスを終了させないことを実証する**反証テスト**であり、サブツリー強制終了の PASS ではない。
8. **`DOC-CLAIM-10`（ライセンスおよび依存境界）:** 厳格な分離（`GPL-2.0-only` / `Apache-2.0` / `MIT`）を維持し、旧 `GPL-2.0-or-later` 参照残存 `0` 件、`Cargo.toml` / `Cargo.lock` への新規外部クレート追加 `0` 件、純 LF パッチ準拠（CR `0x0D` バイト `0` 件）を確認した。

### 4. 強制およびテレメトリ領域の分離（`DOC-CLAIM-09`）

すべての技術的主張において、以下の 4 領域を厳格に分離しなければならない（MUST）：

| 領域 | 機構 | 主張範囲 | 現在の検証状態 |
|---|---|---|---|
| **ユーザー空間ウォッチドッグ** | Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`、Linux `PR_SET_PDEATHSIG` | `PROCESS_LIFECYCLE_CONTROL` | **ローカル検証済み**（Linux は**直接子プロセスのみ**対象。孫プロセスには Linux cgroup v2 `cgroup.kill` が必要。また Linux カーネル `fs/exec.c` は `setuid`/`setgid`/file-capability `execve` 時に `pdeath_signal` をクリアする） |
| **カーネルテレメトリ** | eBPF シャドウ観測 | `OBSERVATION_ONLY` | `SHADOW_ONLY` は構造的に `ENFORCEMENT_READY == false` を強制する。観測を遮断と同一視してはならない（MUST NOT） |
| **カーネル強制** | 特権 Linux LSM ブロッキングフック（`CAP_BPF` / `CAP_SYS_ADMIN`） | `PRIVILEGED_LSM_ENFORCEMENT` | **`UNVERIFIED`**（`NOT_EXECUTED_UNPRIVILEGED_ENV`） |
| **ライブ Zone 3 取り込み** | 常駐カーネル eBPF ringbuf コンシューマデーモン | `END_TO_END_TELEMETRY_INGESTION` | **`REQUIRES_PRIMARY_EVIDENCE`**（ユーザー空間有界キューのみによる `PARTIAL_REDUCED` であり、特権ライブカーネルデーモンは未検証） |

### 5. 既登録の未検証事項8件の現在状態（`DOC-CLAIM-08`）

既登録の `EXPLICIT_UNKNOWN` 事項 `8` 件（`R006` 台帳）の集計：**範囲限定ライブ証拠による閉鎖 `3` 件**、**部分縮減 `4` 件**、**`EXPLICIT_UNKNOWN` 残存 `1` 件**。

| 識別子 | 状態 | 範囲限定証拠および残存制限 |
|---|---|---|
| `CE-06` | `PARTIAL_REDUCED` | `yr-gen-supervisor` を `yr_kern_gate` へ配線（`step2_ce06_live_gate` PASS、`HOLD` および Zone 1 -> Zone 3 をライブ遮断）。特権 Linux cgroup v2 / LSM ブロッキングフックは `UNVERIFIED` のまま残存。 |
| `CE-07` | `PARTIAL_REDUCED` | デュアル OS `yr_kern_watchdog` を Windows（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）および WSL2 Linux（`PR_SET_PDEATHSIG`、直接子プロセスのみ）で検証。root VM 下での特権非シャドウカーネル LSM 生存は `UNVERIFIED` のまま残存。 |
| `CE-09` | `PARTIAL_REDUCED` | `BoundedTelemetryQueue`＋ステッキー `OBSERVABILITY_DEGRADED` ラッチを `100,000` メッセージ洪水下で検証。特権常駐カーネル eBPF ringbuf コンシューマデーモンは `UNVERIFIED` のまま残存。 |
| `CE-10` | `CLOSED_WITH_SCOPED_EVIDENCE` | `20,000` 並列 `8` スレッド評価（競合 `0` 件）＋単調 `policy_epoch` ロールバック拒否（`10 -> 9`、`MUT-03` 殺害）。 |
| `CE-11` | `CLOSED_WITH_SCOPED_EVIDENCE` | 結合ライブ supervisor＋`yr_kern_gate`＋`yr_kern_watchdog` スイート＋ミュータント反証（`false_pass = 0`）。 |
| `CE-12` | `CLOSED_WITH_SCOPED_EVIDENCE` | `R006` `9/9` 件および `R008` `5/5` 件の有効使い捨てミュータントが意図したアサーションにより殺害（コンパイルエラー殺害 `0` 件）。 |
| `UNK-R007-01` | `EXPLICIT_UNKNOWN` | 非仮想化ベアメタル物理 CPU での FPU 交差閾値（`kernel_fpu_begin/end`）は仮想化 Windows/WSL2 ホストでは計測不可。 |
| `UNK-R009_1-LIVE-DAEMON-INGEST` | `PARTIAL_REDUCED` | ユーザー空間ウォッチドッグ＋`100,000` メッセージ有界キュー洪水を検証済み。特権ライブカーネル eBPF ringbuf デーモン取り込みは `UNVERIFIED` のまま残存。 |

### 6. 保留事項および非対象範囲

- **`R007-OBS-01`（保留）:** `prototypes/yr-gen-supervisor/src/main.rs` 内の `SupervisorConfig::kern_gate_bin: Option<PathBuf>` はレガシーテスト互換のため既定値 `None` を維持している。
- **本番 HSM 鍵管理（`HUMAN_ONLY`）:** 本番 Ed25519 ルート鍵管理の承認は `EXPLICIT_UNKNOWN` および `HOLD` のまま残存する。
- **履歴成果物:** 過去のリリース用マニフェスト、監査レポート、および封印済み証拠バンドルは不変であり、書き換えてはならない（MUST NOT）。


---

### License & Third-Party Attribution

- **Workspace License:** Apache License, Version 2.0 — see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
- **Licensing Boundary:** This unified workspace line is maintained under dual-licensing separately from standalone GPL-3.0 / AGPL-3.0 release lines of individual crates (see [`NOTICE`](./NOTICE)).
- **Third-Party Attribution:** `crates/yr-cvss4` incorporates CVSS v4.0 MacroVector lookup tables and rounding rules derived from `FIRST.org / FIRSTdotorg/cvss-v4-calculator` (`BSD-2-Clause`). See [`crates/yr-cvss4/THIRD_PARTY_NOTICES.md`](./crates/yr-cvss4/THIRD_PARTY_NOTICES.md) for full attribution.

- **Option 2 Directory Licensing (R012 RC and later, non-retroactive; `v0.5.2-pre.2` and earlier remain `Apache-2.0`):**
  - `core/` (`core/yr-gen-supervisor`): `AGPL-3.0-only` ([`LICENSE-AGPL-3.0`](./LICENSE-AGPL-3.0)) with separate human-authorized commercial licensing availability ([`COMMERCIAL_LICENSE.md`](./COMMERCIAL_LICENSE.md)).
  - `crates/`, `prototypes/`, `benchmarks/`, `evidence/`, `docs/`: `Apache-2.0` ([`LICENSE`](./LICENSE)).
  - Isolation policy (`STRICT_ZERO_CROSS_LINK`): see [`LICENSING_BOUNDARIES.md`](./LICENSING_BOUNDARIES.md).
