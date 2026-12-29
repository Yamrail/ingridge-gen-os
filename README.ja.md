# Ingridge Generation OS — 日本語副本 (`README.ja.md`)

> **言語権限規則（`English — Authoritative` / `日本語 — 副次訳`）**  
> 英語規範文書（[`README.md`](./README.md) の `English — Authoritative`）を技術定義・要件・状態遷移・検証条件・統治境界の正本とします。本ファイル（`README.ja.md`）は英語正本の意味・条件・数値・HOLD・制限事項を省略せず忠実に反映する副本です。万一齟齬がある場合は、是正されるまで英語正本が優先します。

---

### 1. 尊重と適用範囲の宣言

私たちは、Linux や POSIX、そして先人たちが築き上げてきた OS・namespace・cgroup・不変基盤の偉大な技術資産を超えるために Ingridge Generation OS を作ったのではありません。それらを最大限に尊重したうえで、AI を安全に運用するためには明示的で Fail-Closed な統治・検証境界が必要だと考えたからです。その必要性も、安全性も、今後の実証と反証によって問い続けます。

*(English Original — Byte-Exact Preservation from `README.md`)*:  
We did not build Ingridge Generation OS to surpass Linux, POSIX, or the decades of operating-system, namespace, cgroup, and immutable-infrastructure engineering built by our predecessors. We built it because operating AI safely requires explicit, fail-closed control and verification boundaries on top of those great foundational assets. Both the necessity and the safety of these boundaries remain open to ongoing empirical verification and falsification.

### 2. 正本リリース識別子と文書識別子の分離

- **リリースタグ（履歴基準）:** `v0.5.2-pre.2`（プレリリース、注釈付きタグオブジェクト SHA: `75111bbb02458ff0e46a52eb12f604a0d3118176`）／現行プレリリース: `v0.5.3-rc.2`（[`RELEASE_NOTES.md`](./RELEASE_NOTES.md) / [`RELEASE_NOTES.ja.md`](./RELEASE_NOTES.ja.md) 参照）
- **GitHub 公開正本:** `https://github.com/Yamrail/ingridge-gen-os`（唯一の公開正本）
- **Hugging Face ミラー:** `https://huggingface.co/datasets/YamRail/ingridge-gen-os`（GitHub 正本からの一方向検証済みミラーのみ。逆方向同期・独自変更禁止）
- **固定カーネル境界コンパニオン版:** `Yamrail/ingridge-kern @ f0a953e6f940abd2744ebedbaa3a2720a6f95d16`（`v0.1.0-pre.3`、読み取り専用検証済み、本リリースでは無改変）
- **識別子規則:** `main` 上の文書専用コミットおよび Hugging Face 上の片方向ミラーリビジョンをリリースコード識別子として表現してはならない（MUST NOT）。また過去タグ `v0.5.2-pre.2` は `16203d621fd77eb35e47b0089c9e5335ca6c955e` に固定したまま維持しなければならない（MUST）。
- **統治状態:** 本番昇格およびルート鍵承認については `HOLD` / `HUMAN_ONLY`（文書および助言成果物は `authority_effect: NONE`）。`INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`、`SAFETY_CERTIFICATION: NOT_COMPLETED`、`LEGAL_REVIEW: HOLD`、`R007_PUBLICATION: FROZEN`。

### 3. 一次証拠に境界付けられた検証済み結果（基準リリースコード `16203d62...`）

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

| 領域 | 機構 | 主張範囲 | 現在の検証状態 |
|---|---|---|---|
| **ユーザー空間ウォッチドッグ** | Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`、Linux `PR_SET_PDEATHSIG` | `PROCESS_LIFECYCLE_CONTROL` | **ローカル検証済み**（Linux は**直接子プロセスのみ**対象。孫プロセスには Linux cgroup v2 `cgroup.kill` が必要。Linux カーネル `fs/exec.c` は `setuid`/`setgid`/file-capability `execve` 時に `pdeath_signal` をクリアする） |
| **カーネルテレメトリ** | eBPF シャドウ観測 | `OBSERVATION_ONLY` | `SHADOW_ONLY` は構造的に `ENFORCEMENT_READY == false` を強制する。観測を遮断と同一視してはならない（MUST NOT） |
| **カーネル強制** | 特権 Linux LSM ブロッキングフック（`CAP_BPF` / `CAP_SYS_ADMIN`） | `PRIVILEGED_LSM_ENFORCEMENT` | **`UNVERIFIED`**（`NOT_EXECUTED_UNPRIVILEGED_ENV`） |
| **ライブ Zone 3 取り込み** | 常駐カーネル eBPF ringbuf コンシューマデーモン | `END_TO_END_TELEMETRY_INGESTION` | **`REQUIRES_PRIMARY_EVIDENCE`**（ユーザー空間有界キューのみによる `PARTIAL_REDUCED` であり、特権ライブカーネルデーモンは未検証） |

### 5. 既登録の未検証事項 8 件の現在状態（`DOC-CLAIM-08`）

集計：**範囲限定ライブ証拠による閉鎖 `3` 件**、**部分縮減 `4` 件**、**`EXPLICIT_UNKNOWN` 残存 `1` 件**。

| 識別子 | 状態 | 範囲限定証拠および残存制限 |
|---|---|---|
| `CE-06` | `PARTIAL_REDUCED` | `yr-gen-supervisor` を `yr_kern_gate` へ配線（`step2_ce06_live_gate` PASS）。特権 Linux cgroup v2 / LSM ブロッキングフックは `UNVERIFIED` のまま残存。 |
| `CE-07` | `PARTIAL_REDUCED` | デュアル OS `yr_kern_watchdog` を Windows および WSL2 Linux（直接子プロセスのみ）で検証。root VM 下での特権非シャドウカーネル LSM 生存は `UNVERIFIED`。 |
| `CE-09` | `PARTIAL_REDUCED` | `BoundedTelemetryQueue`＋ステッキー `OBSERVABILITY_DEGRADED` ラッチを `100,000` メッセージ洪水下で検証。特権常駐カーネル eBPF ringbuf デーモンは `UNVERIFIED`。 |
| `CE-10` | `CLOSED_WITH_SCOPED_EVIDENCE` | `20,000` 並列 `8` スレッド評価（競合 `0` 件）＋単調 `policy_epoch` ロールバック拒否（`10 -> 9`、`MUT-03` 殺害）。 |
| `CE-11` | `CLOSED_WITH_SCOPED_EVIDENCE` | 結合ライブ supervisor＋`yr_kern_gate`＋`yr_kern_watchdog` スイート＋ミュータント反証（`false_pass = 0`）。 |
| `CE-12` | `CLOSED_WITH_SCOPED_EVIDENCE` | `R006` `9/9` 件および `R008` `5/5` 件の有効使い捨てミュータントが意図したアサーションにより殺害（コンパイルエラー殺害 `0` 件）。 |
| `UNK-R007-01` | `EXPLICIT_UNKNOWN` | 非仮想化ベアメタル物理 CPU での FPU 交差閾値（`kernel_fpu_begin/end`）は仮想化 Windows/WSL2 ホストでは計測不可。 |
| `UNK-R009_1-LIVE-DAEMON-INGEST` | `PARTIAL_REDUCED` | ユーザー空間ウォッチドッグ＋`100,000` メッセージ有界キュー洪水を検証済み。特権ライブカーネル eBPF ringbuf デーモン取り込みは `UNVERIFIED`。 |

### 6. 保留事項および非対象範囲

- **`R007-OBS-01`（保留）:** `prototypes/yr-gen-supervisor/src/main.rs` 内の `SupervisorConfig::kern_gate_bin: Option<PathBuf>` はレガシーテスト互換のため既定値 `None` を維持。
- **本番 HSM 鍵管理（`HUMAN_ONLY`）:** 本番 Ed25519 ルート鍵管理の承認は `EXPLICIT_UNKNOWN` および `HOLD`。
- **履歴成果物:** 過去のリリース用マニフェスト、監査レポート、封印済み証拠バンドルは不変であり書き換えてはならない（MUST NOT）。

### 7. ライセンスおよび第三者帰属表示

- **ワークスペースライセンス:** Apache License, Version 2.0（[`LICENSE`](./LICENSE)・[`NOTICE`](./NOTICE) 参照）。
- **ライセンス境界（Option 2、非遡及、`v0.5.2-pre.2` 以前は `Apache-2.0` を維持）:**
  - `core/`（`core/yr-gen-supervisor`）: `AGPL-3.0-only`（[`LICENSE-AGPL-3.0`](./LICENSE-AGPL-3.0)）および人間承認に基づく別途商用ライセンス提供（[`COMMERCIAL_LICENSE.md`](./COMMERCIAL_LICENSE.md)）。
  - `crates/`, `prototypes/`, `benchmarks/`, `evidence/`, `docs/`: `Apache-2.0`（[`LICENSE`](./LICENSE)）。
  - 隔離ポリシー（`STRICT_ZERO_CROSS_LINK`）: [`LICENSING_BOUNDARIES.md`](./LICENSING_BOUNDARIES.md) 参照。
- **第三者帰属表示:** `crates/yr-cvss4` は `FIRST.org / FIRSTdotorg/cvss-v4-calculator`（`BSD-2-Clause`）由来の CVSS v4.0 MacroVector テーブルおよび丸め規則を含む（[`crates/yr-cvss4/THIRD_PARTY_NOTICES.md`](./crates/yr-cvss4/THIRD_PARTY_NOTICES.md) 参照）。

### 8. 文書一覧（英語正本 / 日本語副本）

- [`README.md`](./README.md) / [`README.ja.md`](./README.ja.md)
- [`docs/ARCHITECTURE_OVERVIEW.md`](./docs/ARCHITECTURE_OVERVIEW.md) / [`docs/ARCHITECTURE_OVERVIEW.ja.md`](./docs/ARCHITECTURE_OVERVIEW.ja.md)
- [`KNOWN_LIMITATIONS.md`](./KNOWN_LIMITATIONS.md) / [`KNOWN_LIMITATIONS.ja.md`](./KNOWN_LIMITATIONS.ja.md)
- [`EVIDENCE_BOUNDARIES.md`](./EVIDENCE_BOUNDARIES.md) / [`EVIDENCE_BOUNDARIES.ja.md`](./EVIDENCE_BOUNDARIES.ja.md)
- [`RELEASE_NOTES.md`](./RELEASE_NOTES.md) / [`RELEASE_NOTES.ja.md`](./RELEASE_NOTES.ja.md)
