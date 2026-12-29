# リリースノート — `v0.5.3-rc.2`（プレリリース — 日本語副本）

> **言語権限規則:** 英語正本は [`RELEASE_NOTES.md`](./RELEASE_NOTES.md) です。本書はその意味・数値・HOLD・制限事項を省略せず忠実に反映する日本語副本です。  
> **リリース種別:** GitHub 正本プレリリース（`prerelease: true`、Hugging Face `YamRail/ingridge-gen-os` は一方向検証済みミラー専用）  
> **マージ前正本ベースコミット:** `Yamrail/ingridge-gen-os @ 23fdb2e5bc648dfc1f12bced3caddb778891ffd6`（前タグ: `v0.5.3-rc.1`）  
> **人間著者 / 最終権限者:** `Takehiro Otsu`（`AI Role: ASSISTIVE_ENGINEERING_TOOLS`）

## 1. 尊重と適用範囲の宣言（`README.md` より原文保持）

私たちは、Linux や POSIX、そして先人たちが築き上げてきた OS・namespace・cgroup・不変基盤の偉大な技術資産を超えるために Ingridge Generation OS を作ったのではありません。それらを最大限に尊重したうえで、AI を安全に運用するためには明示的で Fail-Closed な統治・検証境界が必要だと考えたからです。その必要性も、安全性も、今後の実証と反証によって問い続けます。

## 2. 正本ワークスペースの限定的是正（R019–R022）
- 既存 12 クレート（`factory-gate`, `core/yr-gen-supervisor`, `crates/yr-cvss4`, `crates/yr-gates`, `crates/mcaf-router`, `crates/yr-pub-quarantine`, `crates/yr-utf8-geom`, `crates/yr-bandog`, `crates/yr-cad-quarantine`, `crates/yr-calc-gate`, `crates/yr-moot-dag`, `prototypes/yr-env-gate`）の全機能を削減せず維持。
- **R019:** `#[allow(...)]` 追加や Fail-Closed 緩和を行わずにワークスペース Clippy `-D warnings` エラー 4 件を全件解消。
- **R020:** `yr-env-gate` と `yr-gen-supervisor` 間の `boot_eligible` JSON スキーマ契約（`exit_code == 0`、トップレベル `verdict == "ALLOW"`、トップレベル `boot_eligible == true`、ネスト `ledger_ready_digest_record.boot_eligible == true` の全一致必須）を確立し、`step2_ce06_live_gate` のクロスプラットフォーム可搬性を是正。
- **R022:** `core/yr-gen-supervisor/src/isolation.rs` において Windows `NtfsAclGuard` の `/T`＋`SYNCHRONIZE` `RC=5` 欠陥を是正し、`WinHandleLockGuard` を `NtfsAclGuard` より先に取得するよう順序修正してカーネルハンドルロック＋NTFS ACL の二重防御と LIFO 復原（`job -> _acl_guard -> _lock_guard`）を確立。また `e2e_and_isolation.rs` の `p4_*` 並列テストにおける `yr-env-gate.exe` 共有競合を隔離解消し、PR 候補封印（`CANDIDATE_SHA256SUMS.txt`）と正本リリース封印（`RELEASE_SHA256SUMS.txt`）の責任を分離。

## 3. 隔離プロトタイプ追加（`prototypes/yr-ciep-p018-r014-isolated/`、本流未統合）
- `VersionedSharedIndex`（`src/v2_ext.rs`、schema `0.3.0`、厳格に `authority_effect = "NONE"`）。
- `DeterministicTransitionValidator`（`src/transition_validator.rs`、有限状態 `uint8`/`int8` 遷移再検証）。
- `RustAuthorityGovernor`（`src/authority_governor.rs`、R011 参照実装と `20/20` `G01`–`G20` Go/Rust 完全一致）。
- `LiveRustBFSOracle`（`src/live_oracle.rs`）および `SpecificationValidityGate`（`src/spec_validity_gate.rs`）。
- 公開 `GREEN` 合成 80 例データセット（`data/green_80_r015/green_80_dataset.json`）。

## 4. 検証済み範囲と未検証範囲
- **限定範囲で検証済み:**
  - **R022 クロスプラットフォーム GitHub Actions CI（`7a34356ebb7dacbe7214fe420a42fe86abccd7b4`）:** `Ubuntu Linux Full Verification`（Run `52510692098` / Job `162455429583`, `PASS`）、`Cross-Platform Verification (ubuntu-latest)`（Run `52510692158` / Job `162455429953`, `PASS`）、`Cross-Platform Verification (windows-latest)`（Run `52510692158` / Job `162455430421`, `PASS` — 12/12 crates＋Clippy `-D warnings`＋`p3`/`p4` OS 隔離試験）。
  - **R014 隔離プロトタイプ:** `yr-ciep-p018-r014-isolated` `49/49` Rust テスト（隔離プロトタイプ検証のみであり、本流統合済みではない）。
  - **R015 要因実験:** `2x2x2` 完全要因実験（GREEN 合成 `80` 例 × `8` セル × `N=3` = `1,920/1,920` 試行、`openai/gpt-oss-120b` / `DeepInfra`）：統治下で偽陰性/偽陽性 `0.0%` 封じ込めを実証した一方、ライブオラクルなしでは `100%` 過剰遮断（自動解決率 `0.0%`）、非束縛共有添字では `CM-10` 増幅（`37.50% -> 91.67%`）が発生することを露呈。
  - **R016 統合アブレーション・トークン掃引:** 合成 `80` 例＋`640/640` ライブ試行（`max_tokens = 280/512/1024/2048`）：ライブ Rust BFS オラクル＋仕様妥当性ゲートにより、合成コア `56` 例に限定した自動解決率が `0.00%` から `98.21%`（`55/56`）へ向上し、偽陰性/偽陽性 `0` 件・`CM-10` `8/8` 遮断を達成。この `98.21%` は当該合成コア `56` 例のみに限定され、一般的なソフトウェア安全性保証として解釈してはならない。
- **未検証 / 対象外:** 実 OSS への一般化、特権 Linux LSM 強制、本番 HSM ルート鍵管理、第三者独立監査、安全性認証。

## 5. 既知の欠陥および未解決 HOLD
- `C022` 仕様妥当性ゲートの偽陽性（`1/56`、`1.79%`、`UNRESOLVED`）。
- `max_tokens = 2048` における無効 LLM 証跡 `14/41`（`34.1%`、`TRACE_COMPLETENESS: HOLD`）。
- `CM-10` 共通誤仕様の限界（`authority_effect = "NONE"` は仕様の正当性を証明しない）。
- 正本 `prototypes/yr-ciep-p018` の `BLOCKER-01..04` は `OPEN` のまま残存。
- Sieve 単体公開および無統制実行は引き続き厳格に `PROHIBITED`。
- ライセンス境界（`Option 2`: `core/` `AGPL-3.0-only`、`crates/`・`prototypes/` `Apache-2.0`、`STRICT_ZERO_CROSS_LINK`、`FIRST.org` `BSD-2-Clause` 帰属表示）：`LEGAL_REVIEW: HOLD`（AI による法的承認なし）。
- 維持される HOLD：`INDEPENDENCE: HOLD`、`INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`、`SAFETY_CERTIFICATION: NOT_COMPLETED`、`LEGAL_REVIEW: HOLD`、`FULL_AB_QUALIFICATION: HOLD`、`R007_PUBLICATION: FROZEN`。

## 6. 文書一覧（英語正本 / 日本語副本）
- `README.md` / `README.ja.md`
- `docs/ARCHITECTURE_OVERVIEW.md` / `docs/ARCHITECTURE_OVERVIEW.ja.md`
- `KNOWN_LIMITATIONS.md` / `KNOWN_LIMITATIONS.ja.md`
- `EVIDENCE_BOUNDARIES.md` / `EVIDENCE_BOUNDARIES.ja.md`
- `RELEASE_NOTES.md` / `RELEASE_NOTES.ja.md`
