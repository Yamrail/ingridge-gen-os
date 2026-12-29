# 証拠および公開境界 (`v0.5.3-rc.2` プレリリース — 日本語副本)

> **言語権限規則:** 英語正本は [`EVIDENCE_BOUNDARIES.md`](./EVIDENCE_BOUNDARIES.md) です。本書はその意味・条件・HOLD・制限事項を省略せず忠実に反映する日本語副本です。

## 1. リポジトリ役割分離

| リポジトリ | プラットフォーム | 可視性 | 役割 | 権限 |
|---|---|---|---|---|
| `Yamrail/ingridge-gen-os` | GitHub | Public | **唯一の公開正本（Single Public Source of Truth）** | 公開正本ワークスペース（マージ前 `main` 基準 `23fdb2e5bc648dfc1f12bced3caddb778891ffd6`） |
| `YamRail/ingridge-gen-os` | Hugging Face (Dataset) | Public | **一方向検証済みミラー専用（Verified One-Way Mirror Only）** | GitHub 公開正本リリースの厳格な下流ミラー。独自コミット禁止 |
| `Yamrail/ingridge-sieve-private` | GitHub | **PRIVATE** | **非公開証拠アーカイブ（Private Evidence Archive）** | R007–R022 封印済み生証拠連鎖を保管（基準 `40b44d0b11db1e76a79335084eefc7c7a392268f`）。公開禁止 |

## 2. 公開対象と除外範囲

- **`v0.5.3-rc.2` プレリリースに含まれる範囲（`GREEN` / `Apache-2.0` / `AGPL-3.0-only` Option 2 境界を維持）:**
  - 既存の 12 クレート正本 Rust ワークスペース（`factory-gate`, `core/yr-gen-supervisor`, `crates/*`, `prototypes/yr-env-gate`）および R019–R022 の限定的是正（Clippy `-D warnings` 是正、`yr-env-gate`/`yr-gen-supervisor` 間の型付き `boot_eligible` JSON 契約、Windows `WinHandleLockGuard`＋`NtfsAclGuard` 二重隔離順序是正、Linux/Windows クロスプラットフォーム CI）。
  - 隔離された R014–R016 Rust 検証プロトタイプ（`prototypes/yr-ciep-p018-r014-isolated/`、`#![forbid(unsafe_code)]`、外部依存ゼロ、共有添字は `authority_effect = "NONE"`）— `BLOCKER-01..04` が `OPEN` である間は正本 `prototypes/yr-ciep-p018` へ統合しない。
  - 公開 GREEN 合成 80 例データセット（`data/green_80_r015/green_80_dataset.json`、`sha256: f54b70f76bd42960fce81e9f17610daaec1f20e2e7aade21cfdaf5a563cae422`、OSS/Waldo コードゼロ、認証情報ゼロ）。
  - 英語正本および日本語副本文書群（`README.md`/`README.ja.md`, `docs/ARCHITECTURE_OVERVIEW.md`/`docs/ARCHITECTURE_OVERVIEW.ja.md`, `KNOWN_LIMITATIONS.md`/`KNOWN_LIMITATIONS.ja.md`, `EVIDENCE_BOUNDARIES.md`/`EVIDENCE_BOUNDARIES.ja.md`, `RELEASE_NOTES.md`/`RELEASE_NOTES.ja.md`）。
- **厳格に除外される範囲:**
  - `R007` 凍結アーカイブ（`R007_PUBLICATION: FROZEN`）。
  - Sieve 単体バイナリおよび Sieve 単体配布（`SIEVE_STANDALONE_PUBLICATION: PROHIBITED`、`SIEVE_UNGOVERNED_EXECUTION: PROHIBITED`）。
  - 非公開試行ハッシュ連鎖原本、非公開ログ、`RED`/`AMBER` データ、API キー、未検証の第三者コード。

## 3. 維持される統治 HOLD

`INDEPENDENCE: HOLD`、`INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`、`SAFETY_CERTIFICATION: NOT_COMPLETED`、`LEGAL_REVIEW: HOLD`、`FULL_AB_QUALIFICATION: HOLD`、`R007_PUBLICATION: FROZEN`、`CANONICAL_YR_CIEP_P018_BLOCKERS: BLOCKER-01..04 OPEN`、`R016_C022_SPEC_GATE_FP: UNRESOLVED`、`R016_TRACE_COMPLETENESS: HOLD`。
