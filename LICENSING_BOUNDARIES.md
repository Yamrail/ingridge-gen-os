# Licensing Boundaries / ライセンス境界文書

**Author / Copyright**: Takehiro Otsu / YamRail  
**Effective Version**: `v0.5.0-r005` (2026-12-16)

---

## 1. Unified Workspace License (Apache-2.0) / 統合ワークスペースのライセンス

**English:**  
All source code, libraries, CLI tools, Python control-board modules, and documentation in this **Ingridge Generation OS Unified Workspace** repository are licensed under the **Apache License, Version 2.0** (full verbatim text in [LICENSE](LICENSE), copyright and attribution notices in [NOTICE](NOTICE)). Every Rust crate in `Cargo.toml` (`[workspace.package]` and all 11 member `Cargo.toml` manifests) explicitly declares `license = "Apache-2.0"`.

**日本語:**  
本 **Ingridge Generation OS 統合ワークスペース** リポジトリに含まれるすべてのソースコード・ライブラリ・CLI ツール・Python 制御盤面モジュール・ドキュメントは、**Apache License, Version 2.0**（全文は [LICENSE](LICENSE)、著作権および帰属表記は [NOTICE](NOTICE)）の下で提供されます。ルート `Cargo.toml` の `[workspace.package]` および全 11 クレート個別の `Cargo.toml` すべてに `license = "Apache-2.0"` を明記しています。

---

## 2. Dual-Licensing Boundary with Standalone GPL-3.0 / AGPL-3.0 Lines / 単独公開版（GPL/AGPL ライン）とのデュアルライセンス境界

**English:**  
Certain historical or standalone single-purpose YamRail repositories (e.g., standalone `Drawing-Validation`, `YamRail-Calculator`, `utf8-geom-avx2`, or earlier standalone `factory-gate` snapshots) have been published by the same copyright holder (**Takehiro Otsu / YamRail**) under **GPL-3.0 / AGPL-3.0** licenses.

- As the sole copyright holder of those original YamRail implementations, Takehiro Otsu / YamRail maintains this unified workspace as a **separate, cleanroom Apache-2.0 dual-licensed line**.
- **Strict Anti-Contamination Rule**: No third-party GPL, AGPL, or LGPL source code is copied into or linked by this workspace. The automated egress gate `yr-pub-quarantine` enforces `PQ11_LICENSE_POLICY` (rejecting any `Cargo.toml` containing `GPL`/`AGPL`/`LGPL` or missing `Apache-2.0`) and `PQ12_UNAPPROVED_GPL_HEADER` (rejecting unapproved GNU license boilerplate in `.rs` / `.py` source files).

**日本語:**  
過去の単独公開リポジトリ群（単独版 `Drawing-Validation`、`YamRail-Calculator`、`utf8-geom-avx2`、旧単独版 `factory-gate` 等）は、同一著作権者（**Takehiro Otsu / YamRail**）により **GPL-3.0 / AGPL-3.0** ライセンスで公開されています。

- これらオリジナル実装の単独著作権者として、Takehiro Otsu / YamRail は本統合ワークスペースを **独立したクリーンルーム Apache-2.0 ライン（デュアルライセンス運用）** として提供・保守します。
- **第三者 GPL/AGPL 混入防止規律**: 第三者の GPL / AGPL / LGPL コードのコピーおよびリンクは一切禁止されています。出口公開検疫ゲート `yr-pub-quarantine` が `PQ11_LICENSE_POLICY`（全 `Cargo.toml` の Apache-2.0 統一および GPL/AGPL/LGPL 拒否）および `PQ12_UNAPPROVED_GPL_HEADER`（`.rs` / `.py` 内への未承認 GNU ライセンスヘッダ混入拒否）を機械的に強制します。

---

## 3. Third-Party Attributions (`NOTICE`) / 第三者帰属表示

**English:**  
- **`crates/yr-cvss4`**: Incorporates CVSS v4.0 MacroVector lookup tables and rounding specifications derived from **FIRST.org** (`FIRSTdotorg/cvss-v4-calculator`, **BSD-2-Clause License**). Full attribution and license text are included in [NOTICE](NOTICE) and [crates/yr-cvss4/THIRD_PARTY_NOTICES.md](crates/yr-cvss4/THIRD_PARTY_NOTICES.md).
- `yr-cvss4` is strictly a **Display Sensor (`DISPLAY_GRADE`, `authority_effect: NONE`)** and provides no legal certification, warranty, or automated risk acceptance.

**日本語:**  
- **`crates/yr-cvss4`**: **FIRST.org**（`FIRSTdotorg/cvss-v4-calculator`、**BSD-2-Clause ライセンス**）由来の CVSS v4.0 MacroVector ルックアップ表および丸め規約を含みます。完全な帰属表記およびライセンス全文は [NOTICE](NOTICE) および [crates/yr-cvss4/THIRD_PARTY_NOTICES.md](crates/yr-cvss4/THIRD_PARTY_NOTICES.md) に同梱しています。
- `yr-cvss4` は判断権限を持たない **表示用センサー（`DISPLAY_GRADE`, `authority_effect: NONE`）** であり、法的認証・無保証・リスク受容判断を一切行いません。

---

## 4. Zero External Registry Dependencies Guarantee / 外部レジストリ依存ゼロの保証範囲

**English:**  
- **Rust (`Cargo.lock`)**: **0 external crates** from `crates.io` or git remotes. All 11 workspace crates depend strictly on the Rust standard library (`std`) and OS kernel interfaces (`unshare`/`setpriv` on Linux, Win32 JobObject/`CreateFileW` on Windows).
- **Python (`board_control/`)**: **0 external PyPI packages** (`board-dag` R003 and `yr_cvss4_bridge.py` use Python 3.11+ standard library only).
- **Scope Limit**: Host OS toolchain binaries (`rustc`, `cargo`, `python3`, Linux `unshare`/`setpriv`, Windows MSVC linker) are host environment prerequisites and are not bundled in this repository.

**日本語:**  
- **Rust (`Cargo.lock`)**: `crates.io` や外部 git リモート由来の外部クレートは **0 件** です。全 11 クレートは Rust 標準ライブラリ（`std`）および OS カーネル機構（Linux `unshare`/`setpriv`、Windows Win32 JobObject/`CreateFileW`）のみに依存します。
- **Python (`board_control/`)**: 外部 PyPI パッケージは **0 件** です（`board-dag` R003 および `yr_cvss4_bridge.py` は Python 3.11+ 標準ライブラリのみを使用）。
- **保証範囲の境界**: ホスト OS 上のツールチェイン（`rustc`, `cargo`, `python3`, Linux `unshare`/`setpriv`, Windows MSVC リンカ等）は実行環境の前提条件であり、本リポジトリには同梱しません。

---

## 5. R012 Option 2 (In-Repo Directory Separation — Non-Retroactive GA Roadmap) / 同一リポジトリ内ディレクトリ分離方針（非遡及）

**English (Authoritative):**  
Starting from the R012 integration branch (strictly **non-retroactive**; `v0.5.2-pre.2` and all earlier tags remain Apache-2.0 as released), `PQ11_LICENSE_POLICY` enforces per-directory license boundaries with `STRICT_ZERO_CROSS_LINK` (IPC / process-boundary separation only):

| Directory Scope | Allowed SPDX License | Cross-Link Policy |
| :--- | :--- | :--- |
| `core/**` (future GA core supervisor / kern-adapter) | `AGPL-3.0-only` OR `LicenseRef-YamRail-Commercial` | Must NOT link `crates/**` via Cargo path deps; interact via JSON/IPC only |
| `crates/**` (open safety components, incl. `yr-gates`, `yr-cvss4`, `yr-pub-quarantine`, `yr-moot-dag`) | `Apache-2.0` | Zero AGPL/GPL/LGPL deps; must NOT link `core/**` |
| `prototypes/**`, `benchmarks/**`, `evidence/**`, `docs/**` | `Apache-2.0` | Explicit `license = "Apache-2.0"` required in every `Cargo.toml` |

**日本語（副次）:**  
R012 統合ブランチ以降（**完全非遡及**：`v0.5.2-pre.2` 以前の既存タグは公開時の Apache-2.0 のまま不変）、`PQ11_LICENSE_POLICY` はディレクトリ別ライセンス境界および `STRICT_ZERO_CROSS_LINK`（プロセス／JSON IPC 境界分離のみ）を機械検証します。
