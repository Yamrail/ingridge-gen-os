# 01_IMPLEMENTATION_DELTA — F01 修正前後の実装確定（WP01）

- **監査スキーマ**: `YR_CIEP_P018_F01_DIRECT_COMPARISON_IVV_R001`
- **実行モード**: `LOCAL_READ_ONLY_IVV`（原本ファイル改変 0、コミット/プッシュ 0）

## 1. 比較対象の厳密な特定（原本同一性）

| 項目 | 旧実装（F01 修正前） | 新実装（F01 修正後） |
|---|---|---|
| **種別** | ZIP パッケージ固定プロトタイプ（Git 履歴外） | Git 正本コミット（`Yamrail/ingridge-gen-os`） |
| **Commit / Artifact SHA** | `old_commit_sha: NOT_IN_GIT`<br>`artifact_sha256: 6cd9b39231cc0fd4b17ce2472078e78e9df40aeb5fbc4bb417c4d72b69a62ca7`<br>（`YR_CIEP_P018_PACKAGE_20261218.zip` `d23e0961...` 内 `prototype-audit-fix/src/main.rs`） | `new_commit_sha: 8a33c241b50a9368f9f3eff752779892e9a712ca`<br>（tag `v0.2.0-ciep-p018-hold`、`prototypes/yr-ciep-p018/src/index.rs` `sha256: 6573dacb77dfe374...`） |
| **Dirty Working Tree** | 読み取り専用展開原本（改変なし） | `git diff --stat` = **CLEAN**（未コミット変更混入 0） |

> **誠実な開示**: 旧実装は `Yamrail/ingridge-gen-os` の過去 Git commit ではなく、受領パッケージ `YR_CIEP_P018_PACKAGE_20261218.zip` 内の固定ファイル `prototype-audit-fix/src/main.rs`（748 行）である。両者の SHA-256 同一性を照合し、同一原本からの差分を確定した。

## 2. 対象関数と呼出経路

- **旧実装 (`prototype-audit-fix/src/main.rs`)**:
  - `Index::register(&mut self, r: IndexRecord)` (L211–L254) → `Index::observations(&self, &r.entity_id)` (L200–L205) → 全ペア走査ループ (L238–L248) → `self.conflicts.contains(&c)` 線形検索 (L243, L246) → `Vec::push`
  - `Index::effective_assessment(&self, entity: &str)` (L283–L296)
- **新実装 (`prototypes/yr-ciep-p018/src/index.rs`)**:
  - `Index::register(&mut self, rec: IndexRecord)` (L100–L295) → `entity_revisions: BTreeMap<String, BTreeSet<String>>` / `entity_head_rev: BTreeMap<String, String>` / `entity_states: BTreeMap<String, BTreeSet<String>>` による $O(\log n)$ 添字照合 → `self.conflicts: BTreeSet<String>::insert(...)` (L242–L266)
  - `Index::effective_assessment(&self, entity: &str)` (L366–L432)

## 3. コアコード差分（F01 箇所）

### 旧実装（L238–L248: 全ペア比較＋`Vec::contains` 線形走査）
```rust
let prior: Vec<(String, String, String)> = self.observations(&r.entity_id).iter()
    .map(|o| (o.revision_id.clone(), o.normalized_state.clone(), o.observation_id.clone())).collect();
for (prev_rev, prev_norm, prev_obs) in &prior {
    if *prev_rev != r.revision_id {
        let c = format!("REVISION_CHANGE entity={} old_revision={} new_revision={} relation=UNKNOWN",
            r.entity_id, prev_rev, r.revision_id);
        if !self.conflicts.contains(&c) { self.conflicts.push(c); } // O(|conflicts|) = O(k^2) 線形走査！
    } else if *prev_norm != r.normalized_state { ... }
}
```

### 新実装（`src/index.rs` L242–L266: エンティティ別添字集合＋ヘッド遷移 1 件記録＋`BTreeSet` 重複排除）
```rust
let ent = rec.entity_id.clone();
let revs = self.entity_revisions.entry(ent.clone()).or_default();
if !revs.is_empty() && !revs.contains(&rec.revision_id) {
    let prev_head = self.entity_head_rev.get(&ent).cloned().unwrap_or_default();
    self.conflicts.insert(format!(
        "REVISION_CHANGE entity={} prev_head={} new_rev={} relation=UNKNOWN",
        ent, prev_head, rec.revision_id
    ));
}
revs.insert(rec.revision_id.clone());
self.entity_head_rev.insert(ent.clone(), rec.revision_id.clone());
```

## 4. 不変条件の比較（旧版 vs 新版）
- **保持された不変条件**: `authority_effect == "NONE"`, `permission_from_ciep() == None`, 複数リビジョン時の `effective_assessment == "CONFLICT"`, 追記専用履歴（削除禁止）。
- **新版で強化された不変条件**: F02（64-hex 検証＋未バインド `UNKNOWN`）、F03（`OBSERVATION_CONTENT_CONFLICT` の評価降格）、F04（関係ギャップの評価降格）、F05（`add_rel` 境界検証）、F06/F07（表記揺れ・空白証跡拒否）、F08（7 セクション完全監査ハッシュ）、F13（256-bit 衝突キー）。
