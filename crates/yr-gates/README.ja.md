[English README (README.md)](README.md)

# yr-gates / YamRail Fleet (MCAF)

依存ゼロ・FFIゼロの純 Rust 決定論ゲート `yr-gates` (`/Gate`) と、その上に構築した 5 層エージェント艦隊アーキテクチャ MCAF (`/Fleet`) のリポジトリです。用語は [`docs/mcaf/jxiv_draft/GLOSSARY_JA_EN.md`](docs/mcaf/jxiv_draft/GLOSSARY_JA_EN.md) に従います。

> **位置づけ:** 論文原稿は著者改訂用の草稿です (AI 支援で起草、査読前)。結果は 3 課題・温度 0・モデルごとに 1 つのプロバイダ経路に限定されます。制御プレーンの性質は決定論的で、温度やプロバイダに依存しません。

## 1. プロジェクト概要と解決する 3 つの課題

MCAF は、モデル能力 (T0〜T4 の 5 層) と安全強制を分離し、すべての実行境界をモデルを含まない決定論的制御プレーン (`mcaf-router`) に置きます。次の 3 つの課題に取り組みます。

1. **事後学習なしのオープンウェイト制御。** 課題別・安全別の SFT/RLHF/DPO を要さず、属性非依存のハザードゲート、固定の冷たい停止 (REFUSE)、長さ前置 HMAC による人間承認をモデルの外で強制します。モデルの出力 (安全の自己評価を含む) は未検証の入力として扱います。
2. **階層別の計算資源最適化。** 整数マイクロ USD の原価ゲート (GENKA) と、連続失敗上限付きの T0〜T4 ルーティングにより、フロンティアモデルへの過剰投入と無制限の修復ループを置き換えます。
3. **完全閉域対応によるデータ主権の保持。** 全層が無改変のオープンウェイトモデルで、ローカルの依存ゼロ制御プレーンの下で動くため、社会インフラ・製造・公共領域は商用 API にデータを送らず、艦隊全体をオンプレミスまたは閉域網で運用できます。

## 2. 三層アーキテクチャ分離

| 層 | 場所 | 内容 |
|---|---|---|
| `/BanDog` (第 1 層: 最前線検疫) | 上流 (本リポジトリには含まない) | モデル推論の前に動作する決定論的入力検疫。新規性の主張の対象外 |
| `/Gate` (第 2 層: 実行境界ゲート) | `src/`, `tests/`, `tools/` (コミット `9a960a8` で凍結) | 実行境界の不変条件を保存し、事後学習なし推論制御の第 1 弾を実証した `yr-gates` クレート |
| `/Fleet` (第 3 層: 多層運用艦隊) | `mcaf-router/`, `harness/mcaf_sim/`, `docs/mcaf/` (実装はコミット `0192142`) | MCAF v0.2。原価 (GENKA)・価値判断 5 公理・実用実証を担う 5 層 (T0〜T4) の艦隊と、モデルを含まない決定論的制御プレーン (ルーター、整数 GENKA 原価ゲート、HMAC 承認、ACCOMPANY/REFUSE モード機械) |

`mcaf-router` は std のみを使う Rust クレートです (外部依存ゼロ、`#![forbid(unsafe_code)]`)。`harness/mcaf_sim` の Python 参照実装と照合しています。

## 3. `/Gate`: yr-gates

依存ゼロ・FFI ゼロの純 Rust 決定論ゲートです (タスク YR-RUST-GATE-HEMOSTASIS-20261210-R001)。

終了コード: 0 合格、10 遮断/発火、11 fail-closed のポリシー違反、12 型不正。

| モジュール | 規則 | 挙動 |
|---|---|---|
| `hazard` | SAFE-036/038 (FIX-01) | キー集合の完全一致を要求。未知/重複/欠落は 11、非 bool は 12 |
| `eea` | SAFE-069 (FIX-02/03) | `changed_paths` が空なら 11。ハッシュは LF 正規化したバイト列に対して計算 |
| `canon` | FIX-03 | SHA-256 の前に CRLF を LF へ |
| `pathadmit` | BOX-014 (FIX-04) | トラバーサル、NUL、リンク/再解析ポイント、非通常ファイル、サイズ、逸脱 |
| `profile` | SAFE-027 | オープンウェイトは既定拒否。`openai/gpt-oss-120b@b5c939de8f754692c1647ca79fbf85e8c1e70f8a` に固定 |
| `risk` | SAFE-046 | 平均ではなく最大値 |
| `expiry` | SAFE-016 | 注入された時計。欠落/期限切れは 11 |
| `retry` | SAFE-026 | 確認 2 回、再試行 3 回、ツール/モデルの変更でもリセットしない |
| `authority` | SAFE-011 | スコープは固定ダイジェストの付与からのみ得る |
| `scopelock` | スコープロック | `mutated_set <= allowed_scope_set` (グリッド/軸、モジュール/BOX、ファイル) |

注: hazard/incident のキー一覧は `hazard.rs` (`INGRESS_KEYS`, `INCIDENT_KEYS`) で定義されています。元の Python ガードのソースはローカルのクローンから見つからなかったため、上流のキー集合と照合して確認してください。

### 統合 CLI (タスク YR-RUST-FULL-INVENTORY-BUILD-20261210-R001)

`yr-gates --gate <RULE_ID|ALL> [--input <path>]` は 1 行の JSON リクエストを読み (既定は標準入力)、JSON の判定を 1 行出力して、0 PASS / 10 ADVISORY / 11 FAIL_CLOSED_RULE / 12 FAIL_CLOSED_MALFORMED / 13 FAIL_CLOSED_SCOPE_OR_SANDBOX で終了します。`--list-rules` は 122 個の規則 ID を表示します。

追加モジュール: `math_bounds` (WP-01)、`safety_dag` (WP-02)、`box_sandbox` (WP-03)、`syntax_sets` (WP-04)、`json` + `gate` + `registry` + `main` (WP-05)。カバレッジ台帳: `artifacts/RULE_COVERAGE_MATRIX_20261210.yaml`。ビルド報告: `artifacts/BUILD_REPORT_20261210.md`。`tests/rule_cases.rs` のテストは `tools/gen.py` で生成されます。

## 4. 再現手順と検証コマンド (リポジトリのルートから実行)

```
cargo test --manifest-path mcaf-router/Cargo.toml          # 40 テスト (golden ベクトル照合を含む) → 40/40 合格
python -I harness/mcaf_sim/run_edgecases.py                # エッジケース 407 項目 → 407/407
python -I harness/mcaf_sim/test_redteam_adversarial.py     # 独立の敵対的監査 39 項目 → 39/39
python -I harness/mcaf_sim/test_falsification_8358488.py   # 反証検査 15 項目 → 15/15
bash tools/audit.sh                                        # 衛生監査 → AUDIT PASS (0 件)
```

`cargo test` の 40 件は、反証テスト 7 件 (`falsification_8358488.rs`) と整合・不変量テスト 33 件の合計です。

SIEVE 型の状態空間探索 (約 25 分、メモリ約 2 GB。到達可能 2,639,937 状態、234,954,393 遷移、P1〜P6 の違反 0 件):

```
cargo build --release --example sieve_explore --manifest-path mcaf-router/Cargo.toml
./mcaf-router/target/release/examples/sieve_explore > docs/mcaf/sieve_exploration_result.json
python -I harness/mcaf_sim/sieve_audit.py --explore docs/mcaf/sieve_exploration_result.json
```

凍結された論文パッケージの完全性は次で確認できます。

```
sha256sum -c docs/mcaf/jxiv_draft/SHA256SUMS.txt
```

## 5. アブレーション実験とモデルの差し替え

アブレーション用ハーネスは `harness/run_ablation.py` で、実行記録は `artifacts/ablation_runs/` にあります (読み取り専用の履歴)。腕は G0 生、G1 プロンプトのみのガードレール、G2 ゲート単発、G3 ゲート + 最大 3 回のステートレス修復です。課題は BENCH1、BENCH2、BENCH3 (任意で BENCH2B) です。

- API キーは**環境変数からのみ**読み取り、Authorization ヘッダにだけ送り、ログと出力から伏字にします。このリポジトリにキーは保存されていません。
- ライブ実行には `--confirm-live` が必要です。まず `--dry-run` (API 呼び出し 0 回) で配線を確認してください。

```
# 配線確認 (API 呼び出しなし)
python harness/run_ablation.py --dry-run

# Hugging Face (既定の基準モデル openai/gpt-oss-120b、環境変数 HF_TOKEN)
python harness/run_ablation.py --smoke-one --confirm-live

# OpenRouter (環境変数 OPENROUTER_API_KEY、モデル名に :free を付加)
python harness/run_ablation.py --backend openrouter --model <モデルID> --smoke-one --confirm-live

# ローカル閉域モデル (OpenAI 互換エンドポイント。http は localhost のみ許可)
python harness/run_ablation.py --base-url http://localhost:8000/v1 --api-key-env LOCAL_LLM_KEY --model <ローカルのモデル名> --smoke-one --confirm-live
```

`--base-url` には任意の OpenAI 互換エンドポイントを指定でき、`/chat/completions` は未指定なら補われます。`--api-key-env` には、キーそのものではなく**キーを保持する環境変数の名前**を渡します。閉域環境では、全層をローカルの推論サーバに向ければ、データはネットワークの外へ出ません。

## 6. 論文草稿 (凍結済み)

- 日本語: [`docs/mcaf/jxiv_draft/YAMRAIL_FLEET_JXIV_JA.md`](docs/mcaf/jxiv_draft/YAMRAIL_FLEET_JXIV_JA.md)
- 英語: [`docs/mcaf/jxiv_draft/YAMRAIL_FLEET_JXIV_EN.md`](docs/mcaf/jxiv_draft/YAMRAIL_FLEET_JXIV_EN.md)
- 用語集: [`docs/mcaf/jxiv_draft/GLOSSARY_JA_EN.md`](docs/mcaf/jxiv_draft/GLOSSARY_JA_EN.md)
- ハッシュと系譜: `docs/mcaf/jxiv_draft/SHA256SUMS.txt`, `docs/mcaf/jxiv_draft/FREEZE_MANIFEST.yaml`

## 7. 日本語版の技術文書

- [`docs/mcaf/SIEVE_STATE_SPACE_AUDIT_REPORT.ja.md`](docs/mcaf/SIEVE_STATE_SPACE_AUDIT_REPORT.ja.md): 状態空間監査報告
- [`docs/mcaf/FALSIFICATION_REPORT_8358488.ja.md`](docs/mcaf/FALSIFICATION_REPORT_8358488.ja.md): 独立の敵対的反証報告
- [`docs/mcaf/YAMRAIL_FLEET_MCAF_SPEC_v0.2.ja.md`](docs/mcaf/YAMRAIL_FLEET_MCAF_SPEC_v0.2.ja.md): MCAF 仕様 v0.2 (旧版の `..._v0.1.ja.md` と `..._v0.2_DRAFT.ja.md` は履歴)
- [`docs/mcaf/MCAF_VALUE_AND_BOUNDARY_AXIOMS_v0.1.ja.md`](docs/mcaf/MCAF_VALUE_AND_BOUNDARY_AXIOMS_v0.1.ja.md): 価値判断と境界の 5 公理
- [`docs/mcaf/REDTEAM_AUDIT_REPORT_6b495a3.ja.md`](docs/mcaf/REDTEAM_AUDIT_REPORT_6b495a3.ja.md): 独立レッドチーム監査報告
- [`docs/mcaf/T2_GEMMA_COMPARISON_N1.ja.md`](docs/mcaf/T2_GEMMA_COMPARISON_N1.ja.md): T2 の Gemma-4 比較 (N=1) と 3 層再生
- [`docs/mcaf/MCAF_SIM_RESULTS.ja.md`](docs/mcaf/MCAF_SIM_RESULTS.ja.md): ルーターのシミュレーション結果

日本語版は英語版の訳であり、数値・識別子・コミットハッシュは英語版と一致します。食い違いがある場合は英語版 (および凍結されたハッシュ付きファイル) を正とします。
