# 盤面 (board-dag) 試作

ゴム印連鎖の袋小路への回答試作。盤面が先、共署は後。

- `board.py` — DAG盤面本体。ノード=作業/未決/成果物、属性=状態/格(表示・実行)/理由コード/期限/深さ/深刻度/CVSS概算/概要/詳細
- `sample_factory.py` — Factory Gate未決を載せたサンプル。`python3 sample_factory.py`（デフォルトは一時ディレクトリへ出力し同梱ファイルを破壊しない。上書き時は `--write-in-place` または `--out-dir` を明示）
- `test_board_severity.py` — 深刻度表示層テスト17件。`python3 -m unittest test_board_severity`
- `test_board_cvss_discipline.py` — CVSS付与規律A+非対称性テスト19件。`python3 -m unittest test_board_cvss_discipline`
- `test_board_flash_estimate.py` — 未掲載内訳分離＋速報格テスト17件。`python3 -m unittest test_board_flash_estimate`
- `test_board_fence.py` — カラーコーン囲い札＋版上げゲート＋Sieve/公開ゲートテスト28件。`python3 -m unittest test_board_fence`
- `test_board_unfence_whitelist.py` — 版上げ時札外し判定 (ホワイトリスト) テスト15件。`python3 -m unittest test_board_unfence_whitelist`
- `test_board_state_transition_hardening.py` — R003 状態遷移ハードニング回帰テスト21件（ST01〜ST15封鎖・13次元ホワイトリスト網羅・2,000ステップ状態遷移ファザー）。全スイート合計117件。`python3 -m unittest discover -p "test_*.py"`
- `board_factory.html` / `board_factory.json` — サンプル出力（R003 同期済み）

## 深刻度表示層 (2026-12-15)
- なぜCVSSか（理由付け、2026-12-15 ユーザー）: 日本人ならCVSSをマグニチュードで説明すると一撃で分かる。9は東日本大震災級、8くらいから巨大地震のカテゴリ。エンジニア以外の人でも分かりやすい表記にする為にこの値を採用する。決定論ツールが機械的に表示すれば、8とか出てきたら否が応でも対応しなきゃならん、となる。その時は確認する前に直ちに対応（津波てんでんこ）。要は「ここミスると大地震級ですよー」という警告盤面で、ほっとくと大変。脅威度判定は従来コーディングエージェントに付いていなかった
- Critical: 全数表示。容量制限でも切り捨てない。詳細まで出す
- High: 概要表示（一行summary＋CVSS概算のみ、詳細は出さない）。`high_summary_limit`超過分は未掲載へ
- Medium以下: 件数表記のみ。個別件名は深刻度面・HTML面に出さない（未決棚/frontierも同じ面では件数のみ）
- CVSS概算: High以上は必須。深刻度帯域（critical 9.0-10 / high 7.0-8.9 / medium 4.0-6.9 / low 0.1-3.9 / none 0）と不一致・範囲外・未分類への付与は `Board.add` で fail-closed 拒否。Highはsummaryも必須
- 未掲載の置き場所（ねいろ>>787）: Medium以下集約＋High overflow＋深刻度未分類を、内訳付き件数として盤面に常設表示。0件でも置く（「無い」ことを明示）。overflowしたHighの最大CVSS概算も隠さない
- テキスト出力の「全ノード」は全量ダンプ面として別面扱い（深刻度面の集約規則とは分離）

## CVSS付与規律 A + 非対称性 (2026-12-15)
表示が機械的でも付与が自己申告なら警告盤面の信頼が崩れる (F3と同型) ため、入口と変更手続きに規律を入れた。
- A 根拠欄必須: High以上は `basis_code` (固定語彙 KEY_COMPROMISE / BUDGET_BREACH / EVIDENCE_FORGERY / EGRESS / AVAILABILITY / OTHER)・`assigner` (付与者)・`evidence_pointer` (指し先) が必須。欠けたら `Board.add` が fail-closed 拒否。未知の basis_code も拒否 (語彙ドリフト防止)。根拠欄は深刻度面・HTML面にも表示する
- 非対称性 (津波てんでんこ、警報は速く解除は慎重に): `Board.change_severity` で引き上げ (ランク上昇 / CVSS概算上昇) は即時・無条件 (理由・台帳手続き不要。ただしHigh以上へ上げる場合は根拠欄必須)。引き下げ (ランク低下 / CVSS概算低下 (帯域内含む) / CVSS削除) は `reason_code` + 新しい指し先 + JSONL台帳 (`Board(severity_ledger_path=...)`) への記録が必須。どれか欠けたら拒否しノード不変。既存の evidence_pointer は旧評価の指し先なので引き下げの指し先には数えない
- 同じidの再 `add` は引き下げ手続きの迂回になるため拒否。深刻度変更は `change_severity` 経由のみ
- 台帳が設定されていれば引き上げ・据え置きも記録する (摩擦はかけないが跡は残す)。台帳へ書けなければノードは変更しない

## 未掲載内訳分離 + 緊急地震速報式の概算格 (2026-12-15、ねいろ>>795)
- 未掲載の中身を分ける: `capacity_dropped` (容量で落とした分 = High overflow＋Medium以下集約。分類済みで、次は表示順の問題) と `not_yet_dug` (まだ掘ってない範囲 = 深刻度未分類。確認そのものが未完了で、次は掘る/分類する問題)。混ぜると照合は合っても「見てない範囲」が容量の話に紛れる。`not_yet_dug` 内訳は `undug_scope` (`dug=False` の未掘札) と `awaiting_classification` (掘ったが未分類)。未掘札に深刻度/CVSSは付けられない (付けたら掘ったことになる、fail-closed)。0件でも両方常設表示
- 概算の格 `estimate_grade`: `flash` (速報) / `confirmed` (確定)。緊急地震速報式で、速報は概算のまま帯域を跨いで即時表示し確認前に動いてよいが、表示に「速報」と明記して確定判定の顔をしない。概算の既定は flash (未指定は `add` 時に flash へ正規化)。confirmed を名乗るには深刻度を問わず根拠欄必須 (直接 confirmed で add する自己申告確定も塞ぐ)
- 速報帯域跨ぎ (`flash_band_cross`): 引き上げは即時・無条件のまま。速報で動いた理由 (`acted_reason`、無ければ basis_code) を跡に残す。跡は `Board.severity_records` に常時残し、台帳ファイル設定時は JSONL にも書く (警報を台帳設定待ちで止めない)
- 確定遷移 `Board.confirm_estimate`: flash→confirmed は確認した実物への新しい指し先が必須。速報が外れていて数値/帯域が下がる場合は訂正 (`flash_correction`) として引き下げ手続き (理由コード+指し先+JSONL台帳) を通し、速報で動いた理由 (`flash_acted_reason`) を訂正レコードに引き継ぐ。確定→速報へ戻す (`estimate_reopened`) も引き下げ手続き必須

## カラーコーン囲い札 + 版上げゲート (2026-12-15)
速報の賞味期限は時間ではなく版。Issueに持ってくだけでは分かってるのに放置になるので、版上げを対応必須の境界にする。
- 版上げゲート `Board.version_bump_gate` / `bump_version`: 0.x の x-up (minor/major 上昇) 時、High以上の flash 未確定は確定するか Issue行き＋囲い (`Board.fence`) 済みでないと版上げ HOLD (版は変わらない)。patch 上昇はゲート対象外だが flash 一覧は信号に残す。Medium以下の flash は囲い必須にしない (囲いの量産・承認疲労防止。線引きは要人間判断) が `flash_below_gate_scope` として信号に残す。現在の版が未設定では版上げできない
- 版上げ後は Sieve 必須: Sieve 未実行のまま次の x-up は重ねられない。公開ゲート `Board.publish_gate`: 現行版で Sieve 未実行 / Sieve finding が未処理 (done で塞いでも fence で囲ってもいない) / High以上 flash が未囲い、のいずれかで HOLD。`record_sieve_run` は finding が盤面のノードであることとレシート指し先が必須 (見えた所が文章の中に消えないように)
- 囲い札 `FenceTag` (frozen): 理由コード (固定語彙 FLASH_UNCONFIRMED / SIEVE_FINDING / KNOWN_HOLE / OTHER)・Issue指し先・囲った版・周囲依存 (upstream/downstream 直接 + 下流推移閉包 + 周囲ノードの囲った時点の姿) を独立で書く。依存は DAG から導出したスナップショットで、`fence()` は依存リストを受け付けない。依存を変える経路は DAG 側 (`add` の depends_on / `add_dependency`、循環・自己依存・重複・未知ノードは拒否) だけ。Moot との二重管理にしない: 正本は DAG、札は導出。囲った後に DAG が変わったら `fence_view` が drift (追加/削除された依存) を信号として出す。盤面に無い依存先 (前方参照) も札に書き、未解決として扱う
- 囲いを外す `Board.unfence` は解除手続き (fail-closed)。判定は下記ホワイトリスト判定 `judge_unfence` 一箇所を通る。downstream の未解決は記録に信号として残すが解除自体は塞がない (塞いでいる先の作業が残るのは通常状態。この解釈は要人間判断)。囲う操作自体は即時 (台帳未設定でも止めない)
- 表示: カラーコーン囲いは深刻度集約より優先して個別表示 (Medium以下でも囲いを件数に沈めない)。テキスト・HTMLとも 0件でも常設。Critical/High 行には [囲い] 印。`severity_view` / `to_dict` にも囲いと公開ゲート信号を含む

## 版上げ時の札外し判定 = ホワイトリスト (2026-12-15 / R003 13次元強化)
札を外す時に対処できてるかを機械的に調べる。ブラックリスト (禁止条件の列挙) ではなくホワイトリスト (通っていい状態遷移の集合) で見る。
- 状態空間: 囲い理由 / 概算格 / 掘ったか / 深刻度分類 / ノード妥当性 / 依存先状態 / Sieve finding 状態 (`not_finding` / `finding_done_verified` / `finding_done_sieve_pending` / `finding_open`) / ノード状態 / 照合リスト / 理由 / 指し先 / 台帳 / 実行者 (`actor_status`) の13次元直積 `1,658,880` 組合せ (`UNFENCE_STATE_SPACE`)。許可遷移は `_unfence_admits` に明示された `44` 組合せだけ (`FLASH_UNCONFIRMED` 20 + 他3理由×8)。未知の値・表に無い組合せは全て HOLD。`unfence_whitelist_state_space()` が全組合せを網羅列挙して許可数を数える
- 実物照合 (実質条件): `FLASH_UNCONFIRMED` 囲いは `estimate_grade == 'confirmed'` のみ許可（概算削除による `none` 逃亡は不許可: ST05）。Sieve finding / 既知の穴 / その他の囲いはノード `done` が必須。Sieve finding は最新版の Sieve 再実行完了 (`finding_done_verified`) まで解除不可 (ST06)。依存先は直接+推移とも全て `done` かつ囲われていないこと。未掘・深刻度未分類・盤面不変条件の破れは外せない
- 手続き条件: `checked_dependencies` が現在の周囲依存と完全一致、理由コードは `UNFENCE_ALLOWED_PAIRS` による `(fence_reason, unfence_reason)` 許可ペア制約付き、解決の指し先は Issue 自体・旧根拠・過去使用済みポインタ (`used_pointers`) ではない新しい指し先、JSONL 台帳必須、非空 `actor` 必須 (ST10)
- `Board.judge_unfence` は状態を変えず全13条件を列挙検証し、実質条件と手続き条件を分けて返す。`Board.unfence` も同じ判定を通り、台帳レコードに判定の跡 (`whitelist_judge`) を含める
- 版上げ一括判定 `Board.version_bump_unfence_report(new_version, proposals)`: 版上げゲート信号 + 全札判定 + 状態空間要約。外せる札 / 実質済み手続き欠け / 対処未了を分け、外せる+外せない=全札で照合する

## R003 状態遷移ハードニング (ST01〜ST15 封鎖, 2026-12-15)
R002 試作に対する独立反証で実証された15件の状態遷移・整合性・Windows実機欠陥を fail-closed で封鎖した。
- **ST01/ST02 (Sieve 累積保持)**: `record_sieve_run()` は未 `done` の finding を上書き消去せず累積保持し、版上げ (`bump_version`) でも未 `done` finding を持ち越す。未処理 finding が残る版上げは HOLD。明示的取り下げは `dismiss_sieve_finding()`（理由コード＋新ポインタ＋`actor`＋台帳）のみ許可
- **ST03 (囲い理由偽装防止)**: `FLASH_UNCONFIRMED` は `flash` ノード限定、active Sieve finding には `SIEVE_FINDING` を強制（既囲いノードに後から finding が付いたら `SIEVE_FINDING` へ自動昇格）、解除理由ペアを `UNFENCE_ALLOWED_PAIRS` で拘束
- **ST04 (patch 版上げバイパス封鎖)**: `sieve_required == True` の間は patch 版上げも `SIEVE_PENDING_FROM_PREVIOUS_BUMP` で HOLD
- **ST05/ST06 (公開・版上げゲート強化)**: ゲート先頭で全ノード不変条件＋DAG無循環性を検証し、`publish_gate()` で未完了・未囲い Critical (`CRITICAL_UNHANDLED`) および未掘・未分類 (`NOT_YET_DUG_OR_UNCLASSIFIED`) を HOLD
- **ST07 (`frozen Node` + 状態機械)**: `Node` を `@dataclass(frozen=True)` 化し、`Board.transition_state()` を新設（`-> done` は `dug=True`・全上流 `done` かつ未囲い・ポインタ・`actor` 必須、`done ->` 巻き戻しは理由コード＋新ポインタ＋`actor` 必須）
- **ST08/ST09/ST10/ST11/ST12/ST13**: `frontier()` / `fence_view()` / `approve()` の整合統一、`Board.add()` の循環・重複・文字列 `depends_on` 拒否、`actor` 必須＋`used_pointers` 使い回し禁止、`version` 正規化、`change_severity` 直接 `confirmed` 遷移の `direct_confirmed` 監査、`assert` 撤去 (`python -O` 耐性)・bool/0.1刻み外CVSS拒否
- **ST14/ST15 (Windows実機・表示整合)**: 全 `open()` へ `encoding="utf-8"` と `with` を強制、`sample_factory.py` のデフォルト非上書き化、HTML/テキストの容量落ちHigh・Medium以下露出規則統一、初期 `add` 時の `initial_severity` 記録

## 判定の型
- 未決の価値 = 解けると開く下流範囲（推移閉包）、実行/表示で分けて数える
- 張り替え判定: 開く範囲に実行の格があれば HUMAN_COSIGN_REQUIRED、表示のみなら SIGNED_ENVELOPE_SUFFICES（ねいろ >>781 の切り分け）
- 承認: 人が盤面を見て承認 → 共署が要る箇所だけ抽出。それ以外は印なし。連鎖はここで止まる
- 止め際台帳: 深さ・判断・理由コード・結果をJSONL記録、深さ分布を集計。掘り込み深さは実測で決める

## 未決 / UNKNOWN
- 深さの適正値は未測定。台帳を回して分布を取るのが次
- 価値の重み付け（下流個数以外の価値）は未定義
- 盤面の更新経路（伝票から導出する形）は未実装。現状は手書きノード
- CVSS概算の算定根拠（ベクタ・概算の許容誤差・再評価契機）は未決。付与者と根拠コードと指し先の記録はAで必須化したが、数値の妥当性自体は未検査。サンプル値は表示試作用の概算例で、実測評価ではない
- basis_code 固定語彙の中身は試作候補で確定語彙ではない。引き下げ理由コードの語彙も未決 (現状は自由文字列、必須なのは存在のみ)
- 初期付与で Medium以下に沈める経路や嘘の根拠欄の真偽自体は防げない（`Node` 直接書き換えは R003 で `@dataclass(frozen=True)` により構造封鎖済み）。B (決定論対応表 / Q017 `yr-cvss4` 接続) / C (異種第二付与者) は棚
- High概要の上限件数（容量）の既定値は未決。現状 `high_summary_limit=None`（無制限）、超過時の未掲載遷移のみ実装
- 深刻度の付与基準（何をCritical/Highとするか）は未決。未分類は未掲載に数えて可視化するのみ
- 速報の賞味期限は版上げゲート (x-up 時に対応必須) として実装したが、時間軸の有効期限・確定までの猶予、速報が外れた率の集計 (速報精度の物差し) は未決
- 緊急 patch リリース時に `sieve_required=True` を例外突破する手続き（緊急フラグ＋共署＋台帳）の要否は未決
- `done` 巻き戻し (`transition_state`) 時の下流 `done` ノードの扱い（連鎖 reopen か警告留めか）は未決
- 札外しホワイトリスト: `UNFENCE_REASONS` 語彙や `UNFENCE_ALLOWED_PAIRS` 制約は試作候補で要人間判断。指し先の実在・内容の照合は未検証で、文字列の新規性 (`used_pointers`) までしか機械判定していない
- 囲い札: `fence_reason` 固定語彙は試作候補。Issue指し先の実在は未検証。依存の削除 API は置いていない。downstream 未解決が解除を塞がない解釈、Medium以下 flash が版上げゲート対象外の線引きは要人間判断
- 未掘範囲の札の粒度 (何を1件と数えるか) と、掘り終わりの判定基準は未決。現状は手書き札の件数のみ
- プロセス再起動後に JSONL 4台帳（severity / fence / state / stop）から `Board` 状態と `used_pointers` を完全リプレイ復元する永続化仕様は未実装
- ローカル Windows 環境にはソーススキャナ (`yr_screen`) が未配備のため、R003 最終状態の S4 Sieve ゲートは `publish_gate: HOLD (SIEVE_TOOL_NOT_FOUND)` として記録している
