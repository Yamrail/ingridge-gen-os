#!/usr/bin/env python3
"""Sample board: Factory Gate undecided items on the board.

Severity / cvss_estimate values below are illustrative estimates
(表示試作用の概算例) for exercising the severity display layer,
not assessed vulnerability scores. 算定根拠は未決 (UNKNOWN).
basis_code / assigner / evidence_pointer も表示試作用の例示で、
High以上は根拠欄必須 (A) のため付けている。
概算の格: 既定は flash (速報)。local_verify のみ confirmed (確定)
の例示。undug_scope はまだ掘ってない範囲の札 (未掲載の未掘側)。
"""
import argparse, json, os, sys, tempfile
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(__file__))
from board import Board, Node, StopLedger

_parser = argparse.ArgumentParser(description="Sample board-dag demo")
_parser.add_argument("--out-dir", default="",
                     help="Directory to write board_factory.html/json (default: tempdir)")
_parser.add_argument("--write-in-place", action="store_true",
                     help="Explicitly overwrite bundled board_factory.html/json")
_args, _ = _parser.parse_known_args()

b = Board(version="0.5.3")
# artifacts / done
b.add(Node("factory_v053_zip", "Factory v0.5.3 ZIP凍結", "artifact", "done", "execution",
           severity="none", cvss_estimate=0.0))
b.add(Node("factory_v054_proto", "Factory v0.5.4 物差し版束縛試作 94テスト", "artifact", "done", "display",
           severity="none", cvss_estimate=0.0))
b.add(Node("local_verify", "ローカル実機検証 (clippy/87/hash)", "work", "in_progress", "execution",
           severity="high", cvss_estimate=7.8,
           summary="ローカル実機検証: clippy既知8件の裏に新規22件、網羅検査で解消確認",
           detail="Highは概要のみ表示されるため、この詳細は深刻度面に出ない",
           basis_code="OTHER", assigner="sample",
           evidence_pointer="sample_factory.py#local_verify",
           estimate_grade="confirmed"),
      depends_on=["factory_v053_zip"])
b.add(Node("jxiv6112_freeze", "Jxiv 6112 freeze hash確定", "work", "not_started", "execution",
           severity="medium", cvss_estimate=5.5),
      depends_on=["local_verify"])
# undecided shelf (Factory human decisions)
b.add(Node("u_cosign", "版変更リセットに人間共署が要るか", "undecided", "undecided",
           "execution", "HOLD_CHECK_SUITE_CHANGED", depth=3,
           severity="high", cvss_estimate=7.5,
           summary="物差し版リセットの共署要否: 実行格が解ける範囲は盤面で判定可能",
           basis_code="EVIDENCE_FORGERY", assigner="sample",
           evidence_pointer="sample_factory.py#u_cosign"),
      depends_on=["factory_v054_proto"])
b.add(Node("u_key_custody", "本番署名鍵の保管・定数時間", "undecided", "undecided",
           "execution", "KEY_CUSTODY_UNDECIDED", depth=2,
           severity="critical", cvss_estimate=9.1,
           summary="本番署名鍵の保管方法と定数時間性が未決",
           detail="鍵漏洩時は署名遷移全体の信頼が崩れるためCritical全数表示",
           basis_code="KEY_COMPROMISE", assigner="sample",
           evidence_pointer="sample_factory.py#u_key_custody"))
b.add(Node("u_ttl", "Capability TTL vs epoch同期間隔", "undecided", "undecided",
           "execution", "TTL_UNDECIDED", depth=2,
           severity="medium", cvss_estimate=5.3))
b.add(Node("u_budget", "予算単位・上限", "undecided", "undecided",
           "execution", "BUDGET_UNIT_UNDECIDED", depth=1,
           severity="high", cvss_estimate=7.1,
           summary="予算単位と上限が未決: 分割・再発行による総量破綻の入口",
           basis_code="BUDGET_BREACH", assigner="sample",
           evidence_pointer="sample_factory.py#u_budget"))
b.add(Node("u_paraphrase", "言い換え再発行の閾値", "undecided", "undecided",
           "display", "THRESHOLD_UNMEASURED", depth=4,
           severity="medium", cvss_estimate=4.8))
b.add(Node("u_hold_bulk", "HOLD一括承認ポリシー", "undecided", "undecided",
           "display", "POLICY_UNDECIDED", depth=2,
           severity="low", cvss_estimate=3.1))
# downstream work blocked by undecided
b.add(Node("prod_signing", "本番署名系の実装", "work", "not_started", "execution",
           severity="high", cvss_estimate=8.2,
           summary="本番署名系実装: 鍵保管(Critical)と共署要否(High)に塞がれている",
           basis_code="KEY_COMPROMISE", assigner="sample",
           evidence_pointer="sample_factory.py#prod_signing"),
      depends_on=["u_key_custody", "u_cosign"])
b.add(Node("capability_prod", "Capability本番運用", "work", "not_started", "execution",
           severity="medium", cvss_estimate=6.0),
      depends_on=["u_ttl", "u_budget"])
b.add(Node("factory_prod", "Factory本番化判断", "work", "not_started", "execution",
           severity="high", cvss_estimate=7.9,
           summary="Factory本番化判断: 署名系・Capability・freeze hashの先",
           basis_code="OTHER", assigner="sample",
           evidence_pointer="sample_factory.py#factory_prod"),
      depends_on=["prod_signing", "capability_prod", "jxiv6112_freeze"])
b.add(Node("board_display", "盤面表示の公開", "work", "not_started", "display",
           severity="low", cvss_estimate=2.5),
      depends_on=["u_paraphrase", "u_hold_bulk"])
# まだ掘ってない範囲の札: 深刻度は付けられない。未掲載の未掘側に入る
b.add(Node("undug_scope", "未掘範囲 (例: 本番運用系の網羅検査未実施)",
           "work", "not_started", "execution", dug=False))
# カラーコーン囲い: Critical 速報の未決を Issue行き＋囲いにする例。
# 札の依存 (塞ぐ先 prod_signing 等) は DAG から導出される
b.fence("u_key_custody", "FLASH_UNCONFIRMED",
        "sample_factory.py#u_key_custody-issue")

print(b.render_text())
print()
print("=== 深刻度面 (severity_view) ===")
print(json.dumps(b.severity_view(), ensure_ascii=False, indent=1))
print()
print("=== 深刻度面 High概要上限3件 (overflowは未掲載へ) ===")
print(b.render_severity_text(high_summary_limit=3))
print()
print("=== 張り替え判定 ===")
for n in b.undecided_shelf():
    print(n.id, json.dumps(b.judge_ruler_change(n.id), ensure_ascii=False))
print()
print("=== 承認 -> 共署抽出 (全未決を承認した場合) ===")
print(json.dumps(b.approve([n.id for n in b.undecided_shelf()]), ensure_ascii=False, indent=1))
print()
print("=== 未決が塞いでいる範囲 ===")
print(json.dumps(b.blocked_by_undecided(), ensure_ascii=False, indent=1))

# stop ledger demo
led = StopLedger(os.path.join(tempfile.gettempdir(), "board_stop_ledger.jsonl"))
if os.path.exists(led.path): os.remove(led.path)
led.record("u_paraphrase", 4, "stop", "THRESHOLD_UNMEASURED", "言い換え20/20 slip測定済み、閾値議論は空中戦")
led.record("u_cosign", 3, "continue", "BOARD_FIRST", "盤面で判定できる形にした")
led.record("u_hold_bulk", 2, "stop", "POLICY_UNDECIDED", "")
led.record("digging_depth", 5, "stop", "NO_MEASUREMENT", "実測なしに深掘りしない")
print()
print("=== 止め際台帳 集計 ===")
print(json.dumps(led.aggregate(), ensure_ascii=False, indent=1))

# CVSS付与規律 A + 非対称性デモ (別盤面。本盤面のHTMLには影響しない)
print()
print("=== CVSS付与規律 A + 引き下げ手続きデモ ===")
demo_ledger = os.path.join(tempfile.gettempdir(), "board_severity_ledger.jsonl")
if os.path.exists(demo_ledger): os.remove(demo_ledger)
d = Board(severity_ledger_path=demo_ledger)
d.add(Node("demo", "デモ件名", severity="medium", cvss_estimate=6.9))
try:
    d.change_severity("demo", "high", cvss_estimate=8.0, summary="概要")
    print("根拠なし引き上げ: 通ってしまった (NG)")
except ValueError as e:
    print("根拠なしでHighへ引き上げ: 拒否 ->", e)
print("根拠付き引き上げ (理由不要):",
      d.change_severity("demo", "high", cvss_estimate=8.0, summary="概要",
                        basis_code="EGRESS", assigner="sample",
                        evidence_pointer="sample_factory.py#demo")["direction"])
try:
    d.change_severity("demo", "medium", cvss_estimate=6.9)
    print("理由なし引き下げ: 通ってしまった (NG)")
except ValueError as e:
    print("理由なし引き下げ: 拒否 ->", e)
print("理由+指し先付き引き下げ:",
      d.change_severity("demo", "medium", cvss_estimate=6.9,
                        reason_code="REASSESSED",
                        downgrade_pointer="sample_factory.py#demo-recheck",
                        actor="sample")["direction"])
with open(demo_ledger, encoding="utf-8") as _f:
    print("台帳:", _f.read().strip().replace("\n", "\n      "))

# 緊急地震速報式 概算格デモ (別盤面): 速報帯域跨ぎ→外れて訂正
print()
print("=== 速報(flash)→確定(confirmed) / 訂正デモ ===")
flash_ledger = os.path.join(tempfile.gettempdir(), "board_flash_ledger.jsonl")
if os.path.exists(flash_ledger): os.remove(flash_ledger)
f = Board(severity_ledger_path=flash_ledger)
f.add(Node("demo2", "デモ件名2", severity="high", cvss_estimate=8.9,
           summary="概要", basis_code="KEY_COMPROMISE", assigner="sample",
           evidence_pointer="sample_factory.py#demo2"))
print("速報帯域跨ぎ (即時表示):",
      f.change_severity("demo2", "critical", cvss_estimate=9.1,
                        acted_reason="KEY_COMPROMISE_SUSPECTED")["event"],
      f.render_severity_text().splitlines()[3])
try:
    f.confirm_estimate("demo2", "high", cvss_estimate=8.7,
                       pointer="sample_factory.py#demo2-recheck")
    print("理由なし訂正: 通ってしまった (NG)")
except ValueError as e:
    print("理由なし訂正: 拒否 ->", e)
rec = f.confirm_estimate("demo2", "high", cvss_estimate=8.7,
                         reason_code="FLASH_OVERESTIMATED",
                         pointer="sample_factory.py#demo2-recheck",
                         actor="sample")
print("訂正:", rec["event"], "速報で動いた理由:",
      rec["flash_acted_reason"])
with open(flash_ledger, encoding="utf-8") as _f:
    print("台帳:", _f.read().strip().replace("\n", "\n      "))

# カラーコーン囲い + 版上げゲート + Sieve/公開ゲート デモ (別盤面)
print()
print("=== 囲い札 / 版上げゲート / Sieve・公開ゲート デモ ===")
fence_ledger = os.path.join(tempfile.gettempdir(),
                            "board_fence_ledger.jsonl")
if os.path.exists(fence_ledger): os.remove(fence_ledger)
g = Board(version="0.5.3", fence_ledger_path=fence_ledger)
g.add(Node("g_up", "上流 (完了済み)", state="done"))
g.add(Node("g_hole", "速報のままの穴", severity="high",
           cvss_estimate=8.2, summary="概要",
           basis_code="EGRESS", assigner="sample",
           evidence_pointer="sample_factory.py#g_hole"),
      depends_on=["g_up"])
g.add(Node("g_down", "塞がれる下流"), depends_on=["g_hole"])
print("版上げ 0.5.3->0.6.0 ゲート (flash未囲い):",
      g.version_bump_gate("0.6.0")["verdict"],
      g.version_bump_gate("0.6.0")["flash_unfenced"])
tag = g.fence("g_hole", "FLASH_UNCONFIRMED",
              "sample_factory.py#g_hole-issue")
print("囲い札の依存 (DAGから導出): upstream=", tag.upstream,
      "downstream=", tag.downstream)
print("版上げ:", g.bump_version("0.6.0", actor="sample")["verdict"],
      "公開ゲート (Sieve前):", g.publish_gate()["verdict"])
g.add(Node("g_sieve_hole", "Sieveで見えた穴", severity="low"))
g.record_sieve_run(finding_ids=["g_sieve_hole"],
                   pointer="sample_factory.py#sieve-060",
                   actor="sample")
print("公開ゲート (Sieve finding未処理):",
      g.publish_gate()["verdict"],
      g.publish_gate()["sieve_findings_unhandled"])
g.fence("g_sieve_hole", "SIEVE_FINDING",
        "sample_factory.py#g_sieve_hole-issue", actor="sample")
print("公開ゲート (finding囲い済み):", g.publish_gate()["verdict"])
try:
    g.unfence("g_hole", ["g_up"], reason_code="CONFIRMED",
              resolution_pointer="sample_factory.py#g_hole-fix",
              actor="sample")
    print("下流見落とし解除: 通ってしまった (NG)")
except ValueError as e:
    print("下流を見落とした解除: 拒否 ->", e)
g.confirm_estimate("g_hole", pointer="sample_factory.py#g_hole-checked",
                   actor="sample")
rec = g.unfence("g_hole", ["g_up", "g_down"], reason_code="CONFIRMED",
                resolution_pointer="sample_factory.py#g_hole-fix",
                actor="sample")
print("確定+依存照合+理由/指し先付き解除:", rec["event"],
      "下流未解決 (信号):", rec["downstream_unresolved"])
with open(fence_ledger, encoding="utf-8") as _f:
    print("台帳:", _f.read().strip().replace("\n", "\n      "))

# 版上げ時の札外し判定 (ホワイトリスト) デモ (別盤面)
print()
print("=== 札外しホワイトリスト判定 / 版上げ一括レポート デモ ===")
w = Board(version="0.5.3", fence_ledger_path=fence_ledger)
for nid, confirm_after in (("w_ready", True), ("w_proc", True),
                           ("w_flashy", False)):
    w.add(Node(nid, "デモ札 " + nid, severity="high",
               cvss_estimate=8.0, summary="概要",
               basis_code="EGRESS", assigner="sample",
               evidence_pointer="sample_factory.py#" + nid,
               estimate_grade="flash"))
    w.fence(nid, "FLASH_UNCONFIRMED",
            "sample_factory.py#" + nid + "-issue", actor="sample")
    if confirm_after:
        w.confirm_estimate(nid, pointer="sample_factory.py#" + nid + "-confirmed",
                           actor="sample")
rep = w.version_bump_unfence_report("0.6.0", proposals={
    "w_ready": {"checked_dependencies": [],
                "reason_code": "CONFIRMED",
                "resolution_pointer": "sample_factory.py#w_ready-fix",
                "actor": "sample"}})
print("状態空間:", rep["whitelist_state_space"],
      "(許可遷移だけがこの数)")
print("版上げゲート:", rep["version_bump_gate"]["verdict"],
      "外せる札:", rep["unfence"]["removable"],
      "実質済み手続き欠け:",
      rep["unfence"]["substantive_ready_procedure_missing"],
      "対処未了:", rep["unfence"]["substantively_blocked"],
      "照合:", rep["unfence"]["reconciled"])
for j in rep["unfence"]["judges"]:
    print(" ", j["node_id"], j["verdict"], j["blockers"])

# HTML board (one face, severity layer first)
# ST14: デフォルトでは同梱ファイルをインプレース上書きしない
if _args.write_in_place:
    out_dir = os.path.dirname(os.path.abspath(__file__))
elif _args.out_dir:
    out_dir = os.path.abspath(_args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
else:
    out_dir = tempfile.mkdtemp(prefix="board_dag_sample_")
out_html = os.path.join(out_dir, "board_factory.html")
out_json = os.path.join(out_dir, "board_factory.json")
with open(out_html, "w", encoding="utf-8", newline="\n") as _f:
    _f.write(b.render_html(title="盤面 — Factory Gate"))
print("\nHTML:", out_html)
with open(out_json, "w", encoding="utf-8", newline="\n") as _f:
    json.dump(b.to_dict(), _f, ensure_ascii=False, indent=1)
