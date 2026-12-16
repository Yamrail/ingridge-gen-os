#!/usr/bin/env python3
"""盤面 (board) prototype: DAG of work / undecided / artifacts.

Core idea (from 3106 discussion):
- Rubber-stamp chains are a dead end. The board comes first:
  a person looks at the whole board, approves, and only then
  co-signatures are placed where actually needed.
- Undecided items (UNKNOWN shelf) are nodes on the board, not
  hidden behind progress. Their value = what opens when resolved
  (transitive downstream reach).
- A ruler change (張り替え) is judged on the board: if it only
  unlocks display-grade nodes, a signed envelope suffices; if it
  unlocks execution-grade nodes, human co-sign is required.
- Digging depth (掘り込みの深さ) is unmeasured. Every stop
  decision is recorded in a ledger so depth distribution can be
  aggregated later instead of argued in the air.

Severity display layer (2026-12-15, user spec + ねいろ>>787):
- Critical: 全数表示 (every item, never truncated by capacity)
- High: 概要表示 (one-line summary per item, no detail)
- Medium以下: 件数表記のみ (counts only, no individual listing)
- CVSS概算 is mandatory for High and above, and its band must
  match the declared severity (fail-closed, no silent mislabel)
- 未掲載の置き場所: whatever cannot be listed individually
  (Medium以下 aggregates, High overflow beyond the summary
  capacity, severity-unclassified nodes) is placed on the board
  as an explicit unlisted count with a per-severity breakdown.
  The unlisted box is always rendered, even when it is 0, so
  "nothing unlisted" is stated rather than merely absent.

CVSS assignment discipline A + asymmetry (2026-12-15):
- Display being mechanical is not enough if assignment is
  self-declared (same shape as F3). High and above therefore
  require basis fields: basis_code (fixed vocabulary),
  assigner (誰が付けたか), evidence_pointer (指し先).
  Missing any of them, Board.add refuses (fail-closed).
- Asymmetry from 津波てんでんこ: raising severity is immediate
  and unconditional (no reason, no ledger procedure — though
  raising into High+ still needs the basis fields above).
  Lowering — severity rank down, cvss_estimate down within a
  band, or cvss_estimate removed — requires a reason_code and
  a fresh pointer, and is recorded in a JSONL ledger. Without
  reason / pointer / ledger destination, the downgrade is
  refused and the node is left unchanged. 警報は速く、解除は慎重に。

Unlisted split + flash estimate grade (2026-12-15, ねいろ>>795):
- 未掲載の中身を分ける。容量で落とした分 (capacity_dropped:
  分類済みで表示順・集約規則により個別掲載されない分) と、
  まだ掘ってない範囲 (not_yet_dug: 深刻度未分類で確認そのものが
  未完了の分) は次にやることが違う。同じ未掲載に混ぜると照合は
  合っても「見てない範囲」が容量の話に紛れる。
- CVSS概算には格がある: flash (速報) と confirmed (確定)。
  緊急地震速報式で、速報は概算のまま帯域を跨いで即時表示し
  確認前に動いてよい。ただし確定判定の顔はしない (表示に速報と
  明記)。確定は指し先付きの明示遷移でのみ行い、速報が外れて
  いた場合の訂正は引き下げ手続き (理由+指し先+台帳) を通し、
  「速報で動いた理由」を台帳に残す。概算の既定は flash で、
  confirmed を名乗るには根拠欄が要る (自己申告の確定は塞ぐ)。

カラーコーン囲い札 + 版上げゲート (2026-12-15, ユーザー):
- 速報 (flash) の賞味期限は時間ではなく版。版上げ (0.x の x-up
  = minor/major 上昇) の際、flash 未確定が残っていたら対応必須:
  確定するか、Issue行き + カラーコーンで囲う (fence) か。
  囲われていない flash がある間、版上げは HOLD (fail-closed)。
  版上げ後は Sieve を必ず走らせ、公開するなら Sieve で見えた所は
  塞ぐ (done) か囲う (fence) かするまで公開ゲートは HOLD。
- 囲いの札には周囲への依存関係を独立で書く。囲いを取っ払う時に
  依存が書いてないと、うっかり型のモデルは見落とす。ただし
  依存関係の正本は DAG (Moot) で、札はそこから導出した
  スナップショット。札を直接編集して依存を変える経路は作らない
  (FenceTag は frozen、fence() に依存リスト引数は無い)。
  DAG が後から変わったら札との差分 (drift) を信号として出す。
- 囲いを外す (unfence) のは解除手続き: 現在の周囲依存を全て
  列挙して照合し (checked_dependencies が導出結果と完全一致)、
  依存先 (upstream) が未解決なら外せない。flash 未確定のままも
  外せない。理由コード + 解決の指し先 + JSONL台帳が必須で、
  どれか欠けたら囲いは残る (警報は速く、解除は慎重に)。

版上げ時の札外し判定 = 機械的レッドチーム検査 (2026-12-15):
- 札を外す判定はブラックリスト (禁止条件の列挙) ではなく
  ホワイトリスト (通っていい状態遷移の集合) で見る。抽象状態
  (囲い理由 / 概算格 / 掘ったか / 深刻度分類 / 依存先状態 /
  Sieve finding 状態 / ノード状態 / 照合リスト / 理由 / 指し先 /
  台帳) の直積が状態空間で、許可される組合せだけが列挙されて
  いる (UNFENCE_STATE_SPACE + _unfence_admits)。表に無い組合せ、
  未知の値、想定外の状態は全て HOLD。新しい状態が増えたら
  許可表に明示で足すまで外せない (fail-closed)。
- 対処できてるかの実物照合を条件に入れる: flash 囲いは確定
  済みであること、Sieve finding / 既知の穴 / その他の囲いは
  ノードが done (塞いだ) であること、依存先 (直接+推移) が
  全て done で囲われていないこと、未掘・未分類でないこと、
  Sieve finding が未処理のまま残っていないこと、解決の指し先が
  Issue 自体でも旧根拠の指し先でもないこと。
- judge_unfence は状態を変えずに全条件を列挙検証し、実質条件
  (対処できてるか) と手続き条件 (照合リスト・理由・指し先・
  台帳) を分けて返す。unfence 本体も同じ判定を通る。
  version_bump_unfence_report は版上げ時に全ての札を一括判定し、
  外せる札 / 実質は済んで手続きだけ欠ける札 / 外せない札と理由を
  照合可能な形 (外せる+外せない=全札) で出す。
"""
import html, json, math, sys, os
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict, replace
from datetime import datetime, timezone

STATES = ("not_started", "in_progress", "done", "stopped", "undecided")
GRADES = ("display", "execution")  # 表示のみ / 実行の格
KINDS = ("work", "undecided", "artifact")
SEVERITIES = ("critical", "high", "medium", "low", "none")
# CVSS v3/v4 qualitative bands; cvss_estimate is an approximation
# (概算), but it must still fall inside the declared band.
CVSS_BANDS = {  # severity -> (min inclusive, max inclusive)
    "critical": (9.0, 10.0),
    "high": (7.0, 8.9),
    "medium": (4.0, 6.9),
    "low": (0.1, 3.9),
    "none": (0.0, 0.0),
}
CVSS_REQUIRED = ("critical", "high")  # High以上はCVSS概算必須
SEVERITY_RANK = {"": -1, "none": 0, "low": 1, "medium": 2,
                 "high": 3, "critical": 4}
# basis_code fixed vocabulary (試作候補。確定語彙ではない — UNKNOWN).
# Unknown codes are refused so the vocabulary cannot drift silently.
BASIS_CODES = ("KEY_COMPROMISE", "BUDGET_BREACH", "EVIDENCE_FORGERY",
               "EGRESS", "AVAILABILITY", "OTHER")
# 概算の格: flash=速報 (概算で即時表示、確定判定ではない)
#           confirmed=確定 (指し先付き明示遷移でのみ到達)
ESTIMATE_GRADES = ("flash", "confirmed")
ESTIMATE_GRADE_LABEL = {"flash": "速報", "confirmed": "確定", "": "-"}
# fence_reason 固定語彙 (試作候補。確定語彙ではない — UNKNOWN)。
# 未知コードは拒否し、語彙が黙って漂う経路を塞ぐ (basis_code と同型)。
FENCE_REASONS = ("FLASH_UNCONFIRMED", "SIEVE_FINDING", "KNOWN_HOLE",
                 "OTHER")
# unfence 理由コード固定語彙 (試作候補)。自由文字列だと「なんと
# なく外す理由」が量産されるので、許可遷移の名前として固定する。
UNFENCE_REASONS = ("RESOLVED", "CONFIRMED", "PLUGGED", "SUPERSEDED")
# ---- 札外しホワイトリスト: 状態空間の次元と許可遷移 ----
# 各次元の取りうる抽象値。未知値 ("unknown" 等) も次元に入れて
# 列挙し、許可表に無いことが機械的に確認できるようにする。
UNFENCE_ALLOWED_PAIRS = {
    "FLASH_UNCONFIRMED": ("CONFIRMED", "SUPERSEDED"),
    "SIEVE_FINDING": ("RESOLVED", "PLUGGED", "SUPERSEDED"),
    "KNOWN_HOLE": ("RESOLVED", "PLUGGED", "SUPERSEDED"),
    "OTHER": ("RESOLVED", "PLUGGED", "SUPERSEDED"),
}
UNFENCE_STATE_SPACE = {
    "fence_reason": FENCE_REASONS + ("unknown",),
    "estimate_grade": ("flash", "confirmed", "none", "unknown"),
    "dug": (True, False),
    "severity_classified": (True, False),
    "node_valid": (True, False),
    "upstream_status": ("none", "all_done", "unresolved"),
    "sieve_status": ("not_finding", "finding_done_verified",
                     "finding_done_sieve_pending", "finding_open"),
    "node_state": STATES + ("unknown",),
    "checked_status": ("exact", "mismatch", "not_supplied"),
    "reason_status": ("valid", "missing", "unknown"),
    "pointer_status": ("valid", "missing", "issue_pointer",
                       "stale_evidence_pointer"),
    "ledger_status": ("set", "unset"),
    "actor_status": ("present", "missing"),
}
# 実質条件 (対処できてるか) と手続き条件 (解除の作法) の切り分け。
# 版上げ一括判定で「実質は済んで手続きだけ欠ける札」を分けるため。
UNFENCE_SUBSTANTIVE_CHECKS = (
    "fence_reason", "estimate_grade", "dug", "severity_classified",
    "node_valid", "upstream_status", "sieve_status", "node_state")
UNFENCE_PROCEDURAL_CHECKS = (
    "checked_status", "reason_status", "pointer_status",
    "ledger_status", "actor_status")


def _unfence_admits(s):
    """ホワイトリスト本体: 抽象状態 s が許可遷移かどうか (13次元 / 44許可)。

    - FLASH_UNCONFIRMED は estimate_grade == 'confirmed' のみ許可 (ST05: 'none' 逃亡禁止)。
    - SIEVE_FINDING / KNOWN_HOLE / OTHER は node_state == 'done' 必須。
    - sieve_status は not_finding / finding_done_verified のみ許可 (ST06: sieve_required中は不可)。
    - actor_status == 'present' 必須 (ST10)。
    """
    if s["fence_reason"] not in FENCE_REASONS:
        return False
    if s["fence_reason"] == "FLASH_UNCONFIRMED":
        if s["estimate_grade"] != "confirmed":
            return False
        if s["node_state"] not in STATES:
            return False
    else:
        if s["estimate_grade"] not in ("confirmed", "none"):
            return False
        if s["node_state"] != "done":
            return False
    if s["dug"] is not True or s["severity_classified"] is not True:
        return False
    if s["node_valid"] is not True:
        return False
    if s["upstream_status"] not in ("none", "all_done"):
        return False
    if s["sieve_status"] not in ("not_finding", "finding_done_verified"):
        return False
    if s["checked_status"] != "exact":
        return False
    if s["reason_status"] != "valid":
        return False
    if s["pointer_status"] != "valid":
        return False
    if s["ledger_status"] != "set":
        return False
    if s["actor_status"] != "present":
        return False
    return True


_STATE_SPACE_CACHE = None


def unfence_whitelist_state_space():
    """状態空間を網羅列挙し、許可される組合せを数える。

    検査器自身の網羅確認用: 全組合せを回して _unfence_admits が
    通すものだけを数える。許可表を変えたらこの数が変わるので、
    意図しない許可の増殖が差分として見える。列挙は初回だけ
    (62万組合せ) で、以後はキャッシュを返す。"""
    global _STATE_SPACE_CACHE
    if _STATE_SPACE_CACHE is not None:
        return _STATE_SPACE_CACHE
    import itertools
    dims = list(UNFENCE_STATE_SPACE)
    total = 0
    admitted = []
    for combo in itertools.product(
            *(UNFENCE_STATE_SPACE[d] for d in dims)):
        total += 1
        s = dict(zip(dims, combo))
        if _unfence_admits(s):
            admitted.append(s)
    _STATE_SPACE_CACHE = {
        "dimensions": {d: [str(v) for v in UNFENCE_STATE_SPACE[d]]
                       for d in dims},
        "total_combinations": total,
        "admitted_combinations": len(admitted),
        "admitted": admitted}
    return _STATE_SPACE_CACHE


_KEEP = object()  # sentinel: change_severity で「据え置き」と None を区別


@dataclass(frozen=True)
class FenceTag:
    """カラーコーン囲い札。依存関係は DAG から導出した
    スナップショットで、札自体は編集できない (frozen)。
    依存を変えたいなら DAG 側 (add / add_dependency) を変える。
    札と現在の DAG の差分は fence_view が drift として出す。
    二重管理にしない: 正本は DAG、札は囲った時点の跡 + 参照。"""
    node_id: str
    reason_code: str
    issue_pointer: str            # Issue行きの指し先 (存在は未検証)
    fenced_at_version: str        # 囲った時点の版 ("" = 版未設定)
    upstream: tuple               # 依存先 (直接) の id
    downstream: tuple             # 塞いでいる先 (直接) の id
    downstream_transitive: tuple  # 開く範囲 (推移閉包) の id
    # 周囲ノードの囲った時点の姿:
    # (id, direction, state, grade, severity, estimate_grade)
    neighbor_snapshot: tuple

    def to_dict(self):
        return {
            "node_id": self.node_id,
            "reason_code": self.reason_code,
            "issue_pointer": self.issue_pointer,
            "fenced_at_version": self.fenced_at_version,
            "upstream": list(self.upstream),
            "downstream": list(self.downstream),
            "downstream_transitive": list(self.downstream_transitive),
            "neighbor_snapshot": [list(x)
                                  for x in self.neighbor_snapshot],
            "derived_from": "dag",  # 正本はDAG。札は導出スナップショット
        }

@dataclass(frozen=True)
class Node:
    id: str
    title: str
    kind: str = "work"            # work | undecided | artifact
    state: str = "not_started"
    grade: str = "display"        # display | execution
    reason_code: str = ""         # why stopped / undecided
    deadline: str = ""            # ISO date or ""
    depth: int = 0                # digging depth when created
    severity: str = ""            # critical|high|medium|low|none, "" = 未分類
    cvss_estimate: float = None   # CVSS概算 0.0-10.0; High以上は必須
    summary: str = ""             # 概要 (High表示用の一行)
    detail: str = ""              # 詳細 (Critical全数表示でのみ出す)
    basis_code: str = ""          # CVSS付与根拠 (固定語彙 BASIS_CODES)
    assigner: str = ""            # 誰が付けたか
    evidence_pointer: str = ""    # 指し先 (跡への参照)
    estimate_grade: str = ""      # flash(速報)|confirmed(確定); 概算ありで
                                  # 未指定なら add 時に flash へ正規化
    dug: bool = True              # False=まだ掘ってない範囲の札。
                                  # 未掘に深刻度は付けられない (付けたら
                                  # 掘ったことになる) ので未分類必須

@dataclass
class Board:
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)  # (src, dst, rel) src blocks dst
    version: str = ""             # 現在の版 (例 "0.5.3")。未設定では
                                  # 版上げできない (基準なしの版上げは
                                  # ゲート迂回になるため fail-closed)
    fences: dict = field(default_factory=dict)  # node_id -> FenceTag
    # 囲い台帳 (JSONL)。囲うのは即時 (台帳未設定でも止めない) が、
    # 外すのは解除手続きとして台帳への記録が必須。
    fence_ledger_path: str = ""
    fence_records: list = field(default_factory=list)  # プロセス内の跡
    sieve_required: bool = False  # 版上げ後 Sieve 未実行
    sieve_findings: tuple = ()    # 未解消の累積 Sieve finding id (ST01/ST02)
    sieve_finding_versions: dict = field(default_factory=dict)  # nid -> found_at_version
    sieve_pointer: str = ""       # 直近 Sieve レシートへの指し先
    sieve_run_version: str = ""   # 直近 Sieve を走らせた版
    used_pointers: dict = field(default_factory=lambda: defaultdict(set))  # nid -> set[str] (ST10)
    state_records: list = field(default_factory=list)  # 状態遷移の跡 (ST07)

    def __post_init__(self):
        if self.version:
            parsed = self._parse_version(self.version)
            self.version = ".".join(str(x) for x in parsed)
    # 深刻度変更台帳 (JSONL)。引き下げはここへの記録が必須で、
    # 未設定なら引き下げ自体を拒否する (跡が残らない解除はしない)。
    severity_ledger_path: str = ""
    # 深刻度変更の跡 (プロセス内)。台帳ファイル未設定でも速報で
    # 動いた理由はここに残る (警報を台帳設定待ちで止めない)。
    # 引き下げ・速報訂正は従来どおりJSONL台帳が必須。
    severity_records: list = field(default_factory=list)

    def _has_cycle(self):
        adj = defaultdict(list)
        nodes = set(self.nodes.keys())
        for s, d, _ in self.edges:
            adj[s].append(d)
            nodes.add(s)
            nodes.add(d)
        color = {}  # 0=unvisited, 1=visiting, 2=done
        for start in nodes:
            if color.get(start, 0) != 0:
                continue
            stack = [(start, 0)]
            while stack:
                u, idx = stack[-1]
                if idx == 0:
                    color[u] = 1
                nbrs = adj.get(u, ())
                if idx < len(nbrs):
                    stack[-1] = (u, idx + 1)
                    v = nbrs[idx]
                    c = color.get(v, 0)
                    if c == 1:
                        return True
                    if c == 0:
                        stack.append((v, 0))
                else:
                    color[u] = 2
                    stack.pop()
        return False

    def _board_invariants_errors(self):
        errs = []
        if self._has_cycle():
            errs.append("DAG_CYCLE_DETECTED")
        for nid, n in self.nodes.items():
            try:
                self._validate_severity(n)
            except ValueError as e:
                errs.append(f"NODE_INVALID:{nid}:{e}")
        return errs

    def add(self, node, depends_on=()):
        if not isinstance(node.id, str) or not node.id.strip():
            raise ValueError("node.id must be a non-empty string")
        if not isinstance(node.title, str) or not node.title.strip():
            raise ValueError(f"{node.id}: node.title must be a non-empty string")
        if node.kind not in KINDS:
            raise ValueError(f"{node.id}: unknown kind {node.kind!r}")
        if node.state not in STATES:
            raise ValueError(f"{node.id}: unknown state {node.state!r}")
        if node.grade not in GRADES:
            raise ValueError(f"{node.id}: unknown grade {node.grade!r}")
        if not node.dug and node.state == "done":
            raise ValueError(
                f"{node.id}: undug node (dug=False) cannot have state='done' (ST07)")
        if node.id in self.nodes:
            raise ValueError(
                f"{node.id}: duplicate node id (深刻度変更は"
                "change_severity経由。addでの上書きは拒否)")
        if isinstance(depends_on, (str, bytes)):
            raise ValueError(
                f"{node.id}: depends_on must be an iterable of ids, not str/bytes (ST09)")
        if node.cvss_estimate is not None and not node.estimate_grade:
            node = replace(node, estimate_grade="flash")
        self._validate_severity(node)
        dedup_deps = []
        seen_deps = set()
        for dep in depends_on:
            if not isinstance(dep, str) or not dep.strip():
                raise ValueError(f"{node.id}: dependency id must be non-empty string")
            if dep == node.id:
                raise ValueError(
                    f"{node.id}: self-dependency is not a DAG edge "
                    "(自分に依存すると囲いも frontier も永久に解けない)")
            if dep in seen_deps:
                continue
            seen_deps.add(dep)
            if dep in self.reach(node.id):
                raise ValueError(
                    f"{node.id}: dependency {dep!r} -> {node.id!r} creates a cycle (ST09)")
            dedup_deps.append(dep)
        existing_edges = set(self.edges)
        new_edges = [(dep, node.id, "blocks") for dep in dedup_deps
                     if (dep, node.id, "blocks") not in existing_edges]
        init_rec = None
        if node.severity:
            init_rec = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "node": node.id,
                "event": "initial_severity",
                "direction": "initial",
                "from": {"severity": "", "cvss_estimate": None,
                         "evidence_pointer": ""},
                "to": {"severity": node.severity,
                       "cvss_estimate": node.cvss_estimate,
                       "evidence_pointer": node.evidence_pointer},
                "estimate_grade_from": "",
                "estimate_grade_to": node.estimate_grade,
                "dug_from": node.dug,
                "dug_to": node.dug,
                "acted_reason": node.basis_code if node.estimate_grade == "flash" else "",
                "flash_acted_reason": "",
                "reason_code": "",
                "pointer": (node.evidence_pointer or "").strip(),
                "actor": (node.assigner or "").strip(),
                "basis_code": node.basis_code,
                "assigner": node.assigner,
                "evidence_pointer": node.evidence_pointer,
            }
            if self.severity_ledger_path:
                with open(self.severity_ledger_path, "a",
                          encoding="utf-8", newline="\n") as f:
                    f.write(json.dumps(init_rec, ensure_ascii=False) + "\n")
        self.nodes[node.id] = node
        self.edges.extend(new_edges)
        if (node.evidence_pointer or "").strip():
            self.used_pointers[node.id].add(node.evidence_pointer.strip())
        if init_rec is not None:
            self.severity_records.append(init_rec)
        return node

    def transition_state(self, node_id, new_state, *,
                         pointer="", reason_code="", actor=""):
        """FSM 状態遷移 API (ST07)。直接代入の代わりにここを通す。

        - `-> done`: dug=True 必須、全上流(直接+推移)が done かつ未囲い、
          pointer と actor 必須。
        - `done ->` (巻き戻し): reason_code + 新しい pointer + actor + 台帳必須。
        """
        if node_id not in self.nodes:
            raise ValueError(f"unknown node {node_id!r}")
        if new_state not in STATES:
            raise ValueError(f"{node_id}: unknown state {new_state!r}")
        node = self.nodes[node_id]
        if node.state == new_state:
            return {"node": node_id, "from_state": node.state,
                    "to_state": new_state, "event": "state_noop"}
        ptr = (pointer or "").strip()
        act = (actor or "").strip()
        rsn = (reason_code or "").strip()
        if new_state == "done":
            if not node.dug:
                raise ValueError(
                    f"{node_id}: undug node (dug=False) cannot transition to done")
            deps = self.surrounding_dependencies(node_id)
            unresolved_up = [
                nid for nid in deps["upstream_transitive"]
                if nid not in self.nodes
                or self.nodes[nid].state != "done"
                or nid in self.fences
            ]
            if unresolved_up:
                raise ValueError(
                    f"{node_id}: cannot transition to done while upstream unresolved/fenced: "
                    f"{unresolved_up}")
            if not ptr:
                raise ValueError(f"{node_id}: transition to done requires pointer")
            if not act:
                raise ValueError(f"{node_id}: transition to done requires actor")
        if node.state == "done" and new_state != "done":
            if not rsn:
                raise ValueError(f"{node_id}: reopening done node requires reason_code")
            if not ptr or ptr in self.used_pointers.get(node_id, set()):
                raise ValueError(f"{node_id}: reopening done node requires fresh pointer")
            if not act:
                raise ValueError(f"{node_id}: reopening done node requires actor")
            if not (self.fence_ledger_path or self.severity_ledger_path):
                raise ValueError(f"{node_id}: reopening done node requires ledger path")
        cand = replace(node, state=new_state)
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": "state_transition",
            "node": node_id,
            "from_state": node.state,
            "to_state": new_state,
            "reason_code": rsn,
            "pointer": ptr,
            "actor": act,
            "version": self.version,
        }
        ledger = self.fence_ledger_path or self.severity_ledger_path
        if ledger:
            with open(ledger, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.nodes[node_id] = cand
        if ptr:
            self.used_pointers[node_id].add(ptr)
        self.state_records.append(rec)
        return rec

    def add_dependency(self, src, dst):
        """依存関係の正本 (DAG) への追加。囲い札の依存を変える
        経路はここだけ (札は導出側)。両端が盤面にあること、
        自己依存でないこと、重複でないこと、循環を作らないことを
        検査する。依存の削除 API は置かない: 依存を消して囲い解除
        や frontier を通す経路を作らないため (削除が要る場合は
        理由+指し先+台帳の手続き設計が先 — UNKNOWN)。"""
        for nid in (src, dst):
            if nid not in self.nodes:
                raise ValueError(f"unknown node {nid!r}")
        if src == dst:
            raise ValueError(f"{src}: self-dependency is not a DAG edge")
        if any(s == src and d == dst for s, d, _ in self.edges):
            raise ValueError(f"duplicate dependency {src} -> {dst}")
        if src in self.reach(dst):
            raise ValueError(
                f"dependency {src} -> {dst} would create a cycle "
                "(DAGでなくなる)")
        self.edges.append((src, dst, "blocks"))
        return (src, dst, "blocks")

    def downstream(self):
        adj = defaultdict(list)
        for s, d, _ in self.edges:
            adj[s].append(d)
        return adj

    def reach(self, start):
        """All nodes transitively blocked by start (its value if resolved)."""
        adj = self.downstream()
        seen, stack = set(), list(adj[start])
        while stack:
            x = stack.pop()
            if x in seen: continue
            seen.add(x); stack.extend(adj[x])
        return seen

    def value(self, nid):
        """Value of resolving nid: downstream count, split by grade."""
        r = self.reach(nid)
        return {
            "opens_total": len(r),
            "opens_execution": sum(1 for x in r if x in self.nodes
                                   and self.nodes[x].grade == "execution"),
            "opens_display": sum(1 for x in r if x in self.nodes
                                 and self.nodes[x].grade == "display"),
            "opens_undecided": sum(1 for x in r if x in self.nodes
                                   and self.nodes[x].kind == "undecided"),
        }

    def undecided_shelf(self):
        """Undecided nodes ranked by value (what they block)."""
        shelf = [n for n in self.nodes.values() if n.kind == "undecided" and n.state == "undecided"]
        return sorted(shelf, key=lambda n: -self.value(n.id)["opens_total"])

    def frontier(self):
        """Nodes that can start now: not done/stopped/undecided/fenced,
        all blockers done and not fenced (ST08)."""
        blockers = defaultdict(set)
        for s, d, _ in self.edges:
            blockers[d].add(s)
        out = []
        for n in self.nodes.values():
            if n.state in ("done", "stopped", "undecided"):
                continue
            if n.id in self.fences:
                continue
            if all(b in self.nodes and self.nodes[b].state == "done"
                   and b not in self.fences
                   for b in blockers[n.id]):
                out.append(n)
        return out

    def blocked_by_undecided(self):
        """Map undecided id -> nodes it currently blocks (direct+transitive, not done)."""
        out = {}
        for n in self.undecided_shelf():
            out[n.id] = sorted(x for x in self.reach(n.id)
                               if x not in self.nodes
                               or self.nodes[x].state not in ("done",))
        return out

    def judge_ruler_change(self, undecided_id):
        """張り替え判定: what does resolving this undecided unlock?
        display-only -> signed envelope suffices.
        touches execution grade -> human co-sign required."""
        v = self.value(undecided_id)
        if v["opens_execution"] > 0:
            return {"verdict": "HUMAN_COSIGN_REQUIRED", **v,
                    "why": "張り替えで実行の格が解ける"}
        return {"verdict": "SIGNED_ENVELOPE_SUFFICES", **v,
                "why": "張り替えで解けるのは表示のみ"}

    def approve(self, approved_ids, approver="human"):
        """Person looked at the board and approved these nodes (ST08).
        Unknown ids raise ValueError. Fenced, undug (dug=False), or unconfirmed
        flash Critical nodes are isolated into `blocked_from_approval` and
        never fall into `no_stamp`."""
        cosign, envelope, plain, blocked = [], [], [], []
        for nid in approved_ids:
            if nid not in self.nodes:
                raise ValueError(f"unknown node {nid!r}")
            n = self.nodes[nid]
            unconfirmed_crit = (n.severity == "critical"
                                and n.estimate_grade == "flash")
            if nid in self.fences or not n.dug or unconfirmed_crit:
                blocked.append(nid)
            elif n.kind == "undecided":
                j = self.judge_ruler_change(nid)
                (cosign if j["verdict"] == "HUMAN_COSIGN_REQUIRED" else envelope).append(nid)
            elif n.grade == "execution":
                cosign.append(nid)
            else:
                plain.append(nid)
        return {"approver": approver, "approved": list(approved_ids),
                "cosign_required": cosign, "envelope_only": envelope,
                "no_stamp": plain, "blocked_from_approval": blocked}

    # ---- 深刻度表示層 (severity display layer) ----
    @staticmethod
    def _validate_severity(node):
        """Fail-closed severity checks. A mislabeled or CVSS-less
        High/Critical must not reach the board face silently."""
        if node.basis_code and node.basis_code not in BASIS_CODES:
            raise ValueError(
                f"{node.id}: unknown basis_code {node.basis_code!r} "
                f"(固定語彙: {', '.join(BASIS_CODES)})")
        if type(node.dug) is not bool:
            raise ValueError(f"{node.id}: dug must be bool")
        if not node.dug and (node.severity or node.cvss_estimate is not None
                             or node.estimate_grade):
            raise ValueError(
                f"{node.id}: not-yet-dug scope cannot carry severity/"
                "cvss_estimate/estimate_grade (未掘範囲に深刻度は"
                "付けられない。付けたら掘ったことになる)")
        if node.estimate_grade and node.estimate_grade not in ESTIMATE_GRADES:
            raise ValueError(
                f"{node.id}: unknown estimate_grade "
                f"{node.estimate_grade!r} (flash|confirmed)")
        if node.cvss_estimate is None and node.estimate_grade:
            raise ValueError(
                f"{node.id}: estimate_grade set but no cvss_estimate")
        if node.cvss_estimate is not None and not node.estimate_grade:
            raise ValueError(
                f"{node.id}: cvss_estimate requires estimate_grade "
                "(flash速報かconfirmed確定かを明示。未指定の概算は"
                "add時にflashへ正規化される)")
        if node.estimate_grade == "confirmed":
            # 確定を名乗るには深刻度を問わず根拠欄必須。
            # 直接confirmedでaddする経路も自己申告確定にしない。
            missing = [name for name, val in (
                ("basis_code", node.basis_code),
                ("assigner", node.assigner),
                ("evidence_pointer", node.evidence_pointer),
            ) if not (val or "").strip()]
            if missing:
                raise ValueError(
                    f"{node.id}: estimate_grade=confirmed requires "
                    f"{', '.join(missing)} (確定は根拠欄必須)")
        if node.severity == "":
            if node.cvss_estimate is not None:
                raise ValueError(
                    f"{node.id}: cvss_estimate set but severity unclassified")
            return
        if node.severity not in SEVERITIES:
            raise ValueError(f"{node.id}: unknown severity {node.severity!r}")
        if node.severity in CVSS_REQUIRED:
            # A: 根拠欄必須。根拠なしの9.1も、根拠を書かずに
            # High以上を名乗る経路も、入口で塞ぐ。
            missing = [name for name, val in (
                ("basis_code", node.basis_code),
                ("assigner", node.assigner),
                ("evidence_pointer", node.evidence_pointer),
            ) if not (val or "").strip()]
            if missing:
                raise ValueError(
                    f"{node.id}: severity={node.severity} requires "
                    f"{', '.join(missing)} (High以上は根拠欄必須: "
                    "basis_code・付与者・指し先)")
        if node.severity in CVSS_REQUIRED and node.cvss_estimate is None:
            raise ValueError(
                f"{node.id}: severity={node.severity} requires cvss_estimate "
                "(High以上はCVSS概算必須)")
        if node.severity == "high" and not (node.summary or "").strip():
            raise ValueError(
                f"{node.id}: severity=high requires non-empty summary (概要表示用)")
        if node.cvss_estimate is not None:
            if (isinstance(node.cvss_estimate, bool)
                    or not isinstance(node.cvss_estimate, (int, float))
                    or not math.isfinite(node.cvss_estimate)):
                raise ValueError(
                    f"{node.id}: cvss_estimate must be finite int/float (not bool): "
                    f"{node.cvss_estimate!r}")
            if not (0.0 <= node.cvss_estimate <= 10.0):
                raise ValueError(
                    f"{node.id}: cvss_estimate {node.cvss_estimate} out of 0.0-10.0")
            scaled = node.cvss_estimate * 10.0
            if abs(scaled - round(scaled)) > 1e-9:
                raise ValueError(
                    f"{node.id}: cvss_estimate {node.cvss_estimate} must be in "
                    "0.1 increments (小数第1位刻み必須)")
            lo, hi = CVSS_BANDS[node.severity]
            if not (lo <= node.cvss_estimate <= hi):
                raise ValueError(
                    f"{node.id}: cvss_estimate {node.cvss_estimate} outside "
                    f"{node.severity} band {lo}-{hi}")

    def change_severity(self, node_id, new_severity,
                        cvss_estimate=_KEEP, summary=_KEEP,
                        basis_code=_KEEP, assigner=_KEEP,
                        evidence_pointer=_KEEP,
                        estimate_grade=_KEEP, dug=_KEEP,
                        reason_code="", downgrade_pointer="",
                        pointer="", acted_reason="",
                        actor=""):
        """深刻度変更の非対称手続き (津波てんでんこ) + 速報の格。

        - 引き上げ (ランク上昇 / cvss_estimate上昇): 即時・無条件。
          理由も台帳手続きも要らない。ただし High以上へ上げる
          場合は根拠欄 (basis_code・付与者・指し先) が必須 (A)。
          flash (速報) のまま帯域を跨ぐ引き上げも即時表示する
          (緊急地震速報式)。速報で動いた理由 (acted_reason、
          無ければ basis_code) は跡に残す。
        - 引き下げ (ランク低下 / cvss_estimate低下 / cvss削除 /
          confirmed->flash の確定解除): reason_code と新しい
          指し先 (pointer / downgrade_pointer、または今回渡す
          evidence_pointer) が必須で、JSONL台帳
          (severity_ledger_path) への記録が必須。どれか欠けたら
          拒否し、ノードは変更しない (fail-closed)。
          既存の evidence_pointer は旧評価の指し先なので、
          引き下げの指し先としては数えない。
        - flash->confirmed (確定): 確認した実物への新しい指し先が
          必須。速報が外れていて数値・帯域が下がる場合は訂正
          (flash_correction) として引き下げ手続きを通し、速報で
          動いた理由をレコードに引き継ぐ。
        - 据え置き (同ランク・同数値の根拠欄更新等): 許可。
        跡は severity_records に常時残し、台帳ファイルが設定
        されていれば JSONL にも書く (摩擦はかけないが跡は残す)。
        戻り値: 台帳レコード dict (event 分類付き)。
        """
        if node_id not in self.nodes:
            raise ValueError(f"unknown node {node_id!r}")
        node = self.nodes[node_id]
        new_cvss = (node.cvss_estimate if cvss_estimate is _KEEP
                    else cvss_estimate)
        if estimate_grade is _KEEP:
            # 概算を消したら格も消える。概算を新たに付けたら速報。
            new_grade = ("" if new_cvss is None
                         else node.estimate_grade or "flash")
        else:
            new_grade = estimate_grade
        cand = replace(
            node,
            severity=new_severity,
            cvss_estimate=new_cvss,
            summary=node.summary if summary is _KEEP else summary,
            basis_code=node.basis_code if basis_code is _KEEP else basis_code,
            assigner=node.assigner if assigner is _KEEP else assigner,
            evidence_pointer=(node.evidence_pointer
                              if evidence_pointer is _KEEP
                              else evidence_pointer),
            estimate_grade=new_grade,
            dug=node.dug if dug is _KEEP else dug,
        )
        self._validate_severity(cand)
        rank_old = SEVERITY_RANK.get(node.severity, -1)
        rank_new = SEVERITY_RANK.get(cand.severity, -1)
        cvss_down = (node.cvss_estimate is not None and
                     (cand.cvss_estimate is None or
                      cand.cvss_estimate < node.cvss_estimate))
        cvss_up = (cand.cvss_estimate is not None and
                   (node.cvss_estimate is None or
                    cand.cvss_estimate > node.cvss_estimate))
        confirming = (node.estimate_grade == "flash"
                      and cand.estimate_grade == "confirmed")
        direct_confirming = (node.estimate_grade not in ("flash", "confirmed")
                             and cand.estimate_grade == "confirmed")
        reopening = (node.estimate_grade == "confirmed"
                     and cand.estimate_grade == "flash")
        undigging = node.dug and not cand.dug
        is_downgrade = (rank_new < rank_old or cvss_down or reopening
                        or undigging)
        is_raise = not is_downgrade and (rank_new > rank_old or cvss_up)
        direction = ("downgrade" if is_downgrade
                     else "raise" if is_raise else "same")
        if confirming and is_downgrade:
            event = "flash_correction"   # 速報が外れた訂正
        elif confirming:
            event = "flash_confirmed"    # 速報→確定
        elif direct_confirming:
            event = "direct_confirmed"   # "" -> confirmed 直接遷移 (ST12)
        elif reopening:
            event = "estimate_reopened"  # 確定→速報へ戻す
        elif cand.estimate_grade == "flash" and rank_new > rank_old:
            event = "flash_band_cross"   # 速報のまま帯域跨ぎ即時表示
        else:
            event = "severity_change"
        pointer = (pointer or downgrade_pointer or "").strip()
        if not pointer and evidence_pointer is not _KEEP:
            pointer = (evidence_pointer or "").strip()
        actor_clean = (actor or "").strip()
        old_pointer = (node.evidence_pointer or "").strip()
        past_ptrs = self.used_pointers.get(node_id, set())
        needs_fresh = confirming or direct_confirming or is_downgrade
        if needs_fresh:
            if not pointer:
                raise ValueError(
                    f"{node_id}: {event} requires a fresh pointer "
                    "(引き下げ・確定は新しい指し先必須)")
            if pointer == old_pointer or pointer in past_ptrs:
                raise ValueError(
                    f"{node_id}: pointer {pointer!r} duplicates existing/past "
                    "pointer (同一指し先の使い回し禁止: ST10)")
            if not actor_clean:
                raise ValueError(
                    f"{node_id}: {event} requires non-empty actor (ST10)")
            cand = replace(cand, evidence_pointer=pointer)
            self._validate_severity(cand)
        if is_downgrade:
            if not (reason_code or "").strip():
                raise ValueError(
                    f"{node_id}: severity downgrade "
                    f"{node.severity}/{node.cvss_estimate} -> "
                    f"{cand.severity}/{cand.cvss_estimate} requires "
                    "reason_code (引き下げは理由コード必須)")
            if not self.severity_ledger_path:
                raise ValueError(
                    f"{node_id}: severity downgrade requires "
                    "severity_ledger_path (跡が残らない引き下げは拒否)")
        acted = (acted_reason or "").strip()
        if event == "flash_band_cross" and not acted:
            acted = cand.basis_code
        flash_acted_reason = ""
        if event == "flash_correction":
            for past in reversed(self.severity_records):
                if (past["node"] == node_id
                        and past.get("event") == "flash_band_cross"):
                    flash_acted_reason = past.get("acted_reason", "")
                    break
            if not flash_acted_reason:
                flash_acted_reason = node.basis_code
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "node": node_id,
            "event": event,
            "direction": direction,
            "from": {"severity": node.severity,
                     "cvss_estimate": node.cvss_estimate,
                     "evidence_pointer": node.evidence_pointer},
            "to": {"severity": cand.severity,
                   "cvss_estimate": cand.cvss_estimate,
                   "evidence_pointer": cand.evidence_pointer},
            "estimate_grade_from": node.estimate_grade,
            "estimate_grade_to": cand.estimate_grade,
            "dug_from": node.dug,
            "dug_to": cand.dug,
            "acted_reason": acted,
            "flash_acted_reason": flash_acted_reason,
            "reason_code": (reason_code or "").strip(),
            "pointer": pointer,
            "actor": actor_clean,
            "basis_code": cand.basis_code,
            "assigner": cand.assigner,
            "evidence_pointer": cand.evidence_pointer,
        }
        if self.severity_ledger_path:
            with open(self.severity_ledger_path, "a",
                      encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.severity_records.append(rec)
        self.nodes[node_id] = cand
        if (cand.evidence_pointer or "").strip():
            self.used_pointers[node_id].add(cand.evidence_pointer.strip())
        if pointer:
            self.used_pointers[node_id].add(pointer)
        return rec

    def confirm_estimate(self, node_id, new_severity=_KEEP,
                         cvss_estimate=_KEEP, reason_code="",
                         pointer="", actor="", **kw):
        """flash (速報) を confirmed (確定) へ遷移させる。

        確認した実物への指し先 (pointer) が必須。確定値が速報より
        低い/帯域が下がる場合は訂正として、reason_code と
        JSONL台帳も必須になる (change_severity の引き下げ手続き)。
        帯域を跨ぐ確定値は new_severity も渡すこと。
        """
        if node_id not in self.nodes:
            raise ValueError(f"unknown node {node_id!r}")
        node = self.nodes[node_id]
        if node.estimate_grade != "flash":
            raise ValueError(
                f"{node_id}: estimate_grade={node.estimate_grade!r} "
                "is not flash (確定遷移は速報からのみ)")
        return self.change_severity(
            node_id,
            node.severity if new_severity is _KEEP else new_severity,
            cvss_estimate=cvss_estimate,
            estimate_grade="confirmed",
            reason_code=reason_code, pointer=pointer, actor=actor, **kw)

    # ---- カラーコーン囲い札 + 版上げゲート + Sieve/公開ゲート ----
    @staticmethod
    def _parse_version(version):
        """ "0.5" / "0.5.3" / "v0.6.0" -> (0, 6, 0)。形式外は拒否。"""
        v = (version or "").strip()
        if v.startswith("v"):
            v = v[1:]
        parts = v.split(".")
        if len(parts) not in (2, 3) or not all(p.isdigit() for p in parts):
            raise ValueError(
                f"invalid version {version!r} (expected 0.x or 0.x.y)")
        nums = [int(p) for p in parts] + [0] * (3 - len(parts))
        return tuple(nums)

    def surrounding_dependencies(self, node_id):
        """周囲への依存関係を DAG (正本) からその場で導出する。
        囲い札のスナップショットも、解除時の照合も、ここが源。
        盤面に無い id (前方参照の依存先) も落とさず含める:
        見えない依存こそ見落としの元になる。"""
        if node_id not in self.nodes:
            raise ValueError(f"unknown node {node_id!r}")
        upstream = sorted({s for s, d, _ in self.edges if d == node_id})
        downstream = sorted({d for s, d, _ in self.edges if s == node_id})
        # 推移的な依存先 (ancestors)
        blockers = defaultdict(set)
        for s, d, _ in self.edges:
            blockers[d].add(s)
        ancestors, stack = set(), list(blockers[node_id])
        while stack:
            x = stack.pop()
            if x in ancestors:
                continue
            ancestors.add(x)
            stack.extend(blockers[x])
        return {
            "upstream": upstream,
            "downstream": downstream,
            "upstream_transitive": sorted(ancestors - {node_id}),
            "downstream_transitive": sorted(self.reach(node_id)
                                             - {node_id}),
        }

    def _neighbor_snapshot(self, deps):
        snap = []
        for direction in ("upstream", "downstream"):
            for nid in deps[direction]:
                n = self.nodes.get(nid)
                snap.append((nid, direction,
                             n.state if n else "missing",
                             n.grade if n else "",
                             n.severity if n else "",
                             n.estimate_grade if n else ""))
        return tuple(snap)

    def _write_fence_ledger(self, rec):
        # 先に台帳へ書く。書けなければ状態は変更しない。
        # encoding 明示 (Windows cp932 で日本語理由が落ちないように)。
        if self.fence_ledger_path:
            with open(self.fence_ledger_path, "a",
                      encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def is_fenced(self, node_id):
        return node_id in self.fences

    def fence_tag(self, node_id):
        """囲い札 (frozen)。依存リストは編集できない。"""
        if node_id not in self.fences:
            raise ValueError(f"{node_id}: not fenced")
        return self.fences[node_id]

    def fence(self, node_id, reason_code, issue_pointer, actor=""):
        """カラーコーンで囲う。Issue行きの指し先が必須。
        周囲依存は DAG から導出して札に独立で書く (スナップ
        ショット)。依存リストを引数で受けない: 札側で依存を
        盛る/削る経路を作らないため。囲う操作自体は即時
        (台帳未設定でも止めない。警報は速く)。"""
        if node_id not in self.nodes:
            raise ValueError(f"unknown node {node_id!r}")
        if node_id in self.fences:
            raise ValueError(f"{node_id}: already fenced")
        if reason_code not in FENCE_REASONS:
            raise ValueError(
                f"{node_id}: unknown fence reason_code {reason_code!r} "
                f"(固定語彙: {', '.join(FENCE_REASONS)})")
        ptr = (issue_pointer or "").strip()
        if not ptr:
            raise ValueError(
                f"{node_id}: fence requires issue_pointer "
                "(Issue行き＋囲い。指し先のない囲いは放置と区別"
                "できない)")
        node = self.nodes[node_id]
        # ST03: 理由偽装ロンダリング防止
        if node_id in self.sieve_findings and reason_code != "SIEVE_FINDING":
            raise ValueError(
                f"{node_id}: active sieve finding must be fenced with "
                f"'SIEVE_FINDING', got {reason_code!r} (ST03)")
        if reason_code == "FLASH_UNCONFIRMED" and node.estimate_grade != "flash":
            raise ValueError(
                f"{node_id}: FLASH_UNCONFIRMED fence requires "
                f"estimate_grade=='flash', got {node.estimate_grade!r} (ST03)")
        # ST10: 過去ポインタの使い回し禁止
        if ptr in self.used_pointers.get(node_id, set()):
            raise ValueError(
                f"{node_id}: issue_pointer {ptr!r} duplicates past pointer "
                "(ST10)")
        deps = self.surrounding_dependencies(node_id)
        tag = FenceTag(
            node_id=node_id,
            reason_code=reason_code,
            issue_pointer=ptr,
            fenced_at_version=self.version,
            upstream=tuple(deps["upstream"]),
            downstream=tuple(deps["downstream"]),
            downstream_transitive=tuple(deps["downstream_transitive"]),
            neighbor_snapshot=self._neighbor_snapshot(deps),
        )
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "event": "fence", "node": node_id,
               "reason_code": reason_code,
               "issue_pointer": tag.issue_pointer,
               "version": self.version, "actor": (actor or "").strip(),
               "dependencies_snapshot": {
                   "upstream": deps["upstream"],
                   "downstream": deps["downstream"],
                   "downstream_transitive":
                       deps["downstream_transitive"]}}
        self._write_fence_ledger(rec)
        self.fences[node_id] = tag
        self.used_pointers[node_id].add(ptr)
        self.fence_records.append(rec)
        return tag

    def judge_unfence(self, node_id, checked_dependencies=None,
                      reason_code="", resolution_pointer="", actor=""):
        """札外し判定 (機械的レッドチーム検査)。状態は変えない。"""
        tag = self.fence_tag(node_id)
        node = self.nodes[node_id]
        cur = self.surrounding_dependencies(node_id)
        surrounding = set(cur["upstream"]) | set(cur["downstream"])
        drift = {
            "upstream_added": sorted(set(cur["upstream"])
                                     - set(tag.upstream)),
            "upstream_removed": sorted(set(tag.upstream)
                                       - set(cur["upstream"])),
            "downstream_added": sorted(set(cur["downstream"])
                                       - set(tag.downstream)),
            "downstream_removed": sorted(set(tag.downstream)
                                         - set(cur["downstream"])),
        }
        # --- 実物照合: 依存先 (直接+推移) / finding / ノード妥当性
        def _unresolved(ids):
            return [nid for nid in ids
                    if nid not in self.nodes
                    or self.nodes[nid].state != "done"
                    or nid in self.fences]
        upstream_unresolved = _unresolved(cur["upstream"])
        upstream_transitive_unresolved = _unresolved(
            cur["upstream_transitive"])
        downstream_unresolved = [
            nid for nid in cur["downstream"]
            if nid not in self.nodes
            or self.nodes[nid].state != "done"]
        try:
            self._validate_severity(node)
            node_valid, node_invalid_why = True, ""
        except ValueError as e:
            node_valid, node_invalid_why = False, str(e)
        if node_id in self.sieve_findings:
            if node.state == "done":
                sieve_status = ("finding_done_sieve_pending"
                                if self.sieve_required
                                else "finding_done_verified")
            else:
                sieve_status = "finding_open"
        else:
            sieve_status = "not_finding"
        # --- 手続き提案の写像
        if checked_dependencies is None or isinstance(
                checked_dependencies, (str, bytes)):
            checked_status, checked = "not_supplied", set()
            checked_detail = "idの列で列挙すること"
        else:
            checked_list = list(checked_dependencies)
            checked = set(checked_list)
            if checked == surrounding and len(checked_list) == len(checked):
                checked_status, checked_detail = "exact", ""
            else:
                checked_status = "mismatch"
                checked_detail = (
                    f"missing={sorted(surrounding - checked)} "
                    f"extra={sorted(checked - surrounding)}"
                    + (" duplicates present"
                       if len(checked_list) != len(checked) else ""))
        reason = (reason_code or "").strip()
        reason_detail = ""
        if not reason:
            reason_status = "missing"
        elif reason not in UNFENCE_REASONS:
            reason_status = "unknown"
            reason_detail = f"固定語彙: {', '.join(UNFENCE_REASONS)}"
        elif (tag.reason_code in UNFENCE_ALLOWED_PAIRS
              and reason not in UNFENCE_ALLOWED_PAIRS[tag.reason_code]):
            reason_status = "unknown"
            reason_detail = (
                f"fence_reason={tag.reason_code} 許可語彙: "
                f"{', '.join(UNFENCE_ALLOWED_PAIRS[tag.reason_code])} (ST03)")
        else:
            reason_status = "valid"
        pointer = (resolution_pointer or "").strip()
        node_ev = (node.evidence_pointer or "").strip()
        past_ptrs = self.used_pointers.get(node_id, set())
        if not pointer:
            pointer_status = "missing"
        elif pointer == tag.issue_pointer:
            pointer_status = "issue_pointer"
        elif (node_ev and pointer == node_ev) or pointer in past_ptrs:
            pointer_status = "stale_evidence_pointer"
        else:
            pointer_status = "valid"
        actor_clean = (actor or "").strip()
        actor_status = "present" if actor_clean else "missing"
        abstract = {
            "fence_reason": (tag.reason_code
                             if tag.reason_code in FENCE_REASONS
                             else "unknown"),
            "estimate_grade": (node.estimate_grade
                               if node.estimate_grade in ESTIMATE_GRADES
                               else "none" if not node.estimate_grade
                               else "unknown"),
            "dug": node.dug is True,
            "severity_classified": node.severity in SEVERITIES,
            "node_valid": node_valid,
            "upstream_status": (
                "none" if not cur["upstream_transitive"]
                and not cur["upstream"]
                else "unresolved" if upstream_transitive_unresolved
                else "all_done"),
            "sieve_status": sieve_status,
            "node_state": (node.state if node.state in STATES
                           else "unknown"),
            "checked_status": checked_status,
            "reason_status": reason_status,
            "pointer_status": pointer_status,
            "ledger_status": "set" if self.fence_ledger_path else "unset",
            "actor_status": actor_status,
        }
        allowed_values = {
            "fence_reason": list(FENCE_REASONS),
            "estimate_grade": (["confirmed"]
                               if abstract["fence_reason"]
                               == "FLASH_UNCONFIRMED"
                               else ["confirmed", "none"]),
            "dug": [True],
            "severity_classified": [True],
            "node_valid": [True],
            "upstream_status": ["none", "all_done"],
            "sieve_status": ["not_finding", "finding_done_verified"],
            "node_state": (list(STATES)
                           if abstract["fence_reason"]
                           == "FLASH_UNCONFIRMED" else ["done"]),
            "checked_status": ["exact"],
            "reason_status": ["valid"],
            "pointer_status": ["valid"],
            "ledger_status": ["set"],
            "actor_status": ["present"],
        }
        blocker_codes = {
            "fence_reason": "UNKNOWN_FENCE_REASON",
            "estimate_grade": "FLASH_UNCONFIRMED",
            "dug": "NOT_YET_DUG",
            "severity_classified": "SEVERITY_UNCLASSIFIED",
            "node_valid": "INVALID_NODE_STATE",
            "upstream_status": "UPSTREAM_UNRESOLVED",
            "sieve_status": ("SIEVE_PENDING_BEFORE_UNFENCE"
                             if sieve_status == "finding_done_sieve_pending"
                             else "SIEVE_FINDING_UNHANDLED"),
            "node_state": "NODE_NOT_DONE",
            "checked_status": ("CHECKED_DEPENDENCIES_REQUIRED"
                               if checked_status == "not_supplied"
                               else "CHECKED_DEPENDENCIES_MISMATCH"),
            "reason_status": ("REASON_CODE_REQUIRED"
                              if reason_status == "missing"
                              else "UNKNOWN_UNFENCE_REASON"),
            "pointer_status": {
                "missing": "RESOLUTION_POINTER_REQUIRED",
                "issue_pointer":
                    "RESOLUTION_POINTER_IS_ISSUE_POINTER",
                "stale_evidence_pointer":
                    "RESOLUTION_POINTER_IS_STALE_EVIDENCE",
            }.get(pointer_status, "RESOLUTION_POINTER_INVALID"),
            "ledger_status": "FENCE_LEDGER_UNSET",
            "actor_status": "ACTOR_REQUIRED",
        }
        details = {
            "estimate_grade": (
                "FLASH_UNCONFIRMED は confirmed のみ解除許可 (ST05)"
                if abstract["fence_reason"] == "FLASH_UNCONFIRMED"
                else "確定が先 (速報のまま外さない)"),
            "dug": "未掘範囲は対処済みと言えない",
            "severity_classified": "深刻度未分類は確認未完了",
            "node_valid": node_invalid_why,
            "upstream_status": (
                f"direct={upstream_unresolved} "
                f"transitive={upstream_transitive_unresolved}"),
            "sieve_status": (
                "最新版の Sieve 再実行で修正確認後に解除すること (ST06)"
                if sieve_status == "finding_done_sieve_pending"
                else "Sieve finding が未処理 (doneでない)"),
            "node_state": (f"fence_reason={tag.reason_code} の解除は"
                           "done (塞いだ) が必須"),
            "checked_status": checked_detail,
            "reason_status": reason_detail,
            "pointer_status": {
                "issue_pointer": "解決の証拠はIssue自体では代替できない",
                "stale_evidence_pointer":
                    "旧根拠/使用済み指し先の使い回しでは対処の証拠にならない",
            }.get(pointer_status, ""),
            "ledger_status": "跡が残らない解除は拒否",
            "actor_status": "解除の実行者(actor)が必須 (ST10)",
        }
        checks = []
        for dim in UNFENCE_STATE_SPACE:
            ok = abstract[dim] in allowed_values[dim]
            checks.append({
                "id": dim,
                "kind": ("substantive"
                         if dim in UNFENCE_SUBSTANTIVE_CHECKS
                         else "procedural"),
                "allowed": [str(v) for v in allowed_values[dim]],
                "observed": str(abstract[dim]),
                "verdict": "PASS" if ok else "HOLD",
                "blocker": "" if ok else (
                    blocker_codes[dim]
                    + (f" ({details[dim]})" if details.get(dim)
                       else "")),
            })
        admitted = _unfence_admits(abstract)
        removable = admitted and all(c["verdict"] == "PASS"
                                     for c in checks)
        substantive = [c for c in checks if c["kind"] == "substantive"]
        procedural = [c for c in checks if c["kind"] == "procedural"]
        return {
            "node_id": node_id,
            "verdict": "PASS" if removable else "HOLD",
            "removable": removable,
            "substantive_ready": all(c["verdict"] == "PASS"
                                     for c in substantive),
            "procedural_ready": all(c["verdict"] == "PASS"
                                    for c in procedural),
            "fence_reason": tag.reason_code,
            "issue_pointer": tag.issue_pointer,
            "fenced_at_version": tag.fenced_at_version,
            "abstract_state": {k: str(v) for k, v in abstract.items()},
            "checks": checks,
            "blockers": [c["blocker"] for c in checks
                         if c["verdict"] == "HOLD"],
            "substantive_blockers": [c["blocker"] for c in substantive
                                     if c["verdict"] == "HOLD"],
            "procedural_blockers": [c["blocker"] for c in procedural
                                    if c["verdict"] == "HOLD"],
            "signals": {
                "drift": drift,
                "downstream_unresolved": downstream_unresolved,
                "upstream_unresolved": upstream_unresolved,
                "upstream_transitive_unresolved":
                    upstream_transitive_unresolved,
                "current_dependencies": cur,
            },
        }

    def unfence_report(self, proposals=None):
        """全ての札の一括判定。proposals は node_id ->
        {checked_dependencies, reason_code, resolution_pointer, actor} の
        解除提案。"""
        proposals = proposals or {}
        unknown_proposals = sorted(
            nid for nid in proposals if nid not in self.fences)
        judges = []
        for nid in sorted(self.fences):
            p = proposals.get(nid) or {}
            judges.append(self.judge_unfence(
                nid,
                checked_dependencies=p.get("checked_dependencies"),
                reason_code=p.get("reason_code", ""),
                resolution_pointer=p.get("resolution_pointer", ""),
                actor=p.get("actor", "")))
        removable = [j["node_id"] for j in judges if j["removable"]]
        blocked = [j["node_id"] for j in judges if not j["removable"]]
        return {
            "version": self.version,
            "fence_count": len(judges),
            "removable": removable,
            "blocked": blocked,
            "substantive_ready_procedure_missing": [
                j["node_id"] for j in judges
                if j["substantive_ready"] and not j["removable"]],
            "substantively_blocked": [
                j["node_id"] for j in judges
                if not j["substantive_ready"]],
            "reconciled": len(removable) + len(blocked) == len(judges),
            "unknown_proposals": unknown_proposals,
            "judges": judges,
        }

    def version_bump_unfence_report(self, new_version, proposals=None):
        """版上げ時の札外し一括判定レポート (判定のみ、状態不変)。"""
        space = unfence_whitelist_state_space()
        return {
            "from_version": self.version,
            "to_version": new_version,
            "version_bump_gate": self.version_bump_gate(new_version),
            "publish_gate": self.publish_gate(),
            "unfence": self.unfence_report(proposals),
            "whitelist_state_space": {
                "total_combinations": space["total_combinations"],
                "admitted_combinations": space["admitted_combinations"],
            },
        }

    def fence_view(self, node_id):
        """囲いの現在信号。upstream_unresolved は judge_unfence から直接引く (ST08)。"""
        tag = self.fence_tag(node_id)
        node = self.nodes[node_id]
        judge = self.judge_unfence(node_id)
        sig = judge["signals"]
        cur = sig["current_dependencies"]
        blockers = []
        for c in judge["checks"]:
            if c["verdict"] == "HOLD" and (
                    c["kind"] == "substantive"
                    or c["id"] == "ledger_status"):
                blockers.append(c["blocker"].split(" (")[0])
        return {
            "node_id": node_id,
            "tag": tag.to_dict(),
            "current_dependencies": cur,
            "drift": sig["drift"],
            "upstream_unresolved": sig["upstream_unresolved"],
            "downstream_unresolved": sig["downstream_unresolved"],
            "flash_unconfirmed": node.estimate_grade == "flash",
            "unfence_blockers": blockers,
            "can_unfence": not blockers,
            "substantive_ready": judge["substantive_ready"],
            "unfence_judge": judge,
        }

    def fences_view(self):
        return [self.fence_view(nid) for nid in sorted(self.fences)]

    def unfence(self, node_id, checked_dependencies, reason_code="",
                resolution_pointer="", actor=""):
        """囲いを外す解除手続き (fail-closed、ホワイトリスト判定)。"""
        tag = self.fence_tag(node_id)
        judge = self.judge_unfence(
            node_id, checked_dependencies=checked_dependencies,
            reason_code=reason_code,
            resolution_pointer=resolution_pointer,
            actor=actor)
        if not judge["removable"]:
            raise ValueError(
                f"{node_id}: unfence refused: "
                + "; ".join(judge["blockers"]))
        cur = judge["signals"]["current_dependencies"]
        ptr = resolution_pointer.strip()
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "event": "unfence", "node": node_id,
               "reason_code": reason_code.strip(),
               "resolution_pointer": ptr,
               "issue_pointer": tag.issue_pointer,
               "fence_reason_code": tag.reason_code,
               "version": self.version, "actor": actor.strip(),
               "checked_dependencies": sorted(
                   set(checked_dependencies)),
               "dependencies_at_fence": {
                   "upstream": list(tag.upstream),
                   "downstream": list(tag.downstream)},
               "dependencies_at_unfence": {
                   "upstream": cur["upstream"],
                   "downstream": cur["downstream"]},
               "drift": judge["signals"]["drift"],
               "downstream_unresolved":
                   judge["signals"]["downstream_unresolved"],
               "whitelist_judge": {
                   "verdict": judge["verdict"],
                   "abstract_state": judge["abstract_state"],
                   "checks": judge["checks"]}}
        self._write_fence_ledger(rec)
        del self.fences[node_id]
        self.used_pointers[node_id].add(ptr)
        self.fence_records.append(rec)
        return rec

    def flash_unconfirmed(self):
        """版上げ/公開ゲート対象の速報未確定ノード id。概算降順。

        対象は High以上の flash のみ。CVSS概算が必須で対応速度を
        決める帯域だからで、Medium以下の flash まで囲い必須に
        すると囲いが量産されて承認疲労になる。Medium以下の
        flash は flash_below_gate_scope として信号に残す (隠さない)。
        この線引きは設計判断で HUMAN_REVIEW_REQUIRED。"""
        flash = [n for n in self.nodes.values()
                 if n.estimate_grade == "flash"
                 and n.severity in CVSS_REQUIRED]
        flash.sort(key=lambda n: (-(n.cvss_estimate or 0.0), n.id))
        return [n.id for n in flash]

    def flash_below_gate_scope(self):
        """ゲート対象外 (Medium以下) の flash ノード id。信号用。"""
        return sorted(n.id for n in self.nodes.values()
                      if n.estimate_grade == "flash"
                      and n.severity not in CVSS_REQUIRED)

    def version_bump_gate(self, new_version):
        """版上げゲート信号 (判定のみ、状態は変えない)。"""
        new = self._parse_version(new_version)
        flash = self.flash_unconfirmed()
        flash_fenced = [nid for nid in flash if nid in self.fences]
        flash_unfenced = [nid for nid in flash if nid not in self.fences]
        sieve_unhandled = [nid for nid in self.sieve_findings
                           if nid in self.nodes
                           and self.nodes[nid].state != "done"
                           and nid not in self.fences]
        signal = {
            "from_version": self.version,
            "to_version": ".".join(str(x) for x in new),
            "gate_applies": False,
            "verdict": "HOLD",
            "blockers": [],
            "flash_unconfirmed": flash,
            "flash_fenced": flash_fenced,
            "flash_unfenced": flash_unfenced,
            "flash_below_gate_scope": self.flash_below_gate_scope(),
            "sieve_findings_unhandled": sieve_unhandled,
            "sieve_pending": self.sieve_required,
            "sieve_required_after": False,
        }
        # ST06: 盤面不変条件チェック
        inv_errs = self._board_invariants_errors()
        if inv_errs:
            signal["blockers"].append(
                f"BOARD_INVARIANT_VIOLATED ({'; '.join(inv_errs)})")
        if not self.version:
            signal["blockers"].append(
                "VERSION_UNSET (現在の版が未設定。基準なしの版上げは"
                "ゲート迂回になる)")
            return signal
        cur = self._parse_version(self.version)
        if new <= cur:
            signal["blockers"].append(
                f"NOT_A_BUMP ({self.version} -> "
                f"{signal['to_version']} は版上げではない)")
            return signal
        gate_applies = new[:2] > cur[:2]
        signal["gate_applies"] = gate_applies
        signal["sieve_required_after"] = gate_applies
        # ST04: 前回 x-up 後の Sieve 未実行は patch 版上げであっても HOLD
        if self.sieve_required:
            signal["blockers"].append(
                "SIEVE_PENDING_FROM_PREVIOUS_BUMP "
                "(版上げ後のSieve未実行のまま次の版上げは重ねない: ST04)")
        # ST02: 未処理 Sieve finding がある場合は版上げ HOLD
        if sieve_unhandled:
            signal["blockers"].append(
                f"SIEVE_FINDINGS_UNHANDLED {sieve_unhandled} "
                "(未処理のSieve findingを残した版上げは禁止: ST02)")
        if gate_applies and flash_unfenced:
            signal["blockers"].append(
                "FLASH_UNFENCED_AT_VERSION_BUMP "
                f"{flash_unfenced} (確定するかIssue行き＋囲いが必須)")
        if not signal["blockers"]:
            signal["verdict"] = "PASS"
        return signal

    def bump_version(self, new_version, actor=""):
        """版上げ。ゲート HOLD なら拒否し版は変えない。
        PASS した x-up の後は Sieve 必須状態になるが、未doneの
        sieve_findings は版を跨いで保持する (ST02)。"""
        actor_clean = (actor or "").strip()
        if not actor_clean:
            raise ValueError("bump_version requires non-empty actor (ST10)")
        signal = self.version_bump_gate(new_version)
        if signal["verdict"] != "PASS":
            raise ValueError(
                f"version bump {signal['from_version']} -> "
                f"{signal['to_version']} refused: "
                + "; ".join(signal["blockers"]))
        carried_findings = tuple(
            nid for nid in self.sieve_findings
            if nid in self.nodes and self.nodes[nid].state != "done")
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "event": "version_bump",
               "from_version": signal["from_version"],
               "to_version": signal["to_version"],
               "gate_applies": signal["gate_applies"],
               "flash_fenced": signal["flash_fenced"],
               "carried_sieve_findings": list(carried_findings),
               "actor": actor_clean}
        self._write_fence_ledger(rec)
        self.version = signal["to_version"]
        if signal["gate_applies"]:
            self.sieve_required = True
            # ST02: 未done の finding は版上げで消さない
            self.sieve_findings = carried_findings
            self.sieve_pointer = ""
            self.sieve_run_version = ""
        self.fence_records.append(rec)
        return {**signal, "record": rec}

    def record_sieve_run(self, finding_ids=(), pointer="", actor=""):
        """Sieve 実行の記録。未done の既存 finding は自動消去せず累積保持する (ST01)。"""
        if not self.version:
            raise ValueError(
                "record_sieve_run requires board version to be set (ST11)")
        ptr = (pointer or "").strip()
        if not ptr:
            raise ValueError(
                "sieve run requires pointer (Sieveレシートへの指し先)")
        actor_clean = (actor or "").strip()
        if not actor_clean:
            raise ValueError(
                "record_sieve_run requires non-empty actor (ST10)")
        if isinstance(finding_ids, (str, bytes)):
            raise ValueError("finding_ids must be a list of node ids")
        new_findings = []
        for nid in finding_ids:
            if nid not in self.nodes:
                raise ValueError(
                    f"sieve finding {nid!r} is not on the board "
                    "(見えた所は先に盤面へ札を置く)")
            if not self.nodes[nid].dug:
                raise ValueError(
                    f"sieve finding {nid!r} has dug=False "
                    "(未掘ノードをSieve findingとして登録できない: ST11)")
            if nid not in new_findings:
                new_findings.append(nid)
        # ST01: 既存の未done finding を保持し、新規 finding と和集合を取る
        retained = [nid for nid in self.sieve_findings
                    if nid in self.nodes and self.nodes[nid].state != "done"]
        merged = list(retained)
        for nid in new_findings:
            if nid not in merged:
                merged.append(nid)
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "event": "sieve_run", "version": self.version,
               "findings": new_findings,
               "active_findings": merged,
               "pointer": ptr,
               "actor": actor_clean}
        self._write_fence_ledger(rec)
        self.sieve_required = False
        self.sieve_findings = tuple(merged)
        for nid in merged:
            self.sieve_finding_versions.setdefault(nid, self.version)
            # ST03: 既に他理由で囲われていたノードに Sieve finding が付いたら
            # 実効理由を SIEVE_FINDING へ昇格する (done必須化)
            if nid in self.fences and self.fences[nid].reason_code != "SIEVE_FINDING":
                old_tag = self.fences[nid]
                self.fences[nid] = replace(old_tag, reason_code="SIEVE_FINDING")
        self.sieve_pointer = ptr
        self.sieve_run_version = self.version
        self.fence_records.append(rec)
        return {**rec, "publish_gate": self.publish_gate()}

    def dismiss_sieve_finding(self, node_id, reason_code="", pointer="", actor=""):
        """未done の Sieve finding を明示的な反証/取り下げ手続きで外す (ST01)。"""
        if node_id not in self.sieve_findings:
            raise ValueError(f"{node_id}: not an active sieve finding")
        reason = (reason_code or "").strip()
        ptr = (pointer or "").strip()
        actor_clean = (actor or "").strip()
        if not reason:
            raise ValueError(f"{node_id}: dismiss_sieve_finding requires reason_code")
        if not ptr:
            raise ValueError(f"{node_id}: dismiss_sieve_finding requires pointer")
        if ptr in self.used_pointers.get(node_id, set()):
            raise ValueError(f"{node_id}: pointer {ptr!r} duplicates past pointer")
        if not actor_clean:
            raise ValueError(f"{node_id}: dismiss_sieve_finding requires actor")
        if not self.fence_ledger_path:
            raise ValueError(
                f"{node_id}: dismiss_sieve_finding requires fence_ledger_path")
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "event": "sieve_finding_dismissed", "node": node_id,
               "reason_code": reason, "pointer": ptr,
               "version": self.version, "actor": actor_clean}
        self._write_fence_ledger(rec)
        self.sieve_findings = tuple(
            nid for nid in self.sieve_findings if nid != node_id)
        self.used_pointers[node_id].add(ptr)
        self.fence_records.append(rec)
        return rec

    def publish_gate(self):
        """公開ゲート信号 (fail-closed: ST06 強化)。"""
        flash = self.flash_unconfirmed()
        flash_fenced = [nid for nid in flash if nid in self.fences]
        flash_unfenced = [nid for nid in flash if nid not in self.fences]
        unhandled = [nid for nid in self.sieve_findings
                     if nid in self.nodes
                     and self.nodes[nid].state != "done"
                     and nid not in self.fences]
        crit_unhandled = sorted(
            n.id for n in self.nodes.values()
            if n.severity == "critical" and n.state != "done"
            and n.id not in self.fences)
        undug_unclassified = sorted(
            n.id for n in self.nodes.values()
            if (not n.dug or not n.severity) and n.id not in self.fences)
        blockers = []
        inv_errs = self._board_invariants_errors()
        if inv_errs:
            blockers.append(
                f"BOARD_INVARIANT_VIOLATED ({'; '.join(inv_errs)})")
        if not self.version:
            blockers.append("VERSION_UNSET")
        if self.sieve_required or self.sieve_run_version != self.version:
            blockers.append(
                "SIEVE_NOT_RUN_AT_CURRENT_VERSION "
                f"(version={self.version!r} "
                f"sieve_run_version={self.sieve_run_version!r})")
        if unhandled:
            blockers.append(
                f"SIEVE_FINDINGS_UNHANDLED {unhandled} "
                "(塞ぐかカラーコーンで囲うこと)")
        if flash_unfenced:
            blockers.append(
                f"FLASH_UNFENCED {flash_unfenced} "
                "(確定するかIssue行き＋囲いが必須)")
        if crit_unhandled:
            blockers.append(
                f"CRITICAL_UNHANDLED {crit_unhandled} "
                "(未完了・未囲いのCriticalを残した公開は不可: ST06)")
        if undug_unclassified:
            blockers.append(
                f"NOT_YET_DUG_OR_UNCLASSIFIED {undug_unclassified} "
                "(未掘・未分類の未囲い札を残した公開は不可: ST06)")
        return {
            "version": self.version,
            "verdict": "PASS" if not blockers else "HOLD",
            "blockers": blockers,
            "sieve_required": self.sieve_required,
            "sieve_findings": list(self.sieve_findings),
            "sieve_findings_unhandled": unhandled,
            "sieve_pointer": self.sieve_pointer,
            "flash_unconfirmed": flash,
            "flash_fenced": flash_fenced,
            "flash_unfenced": flash_unfenced,
            "flash_below_gate_scope": self.flash_below_gate_scope(),
            "critical_unhandled": crit_unhandled,
            "undug_or_unclassified_unfenced": undug_unclassified,
            "fenced": sorted(self.fences),
        }

    def severity_view(self, high_summary_limit=None):
        """Severity face of the board.

        - critical: every item, full fields. Never truncated,
          regardless of high_summary_limit.
        - high: summary only (id/title/summary/cvss_estimate +
          basis fields), detail is not carried. Items beyond
          high_summary_limit
          (None = no limit) overflow into the unlisted box.
        - medium/low/none: counts only, no individual listing.
        - unlisted (未掲載): explicit count, always present even
          when 0, split into capacity_dropped (分類済みで表示順・
          集約規則により落とした分。次は表示の順番の問題) and
          not_yet_dug (深刻度未分類で確認未完了の分。次は掘る/
          分類する問題)。ねいろ>>795: 混ぜると見てない範囲が
          容量の話に紛れる。
        - estimate_grade (flash速報/confirmed確定) is carried on
          every listed item so a flash value never wears the face
          of a confirmed judgment.
        Sorted by cvss_estimate descending within critical/high.
        """
        if high_summary_limit is not None:
            if (isinstance(high_summary_limit, bool)
                    or not isinstance(high_summary_limit, int)
                    or high_summary_limit < 0):
                raise ValueError(
                    "high_summary_limit must be non-negative int or None (ST13)")
        by_sev = defaultdict(list)
        unclassified = []
        for n in self.nodes.values():
            (by_sev[n.severity] if n.severity else unclassified).append(n)
        key = lambda n: (-(n.cvss_estimate or 0.0), n.id)
        critical = sorted(by_sev["critical"], key=key)
        high = sorted(by_sev["high"], key=key)
        high_shown = high if high_summary_limit is None else high[:high_summary_limit]
        high_overflow = high[len(high_shown):]
        aggregated = {s: len(by_sev[s]) for s in ("medium", "low", "none")}
        unlisted_by = {
            "high_overflow": len(high_overflow),
            **aggregated,
            "unclassified": len(unclassified),
        }
        # 未掲載の内訳分離 (>>795): 容量落ち vs 未掘
        capacity_breakdown = {"high_overflow": len(high_overflow),
                              **aggregated}
        undug_scope = sum(1 for n in unclassified if not n.dug)
        not_yet_dug_breakdown = {
            # まだ掘ってない範囲の札 (dug=False)
            "undug_scope": undug_scope,
            # 掘ったが深刻度未分類 (分類待ち)
            "awaiting_classification": len(unclassified) - undug_scope,
        }
        grade_counts = Counter(n.estimate_grade for n in self.nodes.values()
                               if n.estimate_grade)
        return {
            "counts_by_severity": {s: len(by_sev[s]) for s in SEVERITIES},
            "unclassified_count": len(unclassified),
            "estimate_grade_counts": {g: grade_counts.get(g, 0)
                                      for g in ESTIMATE_GRADES},
            "critical_full": [
                {"id": n.id, "title": n.title, "kind": n.kind,
                 "state": n.state, "grade": n.grade,
                 "reason_code": n.reason_code, "deadline": n.deadline,
                 "severity": n.severity, "cvss_estimate": n.cvss_estimate,
                 "estimate_grade": n.estimate_grade,
                 "summary": n.summary, "detail": n.detail,
                 "basis_code": n.basis_code, "assigner": n.assigner,
                 "evidence_pointer": n.evidence_pointer,
                 "fenced": n.id in self.fences,
                 "fence_issue_pointer": (
                     self.fences[n.id].issue_pointer
                     if n.id in self.fences else ""),
                 "opens_total": self.value(n.id)["opens_total"]}
                for n in critical],
            "high_summary": [
                {"id": n.id, "title": n.title, "summary": n.summary,
                 "severity": n.severity, "cvss_estimate": n.cvss_estimate,
                 "estimate_grade": n.estimate_grade,
                 "basis_code": n.basis_code, "assigner": n.assigner,
                 "evidence_pointer": n.evidence_pointer,
                 "fenced": n.id in self.fences,
                 "fence_issue_pointer": (
                     self.fences[n.id].issue_pointer
                     if n.id in self.fences else "")}
                for n in high_shown],
            "medium_and_below_counts": aggregated,
            "unlisted": {
                "total": sum(unlisted_by.values()),
                "by_severity": unlisted_by,
                # 容量で落とした分 (表示順の問題) と
                # まだ掘ってない範囲 (確認未完了) を分ける
                "capacity_dropped": sum(capacity_breakdown.values()),
                "capacity_dropped_breakdown": capacity_breakdown,
                "not_yet_dug": sum(not_yet_dug_breakdown.values()),
                "not_yet_dug_breakdown": not_yet_dug_breakdown,
                # overflowしたHighの最大CVSS概算は隠さない
                "high_overflow_max_cvss_estimate": (
                    max(n.cvss_estimate for n in high_overflow)
                    if high_overflow else None),
            },
            # カラーコーン囲いは深刻度集約より優先して個別に出す
            # (Medium以下でも囲いが見えないと囲いの意味が無い)
            "fence_count": len(self.fences),
            "fences": self.fences_view(),
        }

    def render_severity_text(self, high_summary_limit=None):
        v = self.severity_view(high_summary_limit)
        c = v["counts_by_severity"]
        g = v["estimate_grade_counts"]
        lines = ["-- 深刻度 (Critical全数 / High概要 / Medium以下件数) --",
                 "件数: " + " ".join(f"{s}={c[s]}" for s in SEVERITIES)
                 + f" 未分類={v['unclassified_count']}"
                 + f" 概算格: 速報(flash)={g['flash']}"
                   f" 確定(confirmed)={g['confirmed']}",
                 f"[Critical 全数 {len(v['critical_full'])}件]"]
        for n in v["critical_full"]:
            lines.append(
                f"  [{n['id']}] {n['title']} "
                f"CVSS概算({ESTIMATE_GRADE_LABEL[n['estimate_grade']]})"
                f"={n['cvss_estimate']:.1f} "
                f"格={n['grade']} 状態={n['state']} 理由={n['reason_code'] or '-'} "
                f"期限={n['deadline'] or '-'} 開く範囲={n['opens_total']}")
            if n["summary"]:
                lines.append(f"    概要: {n['summary']}")
            if n["detail"]:
                lines.append(f"    詳細: {n['detail']}")
            lines.append(f"    根拠: {n['basis_code']} 付与者: {n['assigner']} "
                         f"指し先: {n['evidence_pointer']}")
        lines.append(f"[High 概要 {len(v['high_summary'])}件]")
        for n in v["high_summary"]:
            lines.append(f"  [{n['id']}] {n['summary']} "
                         f"(CVSS概算({ESTIMATE_GRADE_LABEL[n['estimate_grade']]})"
                         f"={n['cvss_estimate']:.1f} "
                         f"根拠={n['basis_code']} 付与者={n['assigner']} "
                         f"指し先={n['evidence_pointer']})")
        m = v["medium_and_below_counts"]
        lines.append("[Medium以下 件数のみ] "
                     + " ".join(f"{s}={m[s]}" for s in ("medium", "low", "none")))
        u = v["unlisted"]
        lines.append(
            f"[未掲載 {u['total']}件] "
            f"容量落ち(capacity_dropped)={u['capacity_dropped']} "
            "(" + " ".join(f"{k}={n}" for k, n
                           in u["capacity_dropped_breakdown"].items()) + ") "
            f"未掘(not_yet_dug)={u['not_yet_dug']} "
            "(" + " ".join(f"{k}={n}" for k, n
                           in u["not_yet_dug_breakdown"].items()) + ")"
            + (f" 未掲載High最大CVSS概算="
               f"{u['high_overflow_max_cvss_estimate']:.1f}"
               if u["high_overflow_max_cvss_estimate"] is not None else ""))
        # カラーコーン囲い: 0件でも常設 (無いことを明示する)。
        # 札の依存は囲った時点のスナップショット、drift は現在の
        # DAG との差分。解除時は現在の依存で照合する。
        lines.append(f"[カラーコーン囲い {v['fence_count']}件]")
        for fv in v["fences"]:
            tag = fv["tag"]
            cur = fv["current_dependencies"]
            drift = {k: val for k, val in fv["drift"].items() if val}
            lines.append(
                f"  [{fv['node_id']}] 理由={tag['reason_code']} "
                f"Issue={tag['issue_pointer']} "
                f"囲った版={tag['fenced_at_version'] or '-'} "
                f"依存先(upstream)={cur['upstream']} "
                f"塞ぐ先(downstream)={cur['downstream']} "
                f"未解決依存先={fv['upstream_unresolved']} "
                f"flash未確定={fv['flash_unconfirmed']}"
                + (f" drift={drift}" if drift else ""))
        return "\n".join(lines)

    def render_html(self, title="盤面", high_summary_limit=None):
        """One HTML face: severity layer first, then shelf/frontier.
        The unlisted box is always rendered (0件でも置く)."""
        esc = html.escape
        v = self.severity_view(high_summary_limit)
        crit_rows = "".join(
            f"<tr><td>{esc(n['id'])}"
            f"{' [囲い]' if n['fenced'] else ''}</td>"
            f"<td>{esc(n['title'])}</td>"
            f"<td>{n['cvss_estimate']:.1f}"
            f" ({esc(ESTIMATE_GRADE_LABEL[n['estimate_grade']])})</td>"
            f"<td>{esc(n['grade'])}</td>"
            f"<td>{esc(n['state'])}</td><td>{esc(n['reason_code'] or '-')}</td>"
            f"<td>{esc(n['summary'])}</td><td>{esc(n['detail'])}</td>"
            f"<td>{esc(n['basis_code'])}</td><td>{esc(n['assigner'])}</td>"
            f"<td>{esc(n['evidence_pointer'])}</td></tr>"
            for n in v["critical_full"])
        high_rows = "".join(
            f"<tr><td>{esc(n['id'])}"
            f"{' [囲い]' if n['fenced'] else ''}</td>"
            f"<td>{esc(n['summary'])}</td>"
            f"<td>{n['cvss_estimate']:.1f}"
            f" ({esc(ESTIMATE_GRADE_LABEL[n['estimate_grade']])})</td>"
            f"<td>{esc(n['basis_code'])}</td><td>{esc(n['assigner'])}</td>"
            f"<td>{esc(n['evidence_pointer'])}</td></tr>"
            for n in v["high_summary"])
        m = v["medium_and_below_counts"]
        u = v["unlisted"]
        capacity_breakdown = " / ".join(
            f"{k}={n}" for k, n in u["capacity_dropped_breakdown"].items())
        if u["high_overflow_max_cvss_estimate"] is not None:
            capacity_breakdown += (
                f" / 未掲載High最大CVSS概算="
                f"{u['high_overflow_max_cvss_estimate']:.1f}")
        not_yet_dug_breakdown = " / ".join(
            f"{k}={n}" for k, n in u["not_yet_dug_breakdown"].items())
        # frontierも同じ面なので深刻度規則に従う (ST15):
        # Critical/表示対象High/未分類は個別、容量落ちHigh・Medium以下は件数のみ。
        shown_high_ids = {n["id"] for n in v["high_summary"]}
        def _is_listed(n):
            if n.severity in ("critical", ""):
                return True
            if n.severity == "high":
                return n.id in shown_high_ids
            return False
        frontier = self.frontier()
        frontier_listed = [n for n in frontier if _is_listed(n)]
        frontier_aggregated = len(frontier) - len(frontier_listed)
        # 未決棚も同じ面: Critical/表示対象High/未分類は個別行、
        # 容量落ちHigh・Medium以下未決は件数のみ (未掲載置き場にも数える)。
        shelf = self.undecided_shelf()
        shelf_listed = [n for n in shelf if _is_listed(n)]
        shelf_aggregated = len(shelf) - len(shelf_listed)
        shelf_rows = ""
        for n in shelf_listed:
            val = self.value(n.id)
            shelf_rows += (
                f"<tr><td>{esc(n.id)}</td><td>{esc(n.title)}</td>"
                f"<td>{esc(n.grade)}</td><td>{esc(n.severity or '未分類')}</td>"
                f"<td>{val['opens_total']} (実行{val['opens_execution']})</td>"
                f"<td>{self.judge_ruler_change(n.id)['verdict']}</td></tr>")
        # カラーコーン囲い箱: 0件でも常設。依存は札のスナップ
        # ショットではなく現在の DAG から導出した姿で出す。
        fence_rows = "".join(
            f"<tr><td>{esc(fv['node_id'])}</td>"
            f"<td>{esc(fv['tag']['reason_code'])}</td>"
            f"<td>{esc(fv['tag']['issue_pointer'])}</td>"
            f"<td>{esc(', '.join(fv['current_dependencies']['upstream']) or '-')}</td>"
            f"<td>{esc(', '.join(fv['current_dependencies']['downstream']) or '-')}</td>"
            f"<td>{esc(', '.join(fv['upstream_unresolved']) or '-')}</td></tr>"
            for fv in v["fences"])
        return f"""<!DOCTYPE html><html lang="ja"><meta charset="utf-8">
<title>{esc(title)}</title>
<style>body{{font-family:sans-serif}}table{{border-collapse:collapse}}td,th{{border:1px solid #999;padding:4px 8px}}.unlisted{{border:2px dashed #999;padding:8px;margin:12px 0}}.fence{{border:2px solid #e67e22;padding:8px;margin:12px 0}}</style>
<h1>{esc(title)}</h1>
<h2>深刻度 — Critical全数 / High概要 / Medium以下件数</h2>
<h3>Critical 全数 {len(v['critical_full'])}件</h3>
<table><tr><th>id</th><th>件名</th><th>CVSS概算</th><th>格</th><th>状態</th><th>理由</th><th>概要</th><th>詳細</th><th>根拠</th><th>付与者</th><th>指し先</th></tr>{crit_rows}</table>
<h3>High 概要 {len(v['high_summary'])}件</h3>
<table><tr><th>id</th><th>概要</th><th>CVSS概算</th><th>根拠</th><th>付与者</th><th>指し先</th></tr>{high_rows}</table>
<h3>Medium以下 件数のみ</h3>
<p>medium={m['medium']} / low={m['low']} / none={m['none']}</p>
<div class="unlisted"><h3>未掲載 {u['total']}件</h3><p>容量落ち(capacity_dropped) {u['capacity_dropped']}件（表示順の問題）: {esc(capacity_breakdown)}</p><p>未掘(not_yet_dug) {u['not_yet_dug']}件（確認未完了）: {esc(not_yet_dug_breakdown)}</p></div>
<div class="fence"><h3>カラーコーン囲い {v['fence_count']}件</h3><table><tr><th>id</th><th>理由</th><th>Issue</th><th>依存先(upstream)</th><th>塞ぐ先(downstream)</th><th>未解決依存先</th></tr>{fence_rows}</table></div>
<h2>未決棚</h2>
<table><tr><th>id</th><th>未決</th><th>格</th><th>深刻度</th><th>開く範囲</th><th>張り替え判定</th></tr>{shelf_rows}</table>
<p>Medium以下未決 {shelf_aggregated}件（件数のみ、未掲載に含む）</p>
<h2>frontier</h2><ul>{''.join(f'<li>{esc(n.id)}: {esc(n.title)}</li>' for n in frontier_listed)}</ul>
<p>Medium以下frontier {frontier_aggregated}件（件数のみ）</p>
</html>"""

    def render_text(self, high_summary_limit=None):
        lines = ["=== 盤面 ==="]
        by_state = Counter(n.state for n in self.nodes.values())
        lines.append("状態: " + " ".join(f"{s}={by_state.get(s,0)}" for s in STATES))
        gate = self.publish_gate()
        lines.append(f"版: {self.version or '(未設定)'} "
                     f"公開ゲート: {gate['verdict']}"
                     + (f" ({'; '.join(gate['blockers'])})"
                        if gate["blockers"] else ""))
        lines.append("")
        lines.append(self.render_severity_text(
            high_summary_limit=high_summary_limit))
        v_sev = self.severity_view(high_summary_limit=high_summary_limit)
        shown_high_ids = {n["id"] for n in v_sev["high_summary"]}
        def _is_listed(n):
            if n.severity in ("critical", ""):
                return True
            if n.severity == "high":
                return n.id in shown_high_ids
            return False
        lines.append("")
        lines.append("-- 未決棚 (塞いでいる範囲の大きい順) --")
        shelf = self.undecided_shelf()
        shelf_listed = [n for n in shelf if _is_listed(n)]
        shelf_agg = len(shelf) - len(shelf_listed)
        for n in shelf_listed:
            v = self.value(n.id)
            lines.append(f"[{n.id}] {n.title} 格={n.grade} 理由={n.reason_code or '-'} "
                         f"期限={n.deadline or '-'} 開く範囲={v['opens_total']}"
                         f"(実行{v['opens_execution']}/表示{v['opens_display']}) "
                         f"判定={self.judge_ruler_change(n.id)['verdict']}")
        if shelf_agg:
            lines.append(f"  (容量落ちHigh・Medium以下未決 {shelf_agg}件: 件数のみ)")
        lines.append("")
        lines.append("-- 今すぐ着手できる面 (frontier) --")
        frontier = self.frontier()
        frontier_listed = [n for n in frontier if _is_listed(n)]
        frontier_agg = len(frontier) - len(frontier_listed)
        for n in frontier_listed:
            lines.append(f"[{n.id}] {n.title} 格={n.grade} 状態={n.state}")
        if frontier_agg:
            lines.append(f"  (容量落ちHigh・Medium以下frontier {frontier_agg}件: 件数のみ)")
        lines.append("")
        lines.append("-- 全ノード (全量ダンプ面。深刻度面の集約規則とは別面) --")
        for n in self.nodes.values():
            lines.append(f"[{n.id}] {n.kind}/{n.state}/{n.grade} {n.title}")
        lines.append("")
        lines.append("-- 依存 (塞ぐ -> 塞がれる) --")
        for s, d, _ in self.edges:
            lines.append(f"{s} -> {d}")
        return "\n".join(lines)

    def to_dict(self):
        return {"version": self.version,
                "nodes": [asdict(n) for n in self.nodes.values()],
                "edges": [list(e) for e in self.edges],
                "fences": [self.fences[nid].to_dict()
                           for nid in sorted(self.fences)],
                "sieve": {"required": self.sieve_required,
                          "findings": list(self.sieve_findings),
                          "pointer": self.sieve_pointer,
                          "run_version": self.sieve_run_version},
                "publish_gate": self.publish_gate()}

# ---- 止め際台帳 (stop ledger) ----
class StopLedger:
    """Record every 'はい、やめ' decision with digging depth,
    so depth distribution is measured, not argued."""
    def __init__(self, path):
        self.path = path
    def record(self, node_id, depth, decision, reason_code, outcome=""):
        # decision: stop | continue | approve ; outcome filled later
        rec = {"node": node_id, "depth": depth, "decision": decision,
               "reason_code": reason_code, "outcome": outcome}
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec
    def aggregate(self):
        if not os.path.exists(self.path):
            return {"records": 0}
        with open(self.path, "r", encoding="utf-8") as f:
            recs = [json.loads(l) for l in f if l.strip()]
        stops = [r for r in recs if r["decision"] == "stop"]
        depths = [r["depth"] for r in stops]
        return {
            "records": len(recs),
            "stops": len(stops),
            "stop_depth_distribution": dict(sorted(Counter(depths).items())),
            "stop_depth_mean": round(sum(depths)/len(depths), 2) if depths else None,
            "stop_depth_max": max(depths) if depths else None,
            "reason_codes": dict(Counter(r["reason_code"] for r in stops)),
            "outcomes_recorded": sum(1 for r in recs if r["outcome"]),
        }
