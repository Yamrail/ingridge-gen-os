#!/usr/bin/env python3
"""Auxiliary data extraction for YAMRAIL-FACTORY-REPLAY-BENCH-Q003.

Separated from the Rust harness on purpose: this script only fetches /
reads source data and emits a flat TSV + manifest. All gate replay logic
lives in examples/replay_bench.rs (std-only).

CASE-01 REAL_TRACE: nebius/SWE-agent-trajectories (HF, CC-BY-4.0),
  datasets-server /filter exit_status='exit_context', first 100 rows,
  stride-4 sample => 25 records. Per record:
    ai_turns, read_tokens_est, gen_tokens_est
  Token estimate (declared, upper-bound re-read model): chars/4;
  read = sum over ai turns of prefix chars (full history re-sent each
  turn, no prompt-cache discount); gen = ai text chars.
  cost_micro = read_tokens*1 + gen_tokens*3  (declared illustrative
  rate: $1/1M input, $3/1M output => 1 and 3 micro-USD per token).
CASE-02 REAL_TRACE: local mcaf-fleet-benchmark trial_summary_96 (G3 arm)
  and fleet_replay_scenarios. Read-only; originals never modified.
"""
import hashlib, json, os, urllib.parse, urllib.request

OUT = os.path.join(os.path.dirname(__file__), "..", "replay_data")
os.makedirs(OUT, exist_ok=True)
rows, manifest = [], []

# ---- CASE-01 ----
q = urllib.parse.urlencode({
    "dataset": "nebius/SWE-agent-trajectories", "config": "default",
    "split": "train", "where": "\"exit_status\"='exit_context'",
    "offset": 0, "length": 100})
url = "https://datasets-server.huggingface.co/filter?" + q
with urllib.request.urlopen(url, timeout=180) as r:
    raw = r.read()
manifest.append(f"case01_url\t{url}")
manifest.append(f"case01_response_sha256\t{hashlib.sha256(raw).hexdigest()}")
manifest.append(f"case01_response_bytes\t{len(raw)}")
obj = json.loads(raw)
manifest.append(f"case01_num_rows_total\t{obj.get('num_rows_total')}")
sample = obj["rows"][::4]
manifest.append(f"case01_sample_rule\tfirst100_stride4_n={len(sample)}")
for i, r in enumerate(sample):
    row = r["row"]; prefix = read = gen = ai = 0
    for t in row["trajectory"]:
        txt = t.get("text") or t.get("system_prompt") or ""
        if t["role"] == "ai":
            ai += 1; read += prefix; gen += len(txt); prefix += len(txt)
        else:
            prefix += len(txt)
    read_tok, gen_tok = read // 4, gen // 4
    rows.append(["CASE01", i, f"row{r['row_idx']}:{row['instance_id']}",
                 row["instance_id"], ai, read_tok, gen_tok,
                 read_tok + 3 * gen_tok, row["exit_status"]])

# ---- CASE-02 ----
base = os.path.expanduser("~/workspace/yamrail-tools/mcaf-fleet-benchmark/data")
for fname in ["trial_summary_96.jsonl", "fleet_replay_scenarios.jsonl"]:
    data = open(os.path.join(base, fname), "rb").read()
    manifest.append(f"case02_{fname}_sha256\t{hashlib.sha256(data).hexdigest()}")
trials = [json.loads(l) for l in open(os.path.join(base, "trial_summary_96.jsonl"))]
g3 = [r for r in trials if r["arm"] == "G3"]
for i, r in enumerate(g3):
    # tokens_total is total (read+gen split UNMEASURED); read := total is
    # a declared upper bound. cost at declared blended 3 micro/token.
    rows.append(["CASE02_G3", i, f"{r['task']}/run{r['run']}/{r['model_id']}",
                 r["task"], r["attempt_count"], r["tokens_total"], 0,
                 3 * r["tokens_total"], r["stop_reason"]])
replay = [json.loads(l) for l in open(os.path.join(base, "fleet_replay_scenarios.jsonl"))]
for i, r in enumerate(replay):
    rows.append(["CASE02_REPLAY", i, f"{r['task']}/{r['candidate']}/run{r['run']}",
                 f"{r['task']}/{r['candidate']}", 0, r["tokens"], 0,
                 r["micro_usd"], r["verdict"]])

with open(os.path.join(OUT, "replay_input.tsv"), "w") as f:
    f.write("case\tseq\trecord_id\tspec_key\tturns\tread_tokens\tgen_tokens\tcost_micro\toutcome\n")
    for r in rows:
        f.write("\t".join(str(x) for x in r) + "\n")
with open(os.path.join(OUT, "manifest.tsv"), "w") as f:
    f.write("\n".join(manifest) + "\n")
print(f"wrote {len(rows)} rows")
print("\n".join(manifest))
