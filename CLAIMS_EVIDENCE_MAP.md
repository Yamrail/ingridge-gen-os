# Claims-to-Evidence Map — Step 1 (`INGRIDGE_OS_KERN_INTEGRATION_R003_STEP1`)

> **Respect & Scope Notice (Authoritative English)**
> We did not build Ingridge Generation OS to surpass Linux, POSIX, or the decades
> of operating-system, namespace, cgroup, and immutable-infrastructure engineering
> built by our predecessors. We built it because operating AI safely requires
> explicit, fail-closed control and verification boundaries on top of those great
> foundational assets. Both the necessity and the safety of these boundaries remain
> open to ongoing empirical verification and falsification.
>
> **尊重と適用範囲の宣言（日本語副）**
> 私たちは、Linux や POSIX、そして先人たちが築き上げてきた OS・namespace・cgroup・
> 不変基盤の偉大な技術資産を超えるために Ingridge Generation OS を作ったのでは
> ありません。それらを最大限に尊重したうえで、AI を安全に運用するためには明示的で
> Fail-Closed な統治・検証境界が必要だと考えたからです。その必要性も、安全性も、
> 今後の実証と反証によって問い続けます。


| Claim ID | Bounded Claim | Primary Evidence | Scope / Limits |
| :--- | :--- | :--- | :--- |
| `CLM-STEP1-01` | Confirmed defect `B01` (`extract_json_str`) is replaced by a strict RFC 8259 recursive-descent parser with `0/9` divergences against Python `json.loads`. | `data/b01_parser_regression.jsonl`, `prototypes/yr-gen-supervisor/src/supervisor.rs`, `prototypes/yr-gen-supervisor/tests/b01_json_parser.rs` | Tested across 9 adversarial edge cases (escaped quotes/backslashes, nested shadowing, duplicate keys, missing keys, type mismatch, whitespace, Unicode escapes, truncated JSON). |
| `CLM-STEP1-02` | Step 1 transport and 5 separate cryptographic domains are documented and implemented without dummy HMAC keys. | `STEP1_TRANSPORT_AND_CRYPTO_DECISION.yaml`, `src/kern_boundary.rs` | Uses strict RFC 8032 Ed25519 (`src/ed25519.rs`) for `policy_authenticity`; R007 dummy HMAC remains strictly quarantined as `TEST_ONLY`. |
| `CLM-STEP1-03` | Single `READY` boolean is replaced by 5 independent predicates; `SHADOW_ONLY` structurally forces `ENFORCEMENT_READY == false`. | `data/readiness_predicate_runs.jsonl` (10/10 PASS), `src/kern_boundary.rs` | Current `ingridge-kern` `v0.1.0-pre.3` eBPF hooks are telemetry/shadow-only, so `WORKLOAD_START_AUTHORIZED` fails closed under current Kern mode. |
| `CLM-STEP1-04` | All 6 Step-1 counterexamples (`CE-01, CE-02, CE-03, CE-04, CE-05, CE-08`) are rejected Fail-Closed live (`6/6`, `0` `EXPLICIT_UNKNOWN` escapes, `0` False PASS). | `data/step1_counterexamples.jsonl`, `src/bin/yr_kern_gate.rs` | Executed out-of-process via compiled `yr_kern_gate` with runtime ephemeral Ed25519 keys and independent Python 3.12 oracle. |
| `CLM-STEP1-05` | Step 2 deferred items (`CE-06, CE-07, CE-09, CE-10, CE-11, CE-12`, `UNK-R007-01`, `UNK-R009_1-LIVE-DAEMON-INGEST`) are NOT mocked and remain `EXPLICIT_UNKNOWN`. | `data/explicit_unknown_register.jsonl` (8 rows) | Full non-shadow kernel enforcement, live ringbuf daemon, and OS `SIGKILL` survival are deferred to Step 2. |

---

## 日本語要旨 (Japanese Secondary Summary)

本マップは Step 1（`B01` 厳格パーサ置換・暗号 5 ドメイン境界・5 述語 Fail-Closed ゲート・Step 1 対象 6 反例のライブ拒否実証）の主張と一次証跡を 1:1 で対応づけています。Step 2 対象（`CE-06, 07, 09, 10, 11, 12` 等）はモックせず `EXPLICIT_UNKNOWN` として明示隔離しています。
