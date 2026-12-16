# yr-env-gate

Deterministic fail-closed environment manifest gate.
Spec: `YAMRAIL-MCAF-ENV-MANIFEST-GATE-N01-R001` v0.1.0 (2026-12-16),
parent `YAMRAIL-MCAF-BOUNDARY-STATIC-INVARIANCE-R001` (BC-P01 / BC-P03).
Freeze ingest: `YAMRAIL-MCAF-ENV-GATE-N01-FREEZE-INGEST-R001`
(MOD-01 snapshot required by default, MOD-02 expected-digest
mismatch = exit 11, MOD-03 zero dependencies preserved).

Pins the real artifacts (weights, tokenizer, inference binary, prompt
template, quantization config), the deterministic decode profile, and
the execution device in one environment manifest, and verifies them
before startup with a non-LLM deterministic gate. Zero dependencies:
SHA-256, the strict YAML-subset parser, the JSON parser, and canonical
JSON serialization are implemented in-tree, so the crate builds offline
in a closed network.

## Claim boundary

Allowed: static identity (artifact identity and function identity)
verified before startup; fail-closed stop on any mismatch.
Not claimed: non-degradation, output identity in advance (needs the
T02 determinism measurement), semantic quality, unknown-distribution
fitness.

## Usage

```
# Boot gate (default): runtime snapshot is REQUIRED (MOD-01)
yr-env-gate check --manifest <path> --snapshot <path>
                  [--expected-manifest-sha256 <hex>] [--base-dir <dir>]

# Static manifest verification only — never boot-eligible
yr-env-gate check --manifest <path> --manifest-only
```

Prints one line of verdict JSON and exits with the verdict code:
0 ALLOW / 10 schema / 11 artifact digest / 12 decode profile /
13 device-or-env / 14 internal-or-IO. Relative artifact paths resolve
against the manifest directory unless `--base-dir` is given. The
runtime snapshot carries the decode profile and device actually in
effect. Without `--snapshot` a boot run stops fail-closed:
exit 10, reason `MISSING_RUNTIME_SNAPSHOT` (CHK-03/04 are never
skipped into ALLOW). `--manifest-only` is the explicit static-check
escape hatch: its verdict carries `"mode":"manifest_only_not_for_boot"`
and its `ledger_ready_digest_record` carries `"boot_eligible":false`.
`--snapshot` together with `--manifest-only` is refused (exit 10).
An `--expected-manifest-sha256` (alias `--expected-manifest-digest`)
mismatch is exit 11, reason `EXPECTED_MANIFEST_DIGEST_MISMATCH`
(MOD-02), separated from schema errors (exit 10) in operations logs.

`environment_manifest_sha256` is the SHA-256 of the canonical JSON
form (keys sorted, no whitespace, integral floats as integers), so key
order, YAML-vs-JSON spelling, and CRLF-vs-LF do not change the digest.
The verdict includes a `ledger_ready_digest_record`; wiring it into
the audit ledger is N-02 / BC-D03, the next stage.

See `env_manifest.schema.yaml` for the schema and `sample/` for a
runnable dummy deployment.

## Verification

```
cargo test --offline          # T-01..T-09 + negative tests, 27 tests
python3 scripts/mutation_check.py   # M-01..M-05 must all be killed
```

Final judgment: HUMAN_REVIEW_REQUIRED.
