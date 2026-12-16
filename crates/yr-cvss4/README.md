# yr-cvss4

Zero-dependency, deterministic, offline CVSS v4.0 parser, scorer, and vector diff engine in Rust (`std`-only, WASM-ready), plus a minimal CLI and zero-dependency Python bridge.

> [!IMPORTANT]
> **Non-Authority / Display-Sensor / No-Warranty Boundary**
>
> `yr-cvss4` is a **display-meter sensor** (`authority_effect: NONE`). It computes deterministic CVSS v4.0 numeric scores, qualitative severity bands, nomenclature classifications, and metric diffs strictly from caller-supplied vector strings.
>
> - It does **not** perform vulnerability assessment, risk acceptance, compliance certification, or legal/regulatory authorization.
> - It provides **no warranty** of fitness for any safety-critical, legal, or certification purpose.
> - Scores must always be presented alongside their canonical CVSS v4.0 vector string and nomenclature (`CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`) in accordance with FIRST.org CVSS v4.0 guidelines.

## Highlights

- **Zero runtime dependencies**: `[dependencies]` and `[dev-dependencies]` in `Cargo.toml` are completely empty (`std`-only, offline buildable, core scoring free of I/O/time/RNG for future WASM reuse).
- **Fail-closed strict parser**: enforces exact `CVSS:4.0/` prefix, canonical metric ordering, all 11 mandatory Base metrics (rejecting `X` in Base), no duplicates, no unknown metrics/values, no NUL/non-ASCII/whitespace padding.
- **Bit-exact differential proof against FIRST.org official reference calculator** (`FIRSTdotorg/cvss-v4-calculator`, commit `c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`, BSD-2-Clause):
  - Published examples: **16 / 16** matched (0 mismatches)
  - All 270 MacroVectors: **270 / 270** matched (0 mismatches)
  - Fixed-seed random corpus (`CVSS-B` / `BT` / `BE` / `BTE` + Supplemental): **10,000 / 10,000** matched (0 mismatches)
  - Measured batch throughput (`yr-cvss4 batch-jsonl`): **~91,000 vectors/sec** (10,000 vectors in ~110 ms on Windows 11)
- **Structured diff for audit ledgers**: `diff` outputs score delta (in exact integer tenths) and per-metric changes (`metric`, `from`, `to`) for flash-to-confirmed and downgrade governance workflows.

## CLI Usage

```sh
# Show help and Non-Authority / No-Warranty notice
yr-cvss4 --help

# Score a single vector (stdout: UTF-8 JSON, exit 0; errors: structured JSON on stderr, exit 1)
yr-cvss4 score "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

# Diff two vectors
yr-cvss4 diff \
  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" \
  "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

# Batch score from stdin (one vector or JSONL {"vector":"..."} per line)
yr-cvss4 batch-jsonl < vectors.txt
```

## Build & Verification

```sh
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline --all-targets
cargo build --offline --release
```

To verify file integrity:

```sh
sha256sum -c SHA256SUMS.txt
```

## License & Attribution

Dual-licensed under **MIT** (`LICENSE-MIT`) or **Apache-2.0** (`LICENSE-APACHE`), at your option.

CVSS v4.0 MacroVector lookup tables and scoring structure are derived from `FIRSTdotorg/cvss-v4-calculator` (BSD-2-Clause, commit `c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`). See `THIRD_PARTY_NOTICES.md` for full attribution and license text.
