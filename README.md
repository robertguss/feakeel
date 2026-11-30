> **Archived — Consolidated into `robertguss/keel-stack`**
>
> `feakeel` now lives in the unified [`keel-stack`](https://github.com/robertguss/keel-stack/tree/main/crates/feakeel) monorepo as **`keel fea`**.
> Install the single `keel` binary from [keel.robertguss.com](https://keel.robertguss.com/) — and run `keel shims install` if you want to keep invoking `feakeel` directly via multi-call symlink.

# `feakeel`

**Part of the [Keel Data Stack](https://github.com/robertguss/keel-stack) (Tool #18).**

Zero-Python, single-binary Rust **leak-free point-in-time ML feature store compiler & static temporal leakage linter for PostgreSQL** (DX + AX).

## Why `feakeel`?
Most production ML failures in relational warehouses aren't model bugs—they're **SQL temporal lookahead leakage** (accidentally pulling future grades, post-cutoff payments, or `NOW()` into training features) and **1-to-many bridge fan-out** (duplicating entities across `pseudonyms` or enrollment bridges).

`feakeel` eliminates both by compiling a declarative `features.toml` spec into **auditable, strictly bounded PostgreSQL `LEFT JOIN LATERAL` SQL**, complete with automatic `DISTINCT ON` bridge deduplication, strict `strict_prior_term` / `as_of_window` temporal cutoffs, optional `auditkeel` rule generation, and strictly `READ ONLY` Postgres materialization.

## Features
- **Static Temporal Leakage Linter (`feakeel validate`):** Catches missing `time_col`, unbounded `cutoff_mode`, `LEAD()` / `NOW()` / `CURRENT_DATE` non-deterministic expressions, label-table reuse without strict prior-term bounds, and un-deduplicated bridge tables (exit code `1` on violations).
- **Verified PostgreSQL `LATERAL` Compiler (`feakeel compile`):** Emits clean, deterministic PostgreSQL SQL with compiler-enforced `p.<time_col> < sp.<term_start> AND p.<time_col> < sp.__as_of` or rolling `INTERVAL` bounds, separate `--mode train` vs `--mode live` targets, and `--emit-audit-rules audit.toml` for seamless `auditkeel` verification.
- **Read-Only Materializer (`feakeel run`):** Executes compiled SQL inside `SET TRANSACTION READ ONLY` against Postgres (with TLS support) and exports directly to CSV or JSONL.

## Quick Start

```bash
feakeel init --out features.toml
feakeel validate features.toml --format agent
feakeel compile features.toml --mode train --out panel.sql --emit-audit-rules audit.toml
feakeel run features.toml --dsn "$DATABASE_URL" --mode train --out features.jsonl
```

## Install

```bash
cargo install --git https://github.com/robertguss/feakeel --locked
```

## License
Dual-licensed under MIT or Apache-2.0.
