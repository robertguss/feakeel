---
name: feakeel
description: Leak-free point-in-time ML feature store compiler & static temporal leakage linter for PostgreSQL LATERAL queries, with auditkeel rule emission and read-only materialization.
---

# `feakeel` — Leak-Free Point-in-Time Feature Store Compiler for PostgreSQL

## When to Use
- Define point-in-time ML features declaratively in `features.toml` instead of hand-writing error-prone multi-table SQL joins.
- Statically lint feature specs (`feakeel validate`) to catch temporal lookahead leakage (`LEAD()`, `NOW()`, missing `time_col`, same-term outcome joins, or un-deduplicated 1-to-many bridge joins) before training.
- Compile `features.toml` (`feakeel compile`) into verified zero-leakage PostgreSQL `LEFT JOIN LATERAL` SQL for `--mode train` (with horizon-bounded labels) or `--mode live` (scoring without labels), and emit a matching `auditkeel` invariant spec (`--emit-audit-rules`).
- Materialize point-in-time feature panels directly from PostgreSQL in a strictly `READ ONLY` transaction (`feakeel run`).

## Command Matrix

| Task | Command |
| --- | --- |
| Generate starter declarative feature spec | `feakeel init --out features.toml` |
| Statically lint feature spec for temporal leakage & fan-out | `feakeel validate features.toml --format agent` |
| Compile verified zero-leakage Postgres `LATERAL` SQL + `auditkeel` rules | `feakeel compile features.toml --mode train --out panel.sql --emit-audit-rules audit.toml` |
| Compile live scoring SQL (labels stripped) | `feakeel compile features.toml --mode live --out score_panel.sql` |
| Materialize features read-only from Postgres to CSV / JSONL | `feakeel run features.toml --dsn "$DATABASE_URL" --mode train --out features.jsonl` |
| Print / install this skill | `feakeel skill` / `feakeel skill --install` |

## Exit Codes
- `0`: Spec valid / SQL compiled / materialized cleanly.
- `1`: Temporal leakage or join fan-out violation detected by `validate` / `compile`.
- `2`: I/O, TOML parse, or PostgreSQL connection error.
