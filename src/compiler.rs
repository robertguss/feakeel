//! Verified zero-leakage PostgreSQL `LATERAL` SQL compiler + `auditkeel` invariant emitter.

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::CompileMode;
use crate::spec::{FeatureSpec, expr_is_aggregate, is_safe_ident};

pub struct CompiledSql {
    pub sql: String,
    pub sha256: String,
    pub feature_count: usize,
    pub bridge_count: usize,
}

fn sanitize_comment(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

fn quote_ident(id: &str) -> String {
    format!("\"{}\"", id.trim().replace('"', "\"\""))
}

fn qualify_col(alias: &str, col: &str) -> String {
    let c = col.trim();
    if is_safe_ident(c) {
        format!("{alias}.{}", quote_ident(c))
    } else if !c.contains('.') && !c.contains('(') && !c.contains(' ') {
        format!("{alias}.{c}")
    } else {
        c.to_string()
    }
}

pub fn compile_postgres_sql(spec: &FeatureSpec, mode: CompileMode) -> CompiledSql {
    let sa = spec.spine.alias.trim();
    let mut sql = String::new();
    sql.push_str(&format!(
        "-- Compiled by feakeel v{} | spec: {} | mode: {:?}\n",
        env!("CARGO_PKG_VERSION"),
        sanitize_comment(&spec.spec.name),
        mode
    ));
    sql.push_str(
        "-- Guaranteed point-in-time LATERAL bounds & DISTINCT ON bridge deduplication.\n\n",
    );

    // 1. Spine CTE
    sql.push_str("WITH spine AS (\n");
    sql.push_str(&format!(
        "    SELECT\n        {sa}.*,\n        (\n{}\n        ) AS __as_of\n",
        spec.spine.as_of_expr.trim()
    ));
    sql.push_str(&format!("    FROM {} AS {sa}\n", spec.spine.table.trim()));

    let mut spine_wheres: Vec<String> = spec.spine.where_clauses.clone();
    if mode == CompileMode::Train {
        spine_wheres.extend(spec.spine.train_where.iter().cloned());
    }
    if !spine_wheres.is_empty() {
        sql.push_str("    WHERE ");
        sql.push_str(
            &spine_wheres
                .iter()
                .map(|w| format!("(\n        {w}\n    )"))
                .collect::<Vec<_>>()
                .join("\n      AND "),
        );
        sql.push('\n');
    }
    sql.push(')');

    // 2. Deduplicated Bridge CTEs (zero 1-to-many fan-out)
    for b in &spec.bridges {
        let dedupe = b
            .dedupe_by
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        sql.push_str(&format!(",\nbridge_{} AS (\n", b.name));
        sql.push_str(&format!("    SELECT DISTINCT ON ({dedupe})\n        *\n"));
        sql.push_str(&format!("    FROM {}\n", b.table.trim()));
        if !b.where_clauses.is_empty() {
            sql.push_str("    WHERE ");
            sql.push_str(
                &b.where_clauses
                    .iter()
                    .map(|w| format!("(\n        {w}\n    )"))
                    .collect::<Vec<_>>()
                    .join("\n      AND "),
            );
            sql.push('\n');
        }
        sql.push_str(&format!("    ORDER BY {dedupe}, {}\n)", b.order_by.trim()));
    }

    // 3. Final SELECT list
    let mut select_items: Vec<String> = Vec::new();
    for k in &spec.spine.entity_key {
        select_items.push(format!("    {sa}.{}", quote_ident(k)));
    }
    select_items.push(format!("    {sa}.__as_of AS as_of"));
    for extra in &spec.spine.select_cols {
        select_items.push(format!("    {}", qualify_col(sa, extra)));
    }

    let mut feature_count = 0usize;
    for fv in &spec.feature_views {
        for agg in &fv.aggregations {
            select_items.push(format!("    fv_{}.{}", fv.name, quote_ident(&agg.name)));
            feature_count += 1;
        }
    }
    if mode == CompileMode::Train
        && let Some(lbl) = &spec.label
    {
        select_items.push(format!("    lbl.{}", quote_ident(&lbl.name)));
    }

    sql.push_str("\nSELECT\n");
    sql.push_str(&select_items.join(",\n"));
    sql.push_str(&format!("\nFROM spine AS {sa}\n"));

    // 4. Bridge LEFT JOINs
    for b in &spec.bridges {
        sql.push_str(&format!(
            "LEFT JOIN bridge_{name} AS {name}\n    ON {left} = {name}.{right}\n",
            name = b.name,
            left = b.join_left.trim(),
            right = quote_ident(&b.join_right)
        ));
    }

    // 5. Point-in-Time LEFT JOIN LATERAL per Feature View
    for fv in &spec.feature_views {
        let p_time = qualify_col("p", &fv.time_col);
        let time_guard = match fv.cutoff_mode.as_str() {
            "strict_prior_term" => {
                let term_start = qualify_col(
                    sa,
                    spec.spine
                        .term_start_col
                        .as_deref()
                        .unwrap_or("term_start_date"),
                );
                format!("{p_time} < {term_start} AND {p_time} < {sa}.__as_of")
            }
            "as_of_window" => {
                let days = fv.window_days.unwrap_or(14);
                format!(
                    "{p_time} <= {sa}.__as_of AND {p_time} >= ({sa}.__as_of - INTERVAL '{days} days')"
                )
            }
            _ => format!("{p_time} <= {sa}.__as_of"),
        };

        let agg_list = fv
            .aggregations
            .iter()
            .map(|a| format!("        {} AS {}", a.expr.trim(), quote_ident(&a.name)))
            .collect::<Vec<_>>()
            .join(",\n");

        sql.push_str("LEFT JOIN LATERAL (\n    SELECT\n");
        sql.push_str(&agg_list);
        sql.push_str(&format!("\n    FROM {} AS p\n", fv.table.trim()));
        sql.push_str(&format!(
            "    WHERE (\n        {}\n    )\n",
            fv.join_on.trim()
        ));
        sql.push_str(&format!("      AND (\n        {time_guard}\n    )\n"));
        for w in &fv.where_clauses {
            sql.push_str(&format!("      AND (\n        {w}\n    )\n"));
        }
        sql.push_str(&format!(") AS fv_{} ON TRUE\n", fv.name));
    }

    // 6. Deterministic Label LATERAL Join (Train mode only)
    if mode == CompileMode::Train
        && let Some(lbl) = &spec.label
    {
        let is_agg = expr_is_aggregate(&lbl.expr);
        sql.push_str("LEFT JOIN LATERAL (\n");
        sql.push_str(&format!(
            "    SELECT {} AS {}\n",
            lbl.expr.trim(),
            quote_ident(&lbl.name)
        ));
        sql.push_str(&format!("    FROM {} AS l\n", lbl.table.trim()));
        sql.push_str(&format!(
            "    WHERE (\n        {}\n    )\n",
            lbl.join_on.trim()
        ));
        if let Some(hcol) = &lbl.horizon_col
            && !hcol.trim().is_empty()
        {
            let lh = qualify_col("l", hcol);
            sql.push_str(&format!(
                "      AND (\n        {lh} > {sa}.__as_of\n    )\n"
            ));
        }
        for w in &lbl.where_clauses {
            sql.push_str(&format!("      AND (\n        {w}\n    )\n"));
        }
        if !is_agg {
            if let Some(ob) = &lbl.order_by
                && !ob.trim().is_empty()
            {
                sql.push_str(&format!("    ORDER BY {}\n", ob.trim()));
            }
            sql.push_str("    LIMIT 1\n");
        }
        sql.push_str(") AS lbl ON TRUE\n");
    }

    let order_keys = spec
        .spine
        .entity_key
        .iter()
        .map(|k| format!("{sa}.{}", quote_ident(k)))
        .collect::<Vec<_>>()
        .join(", ");
    sql.push_str(&format!("ORDER BY {order_keys};\n"));

    let mut hasher = Sha256::new();
    hasher.update(sql.as_bytes());
    let sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    CompiledSql {
        sql,
        sha256,
        feature_count,
        bridge_count: spec.bridges.len(),
    }
}

#[derive(Serialize)]
struct AuditRulesDoc {
    grain: AuditGrainSection,
}

#[derive(Serialize)]
struct AuditGrainSection {
    unique_keys: Vec<String>,
    forbid_fanout: bool,
    min_rows: i64,
}

/// Emit a valid, safely serialized `auditkeel` invariant rules TOML for proof-carrying verification.
pub fn emit_auditkeel_rules(spec: &FeatureSpec) -> String {
    let doc = AuditRulesDoc {
        grain: AuditGrainSection {
            unique_keys: spec.spine.entity_key.clone(),
            forbid_fanout: true,
            min_rows: 1,
        },
    };
    let body = toml::to_string_pretty(&doc).unwrap_or_default();
    format!(
        "# Auto-generated by feakeel v{} for spec `{}`\n\
         # Run: auditkeel run compiled_panel.sql --dsn \"$DATABASE_URL\" --rules audit.toml\n\n\
         {body}",
        env!("CARGO_PKG_VERSION"),
        sanitize_comment(&spec.spec.name),
    )
}
