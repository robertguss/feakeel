//! Declarative TOML feature store specification & AST-backed temporal leakage / fan-out linter.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, FunctionArg, FunctionArgExpr, FunctionArguments, InTarget, Query, Select, SetExpr,
    TableFactor,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::Token;

pub const STARTER_TOML: &str = r#"[spec]
name = "student_retention_day14_v1"
description = "Leak-free point-in-time student retention features evaluated at Term Day 14"

[spine]
table = "populi.enrollments"
alias = "s"
entity_key = ["student_id", "term_id"]
as_of_expr = "s.term_start_date + INTERVAL '14 days'"
term_start_col = "s.term_start_date"
select_cols = ["s.program_code", "s.credits_enrolled"]
where = ["s.deleted_at IS NULL", "s.delivery_mode = 'ONLINE'"]

[[bridges]]
name = "canvas_user"
table = "canvas.pseudonyms"
join_left = "s.student_id::text"
join_right = "sis_user_id"
dedupe_by = ["sis_user_id"]
order_by = "updated_at DESC"
where = ["workflow_state = 'active'"]

[[feature_views]]
name = "prior_academics"
table = "populi.term_transcripts"
join_on = "p.student_id = s.student_id"
time_col = "term_end_date"
cutoff_mode = "strict_prior_term"
where = ["p.deleted_at IS NULL"]
aggregations = [
  { name = "prior_gpa", expr = "AVG(p.term_gpa)" },
  { name = "prior_credits", expr = "COALESCE(SUM(p.credits_earned), 0)" },
  { name = "prior_dfw_count", expr = "COUNT(*) FILTER (WHERE p.had_dfw)" }
]

[[feature_views]]
name = "lms_early_activity"
table = "canvas.submissions"
join_on = "p.user_id = canvas_user.user_id"
time_col = "submitted_at"
cutoff_mode = "as_of_window"
window_days = 14
where = ["p.workflow_state <> 'deleted'"]
aggregations = [
  { name = "submissions_14d", expr = "COUNT(*)" },
  { name = "late_rate_14d", expr = "COALESCE(AVG(CASE WHEN p.late THEN 1.0 ELSE 0.0 END), 0.0)" }
]

[label]
name = "had_dfw"
table = "populi.term_outcomes"
join_on = "l.student_id = s.student_id AND l.term_id = s.term_id"
horizon_col = "outcome_recorded_at"
order_by = "l.outcome_recorded_at DESC"
expr = "COALESCE(l.had_dfw, FALSE)"
"#;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeatureSpec {
    pub spec: SpecMeta,
    pub spine: SpineSpec,
    #[serde(default)]
    pub bridges: Vec<BridgeSpec>,
    #[serde(default)]
    pub feature_views: Vec<FeatureViewSpec>,
    pub label: Option<LabelSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SpecMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SpineSpec {
    pub table: String,
    #[serde(default = "default_alias")]
    pub alias: String,
    pub entity_key: Vec<String>,
    pub as_of_expr: String,
    pub term_start_col: Option<String>,
    #[serde(default)]
    pub select_cols: Vec<String>,
    #[serde(default, rename = "where")]
    pub where_clauses: Vec<String>,
    /// Optional maturity predicates applied ONLY in `--mode train` (e.g. completed terms only).
    #[serde(default)]
    pub train_where: Vec<String>,
}

fn default_alias() -> String {
    "s".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BridgeSpec {
    pub name: String,
    pub table: String,
    pub join_left: String,
    pub join_right: String,
    #[serde(default)]
    pub dedupe_by: Vec<String>,
    #[serde(default)]
    pub order_by: String,
    #[serde(default, rename = "where")]
    pub where_clauses: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FeatureViewSpec {
    pub name: String,
    pub table: String,
    pub join_on: String,
    #[serde(default)]
    pub time_col: String,
    pub cutoff_mode: String,
    pub window_days: Option<i64>,
    #[serde(default, rename = "where")]
    pub where_clauses: Vec<String>,
    pub aggregations: Vec<AggSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AggSpec {
    pub name: String,
    pub expr: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LabelSpec {
    pub name: String,
    pub table: String,
    pub join_on: String,
    pub horizon_col: Option<String>,
    #[serde(default, rename = "where")]
    pub where_clauses: Vec<String>,
    pub order_by: Option<String>,
    pub expr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
pub struct LintFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub scope: String,
    pub message: String,
    pub fix_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationReport {
    pub tool: String,
    pub version: String,
    pub spec_name: String,
    pub passed: bool,
    pub error_count: usize,
    pub warn_count: usize,
    pub findings: Vec<LintFinding>,
}

impl FeatureSpec {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        toml::from_str(&content).map_err(|e| format!("failed parsing TOML spec: {e}"))
    }
}

pub fn is_safe_ident(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn is_safe_table_name(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return false;
    }
    parts
        .iter()
        .all(|p| is_safe_ident(p.trim().trim_matches('"')))
}

pub fn normalize_table_name(s: &str) -> String {
    s.trim()
        .split('.')
        .map(|p| p.trim().trim_matches('"').to_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}

/// Strictly parse a single PostgreSQL SQL expression and verify NO trailing tokens exist
/// (blocks `) UNION ALL SELECT ...`, `; DROP ...`, unbalanced parens, or comment breakouts).
fn parse_single_expr(sql: &str) -> Result<Expr, String> {
    let dialect = PostgreSqlDialect {};
    let mut parser = Parser::new(&dialect)
        .try_with_sql(sql)
        .map_err(|e| format!("SQL tokenize error: {e}"))?;
    let expr = parser
        .parse_expr()
        .map_err(|e| format!("SQL expression parse error: {e}"))?;
    if parser.peek_token().token != Token::EOF {
        return Err(format!(
            "unexpected trailing SQL token `{}` (possible SQL injection or multi-clause breakout)",
            parser.peek_token()
        ));
    }
    Ok(expr)
}

/// Parse an ORDER BY clause (e.g. `updated_at DESC, id DESC`) via a dummy SELECT wrapper
/// ensuring zero trailing tokens and zero statement/UNION injection.
fn parse_order_by_exprs(order_by: &str) -> Result<Vec<Expr>, String> {
    let wrapped = format!("SELECT 1 ORDER BY {order_by}");
    let dialect = PostgreSqlDialect {};
    let stmts = Parser::parse_sql(&dialect, &wrapped)
        .map_err(|e| format!("invalid ORDER BY expression: {e}"))?;
    if stmts.len() != 1 {
        return Err("ORDER BY contains multiple statements".to_string());
    }
    let sqlparser::ast::Statement::Query(q) = &stmts[0] else {
        return Err("invalid ORDER BY query".to_string());
    };
    let Some(ob) = &q.order_by else {
        return Err("empty ORDER BY clause".to_string());
    };
    let sqlparser::ast::OrderByKind::Expressions(exprs) = &ob.kind else {
        return Err("ORDER BY must list explicit expressions".to_string());
    };
    Ok(exprs.iter().map(|e| e.expr.clone()).collect())
}

const WALL_CLOCK_FUNCS: &[&str] = &[
    "now",
    "clock_timestamp",
    "statement_timestamp",
    "transaction_timestamp",
    "current_date",
    "current_timestamp",
    "current_time",
    "localtime",
    "localtimestamp",
    "timeofday",
];

const WINDOW_LEAK_FUNCS: &[&str] = &["lead", "lag", "first_value", "last_value", "nth_value"];

const AGG_FUNCS: &[&str] = &[
    "max", "min", "sum", "count", "avg", "bool_or", "bool_and", "array_agg", "string_agg",
];

#[derive(Default)]
struct ExprAudit {
    has_wall_clock: bool,
    has_window_or_lead: bool,
    has_aggregate: bool,
    referenced_tables: HashSet<String>,
}

fn audit_expr_ast(expr: &Expr, out: &mut ExprAudit) {
    match expr {
        Expr::Function(func) => {
            let fname = func
                .name
                .0
                .last()
                .and_then(|p| p.as_ident())
                .map(|i| i.value.to_lowercase())
                .unwrap_or_default();
            if WALL_CLOCK_FUNCS.contains(&fname.as_str()) {
                out.has_wall_clock = true;
            }
            if WINDOW_LEAK_FUNCS.contains(&fname.as_str()) || func.over.is_some() {
                out.has_window_or_lead = true;
            }
            if AGG_FUNCS.contains(&fname.as_str()) {
                out.has_aggregate = true;
            }
            if let FunctionArguments::List(list) = &func.args {
                for arg in &list.args {
                    if let FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
                    | FunctionArg::Named {
                        arg: FunctionArgExpr::Expr(e),
                        ..
                    } = arg
                    {
                        audit_expr_ast(e, out);
                    }
                }
            }
            if let Some(filter) = &func.filter {
                audit_expr_ast(filter, out);
            }
        }
        Expr::Identifier(ident) => {
            let low = ident.value.to_lowercase();
            if WALL_CLOCK_FUNCS.contains(&low.as_str()) {
                out.has_wall_clock = true;
            }
        }
        Expr::Cast { expr: inner, .. } => {
            // Detect `'now'::timestamptz` or `'today'::date`
            if let Expr::Value(v) = inner.as_ref() {
                let s = v.to_string().trim_matches('\'').to_lowercase();
                if matches!(s.as_str(), "now" | "today" | "tomorrow" | "yesterday") {
                    out.has_wall_clock = true;
                }
            }
            audit_expr_ast(inner, out);
        }
        Expr::TypedString(ts) => {
            let s = ts.value.to_string().trim_matches('\'').to_lowercase();
            if matches!(s.as_str(), "now" | "today" | "tomorrow" | "yesterday") {
                out.has_wall_clock = true;
            }
        }
        Expr::AtTimeZone {
            timestamp,
            time_zone,
        } => {
            audit_expr_ast(timestamp, out);
            audit_expr_ast(time_zone, out);
        }
        Expr::Extract { expr: inner, .. } => audit_expr_ast(inner, out),
        Expr::Substring {
            expr: inner,
            substring_from,
            substring_for,
            ..
        } => {
            audit_expr_ast(inner, out);
            if let Some(f) = substring_from {
                audit_expr_ast(f, out);
            }
            if let Some(l) = substring_for {
                audit_expr_ast(l, out);
            }
        }
        Expr::BinaryOp { left, right, .. } => {
            audit_expr_ast(left, out);
            audit_expr_ast(right, out);
        }
        Expr::UnaryOp { expr: inner, .. }
        | Expr::Nested(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner) => audit_expr_ast(inner, out),
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                audit_expr_ast(op, out);
            }
            for cw in conditions {
                audit_expr_ast(&cw.condition, out);
                audit_expr_ast(&cw.result, out);
            }
            if let Some(el) = else_result {
                audit_expr_ast(el, out);
            }
        }
        Expr::In {
            expr: inner,
            target,
            ..
        } => {
            audit_expr_ast(inner, out);
            match target {
                InTarget::List(list) => {
                    for e in list {
                        audit_expr_ast(e, out);
                    }
                }
                InTarget::Subquery(q) => audit_query_ast(q, out),
                InTarget::Unnest(e) => audit_expr_ast(e, out),
                InTarget::Table { name, .. } => {
                    out.referenced_tables
                        .insert(normalize_table_name(&name.to_string()));
                }
            }
        }
        Expr::Between {
            expr: inner,
            low,
            high,
            ..
        } => {
            audit_expr_ast(inner, out);
            audit_expr_ast(low, out);
            audit_expr_ast(high, out);
        }
        Expr::Like {
            expr: inner,
            pattern,
            ..
        }
        | Expr::ILike {
            expr: inner,
            pattern,
            ..
        } => {
            audit_expr_ast(inner, out);
            audit_expr_ast(pattern, out);
        }
        Expr::Subquery(q) | Expr::Exists { subquery: q, .. } => audit_query_ast(q, out),
        _ => {}
    }
}

fn audit_query_ast(q: &Query, out: &mut ExprAudit) {
    if let Some(w) = &q.with {
        for cte in &w.cte_tables {
            audit_query_ast(&cte.query, out);
        }
    }
    audit_set_expr_ast(q.body.as_ref(), out);
}

fn audit_set_expr_ast(body: &SetExpr, out: &mut ExprAudit) {
    match body {
        SetExpr::Select(sel) => audit_select_ast(sel, out),
        SetExpr::SetOperation { left, right, .. } => {
            audit_set_expr_ast(left, out);
            audit_set_expr_ast(right, out);
        }
        SetExpr::Query(q) => audit_query_ast(q, out),
        _ => {}
    }
}

fn audit_select_ast(sel: &Select, out: &mut ExprAudit) {
    for twj in &sel.from {
        audit_factor_ast(&twj.relation, out);
        for j in &twj.joins {
            audit_factor_ast(&j.relation, out);
        }
    }
    if let Some(w) = &sel.selection {
        audit_expr_ast(w, out);
    }
}

fn audit_factor_ast(factor: &TableFactor, out: &mut ExprAudit) {
    match factor {
        TableFactor::Table { name, .. } => {
            out.referenced_tables.insert(normalize_table_name(&name.to_string()));
        }
        TableFactor::Derived { subquery, .. } => audit_query_ast(subquery, out),
        _ => {}
    }
}

fn check_expr_and_audit(
    sql: &str,
    scope: &str,
    allow_wall_clock: bool,
    forbid_window: bool,
    label_table_norm: Option<&str>,
    findings: &mut Vec<LintFinding>,
) -> Option<ExprAudit> {
    match parse_single_expr(sql) {
        Err(err) => {
            findings.push(LintFinding {
                code: "E_SQL_SYNTAX_OR_INJECTION".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.to_string(),
                message: format!("invalid or unsafe SQL expression `{sql}`: {err}"),
                fix_hint: "Provide a single valid PostgreSQL expression without semicolons, UNION clauses, or unbalanced parentheses.".to_string(),
            });
            None
        }
        Ok(expr) => {
            let mut info = ExprAudit::default();
            audit_expr_ast(&expr, &mut info);
            if info.has_wall_clock && !allow_wall_clock {
                findings.push(LintFinding {
                    code: "E_LEAK_SUSPICIOUS_SQL".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.to_string(),
                    message: format!("expression `{sql}` references non-deterministic wall-clock time (NOW/CURRENT_DATE/CLOCK_TIMESTAMP)"),
                    fix_hint: "Anchor time predicates to `s.__as_of` instead of wall-clock functions.".to_string(),
                });
            }
            if info.has_window_or_lead && forbid_window {
                findings.push(LintFinding {
                    code: "E_LEAK_SUSPICIOUS_SQL".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.to_string(),
                    message: format!("expression `{sql}` uses window/lead/lag functions (`OVER`/`LEAD`/`FIRST_VALUE`/`LAST_VALUE`) that risk cross-row lookahead"),
                    fix_hint: "Use bounded point-in-time LATERAL aggregates anchored to `s.__as_of`.".to_string(),
                });
            }
            if let Some(lt) = label_table_norm
                && info.referenced_tables.contains(lt)
            {
                findings.push(LintFinding {
                    code: "E_LEAK_LABEL_IN_FEATURE".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.to_string(),
                    message: format!("expression `{sql}` contains a subquery reading label table `{lt}`"),
                    fix_hint: "Remove direct label-table subqueries from feature expressions.".to_string(),
                });
            }
            Some(info)
        }
    }
}

pub fn validate_spec(spec: &FeatureSpec) -> ValidationReport {
    let mut findings = Vec::new();
    let label_table_norm = spec.label.as_ref().map(|l| normalize_table_name(&l.table));

    if !is_safe_table_name(&spec.spine.table) {
        findings.push(LintFinding {
            code: "E_INVALID_IDENTIFIER".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine.table".to_string(),
            message: format!("invalid spine table name `{}`", spec.spine.table),
            fix_hint: "Use `schema.table` or `table` with standard SQL identifiers.".to_string(),
        });
    }
    if !is_safe_ident(&spec.spine.alias) {
        findings.push(LintFinding {
            code: "E_INVALID_IDENTIFIER".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine.alias".to_string(),
            message: format!("invalid spine alias `{}`", spec.spine.alias),
            fix_hint: "Use a plain SQL identifier like `s`.".to_string(),
        });
    }

    if spec.spine.entity_key.is_empty() {
        findings.push(LintFinding {
            code: "E_GRAIN_NO_ENTITY_KEY".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine".to_string(),
            message: "spine.entity_key is empty; entity grain cannot be verified".to_string(),
            fix_hint: "Set entity_key = [\"student_id\", \"term_id\"] on [spine].".to_string(),
        });
    } else {
        for k in &spec.spine.entity_key {
            if !is_safe_ident(k) {
                findings.push(LintFinding {
                    code: "E_INVALID_IDENTIFIER".to_string(),
                    severity: FindingSeverity::Error,
                    scope: "spine.entity_key".to_string(),
                    message: format!("entity_key `{k}` must be a plain column identifier (no casts/quotes/dots)"),
                    fix_hint: "Use bare column names from the spine table, e.g. `student_id`.".to_string(),
                });
            }
        }
    }

    if spec.spine.as_of_expr.trim().is_empty() {
        findings.push(LintFinding {
            code: "E_LEAK_NO_AS_OF".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine".to_string(),
            message: "spine.as_of_expr is empty; point-in-time cutoff is undefined".to_string(),
            fix_hint: "Provide a deterministic point-in-time expression such as `s.term_start_date + INTERVAL '14 days'`.".to_string(),
        });
    } else if let Some(info) = check_expr_and_audit(
        &spec.spine.as_of_expr,
        "spine.as_of_expr",
        true,
        true,
        label_table_norm.as_deref(),
        &mut findings,
    ) && info.has_wall_clock
    {
        findings.push(LintFinding {
            code: "W_WALL_CLOCK_AS_OF".to_string(),
            severity: FindingSeverity::Warn,
            scope: "spine".to_string(),
            message: "spine.as_of_expr uses wall-clock time (NOW/CURRENT_DATE), reducing historical backtest reproducibility".to_string(),
            fix_hint: "Prefer an explicit date column + interval for training panels; reserve NOW() for live-only scoring.".to_string(),
        });
    }

    if let Some(ts) = &spec.spine.term_start_col
        && !ts.trim().is_empty()
    {
        check_expr_and_audit(ts, "spine.term_start_col", false, true, None, &mut findings);
    }
    for sc in &spec.spine.select_cols {
        check_expr_and_audit(
            sc,
            "spine.select_cols",
            false,
            true,
            label_table_norm.as_deref(),
            &mut findings,
        );
    }
    for wc in &spec.spine.where_clauses {
        check_expr_and_audit(
            wc,
            "spine.where",
            false,
            true,
            label_table_norm.as_deref(),
            &mut findings,
        );
    }
    for twc in &spec.spine.train_where {
        check_expr_and_audit(twc, "spine.train_where", false, true, None, &mut findings);
    }

    // Bridge deduplication & expression safety checks
    for b in &spec.bridges {
        let scope = format!("bridges.{}", b.name);
        if !is_safe_ident(&b.name) || !is_safe_table_name(&b.table) || !is_safe_ident(&b.join_right)
        {
            findings.push(LintFinding {
                code: "E_INVALID_IDENTIFIER".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.clone(),
                message: format!(
                    "bridge `{}` has invalid name, table (`{}`), or join_right (`{}`)",
                    b.name, b.table, b.join_right
                ),
                fix_hint: "Use plain SQL identifiers for bridge name, table, and join_right column.".to_string(),
            });
        }
        if b.dedupe_by.is_empty() || b.order_by.trim().is_empty() {
            findings.push(LintFinding {
                code: "E_FANOUT_UNBOUNDED_BRIDGE".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.clone(),
                message: format!(
                    "bridge `{}` ({}) lacks `dedupe_by` or `order_by` — risks silent 1-to-many join fan-out",
                    b.name, b.table
                ),
                fix_hint: "Specify both `dedupe_by = [\"<join_right>\"]` and deterministic `order_by` so feakeel compiles `DISTINCT ON`.".to_string(),
            });
        } else {
            for col in &b.dedupe_by {
                if !is_safe_ident(col) {
                    findings.push(LintFinding {
                        code: "E_INVALID_IDENTIFIER".to_string(),
                        severity: FindingSeverity::Error,
                        scope: scope.clone(),
                        message: format!("bridge `{}` dedupe_by `{col}` must be a plain column identifier", b.name),
                        fix_hint: "Use bare column names in `dedupe_by`.".to_string(),
                    });
                }
            }
            // Enforce dedupe_by matches [join_right] so DISTINCT ON actually prevents join fan-out!
            if b.dedupe_by.len() != 1
                || !b.dedupe_by[0].eq_ignore_ascii_case(b.join_right.trim())
            {
                findings.push(LintFinding {
                    code: "E_FANOUT_DEDUPE_MISMATCH".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!(
                        "bridge `{}` dedupe_by {:?} does not match join_right `{}` — join can still fan out 1-to-many",
                        b.name, b.dedupe_by, b.join_right
                    ),
                    fix_hint: format!("Set `dedupe_by = [\"{}\"]` to guarantee <= 1 bridge row per join key.", b.join_right),
                });
            }
        }
        check_expr_and_audit(
            &b.join_left,
            &format!("{scope}.join_left"),
            false,
            true,
            label_table_norm.as_deref(),
            &mut findings,
        );
        for wc in &b.where_clauses {
            check_expr_and_audit(
                wc,
                &format!("{scope}.where"),
                false,
                true,
                label_table_norm.as_deref(),
                &mut findings,
            );
        }
        if !b.order_by.trim().is_empty() {
            match parse_order_by_exprs(&b.order_by) {
                Err(e) => findings.push(LintFinding {
                    code: "E_SQL_SYNTAX_OR_INJECTION".to_string(),
                    severity: FindingSeverity::Error,
                    scope: format!("{scope}.order_by"),
                    message: format!("invalid bridge order_by `{}`: {e}", b.order_by),
                    fix_hint: "Provide valid SQL ORDER BY expression(s).".to_string(),
                }),
                Ok(exprs) => {
                    for e in exprs {
                        let mut info = ExprAudit::default();
                        audit_expr_ast(&e, &mut info);
                        if info.has_wall_clock {
                            findings.push(LintFinding {
                                code: "E_LEAK_SUSPICIOUS_SQL".to_string(),
                                severity: FindingSeverity::Error,
                                scope: format!("{scope}.order_by"),
                                message: "bridge order_by uses non-deterministic wall-clock function".to_string(),
                                fix_hint: "Order deterministically by table timestamp/ID columns.".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    // Feature view leakage & expression safety checks
    let mut seen_feature_names: HashSet<String> = HashSet::new();

    for fv in &spec.feature_views {
        let scope = format!("feature_views.{}", fv.name);
        if !is_safe_ident(&fv.name) || !is_safe_table_name(&fv.table) {
            findings.push(LintFinding {
                code: "E_INVALID_IDENTIFIER".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.clone(),
                message: format!("invalid feature view name `{}` or table `{}`", fv.name, fv.table),
                fix_hint: "Use plain SQL identifiers for feature view name and table.".to_string(),
            });
        }

        if fv.time_col.trim().is_empty() {
            findings.push(LintFinding {
                code: "E_LEAK_NO_TIME_COL".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.clone(),
                message: format!(
                    "feature view `{}` has no `time_col`, allowing unbounded future rows into features",
                    fv.name
                ),
                fix_hint: "Set `time_col` to the event/record timestamp column used to enforce the point-in-time cutoff.".to_string(),
            });
        } else {
            check_expr_and_audit(
                &fv.time_col,
                &format!("{scope}.time_col"),
                false,
                true,
                None,
                &mut findings,
            );
        }

        match fv.cutoff_mode.as_str() {
            "strict_prior_term" => {
                if spec
                    .spine
                    .term_start_col
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                {
                    findings.push(LintFinding {
                        code: "E_LEAK_MISSING_TERM_START".to_string(),
                        severity: FindingSeverity::Error,
                        scope: scope.clone(),
                        message: format!(
                            "feature view `{}` uses `strict_prior_term` but `spine.term_start_col` is not set",
                            fv.name
                        ),
                        fix_hint: "Set `term_start_col = \"s.term_start_date\"` on [spine].".to_string(),
                    });
                }
            }
            "as_of" => {}
            "as_of_window" => {
                if fv.window_days.unwrap_or(0) <= 0 {
                    findings.push(LintFinding {
                        code: "E_LEAK_INVALID_WINDOW".to_string(),
                        severity: FindingSeverity::Error,
                        scope: scope.clone(),
                        message: format!(
                            "feature view `{}` uses `as_of_window` without a positive `window_days`",
                            fv.name
                        ),
                        fix_hint: "Set `window_days = 14` (positive integer days prior to as_of).".to_string(),
                    });
                }
            }
            other => {
                findings.push(LintFinding {
                    code: "E_LEAK_UNBOUNDED_CUTOFF".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!(
                        "feature view `{}` has invalid cutoff_mode `{other}` (expected `strict_prior_term`, `as_of`, or `as_of_window`)",
                        fv.name
                    ),
                    fix_hint: "Use `strict_prior_term`, `as_of`, or `as_of_window` to guarantee point-in-time safety.".to_string(),
                });
            }
        }

        let fv_table_norm = normalize_table_name(&fv.table);
        let check_label_ref = if label_table_norm.as_deref() == Some(fv_table_norm.as_str()) {
            if fv.cutoff_mode != "strict_prior_term" {
                findings.push(LintFinding {
                    code: "E_LEAK_LABEL_IN_FEATURE".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!(
                        "feature view `{}` reads the same table as [label] (`{}`) without `cutoff_mode = \"strict_prior_term\"`",
                        fv.name, fv.table
                    ),
                    fix_hint: "Set `cutoff_mode = \"strict_prior_term\"` so same-period outcomes can never leak into features.".to_string(),
                });
            }
            None
        } else {
            label_table_norm.as_deref()
        };

        check_expr_and_audit(
            &fv.join_on,
            &format!("{scope}.join_on"),
            false,
            true,
            check_label_ref,
            &mut findings,
        );
        for wc in &fv.where_clauses {
            check_expr_and_audit(
                wc,
                &format!("{scope}.where"),
                false,
                true,
                check_label_ref,
                &mut findings,
            );
        }

        if fv.aggregations.is_empty() {
            findings.push(LintFinding {
                code: "E_EMPTY_FEATURE_VIEW".to_string(),
                severity: FindingSeverity::Error,
                scope: scope.clone(),
                message: format!("feature view `{}` defines zero aggregations", fv.name),
                fix_hint: "Add at least one `{ name = \"...\", expr = \"...\" }` entry in `aggregations`.".to_string(),
            });
        }

        for agg in &fv.aggregations {
            if !is_safe_ident(&agg.name) {
                findings.push(LintFinding {
                    code: "E_INVALID_IDENTIFIER".to_string(),
                    severity: FindingSeverity::Error,
                    scope: format!("{scope}.{}", agg.name),
                    message: format!("invalid output feature name `{}`", agg.name),
                    fix_hint: "Use a plain SQL column identifier (letters, digits, underscore).".to_string(),
                });
            }
            if !seen_feature_names.insert(agg.name.clone()) {
                findings.push(LintFinding {
                    code: "E_DUPLICATE_FEATURE_NAME".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!("duplicate output feature column `{}`", agg.name),
                    fix_hint: "Give every compiled feature column a unique output name.".to_string(),
                });
            }
            check_expr_and_audit(
                &agg.expr,
                &format!("{scope}.{}", agg.name),
                false,
                true,
                check_label_ref,
                &mut findings,
            );
        }
    }

    // Label validation (determinism + SQL syntax safety)
    if let Some(lbl) = &spec.label {
        if !is_safe_ident(&lbl.name) || !is_safe_table_name(&lbl.table) {
            findings.push(LintFinding {
                code: "E_INVALID_IDENTIFIER".to_string(),
                severity: FindingSeverity::Error,
                scope: "label".to_string(),
                message: format!("invalid label name `{}` or table `{}`", lbl.name, lbl.table),
                fix_hint: "Use plain SQL identifiers for label name and table.".to_string(),
            });
        }
        check_expr_and_audit(&lbl.join_on, "label.join_on", false, true, None, &mut findings);
        for wc in &lbl.where_clauses {
            check_expr_and_audit(wc, "label.where", false, true, None, &mut findings);
        }
        if let Some(hc) = &lbl.horizon_col
            && !hc.trim().is_empty()
        {
            check_expr_and_audit(hc, "label.horizon_col", false, true, None, &mut findings);
        }
        if let Some(ob) = &lbl.order_by
            && !ob.trim().is_empty()
            && let Err(e) = parse_order_by_exprs(ob)
        {
            findings.push(LintFinding {
                code: "E_SQL_SYNTAX_OR_INJECTION".to_string(),
                severity: FindingSeverity::Error,
                scope: "label.order_by".to_string(),
                message: format!("invalid label order_by `{ob}`: {e}"),
                fix_hint: "Provide valid SQL ORDER BY expression(s).".to_string(),
            });
        }
        if let Some(lbl_info) =
            check_expr_and_audit(&lbl.expr, "label.expr", false, true, None, &mut findings)
        {
            let has_order = lbl.order_by.as_deref().is_some_and(|s| !s.trim().is_empty());
            if !lbl_info.has_aggregate && !has_order {
                findings.push(LintFinding {
                    code: "E_LABEL_NONDETERMINISTIC".to_string(),
                    severity: FindingSeverity::Error,
                    scope: "label".to_string(),
                    message: "label uses non-aggregate expression without `order_by` — `LIMIT 1` would pick an arbitrary row across VACUUMs".to_string(),
                    fix_hint: "Wrap `label.expr` in an aggregate (e.g., `COALESCE(MAX(...), 0)`) OR set deterministic `order_by` on `[label]`.".to_string(),
                });
            }
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Error)
        .count();
    let warn_count = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Warn)
        .count();

    ValidationReport {
        tool: "feakeel".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        spec_name: spec.spec.name.clone(),
        passed: error_count == 0,
        error_count,
        warn_count,
        findings,
    }
}

/// Helper used by compiler to know whether `label.expr` is already an aggregate query.
pub fn expr_is_aggregate(sql: &str) -> bool {
    let Ok(expr) = parse_single_expr(sql) else {
        return false;
    };
    let mut info = ExprAudit::default();
    audit_expr_ast(&expr, &mut info);
    info.has_aggregate
}
