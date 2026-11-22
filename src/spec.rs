//! Declarative TOML feature store specification & static temporal leakage / fan-out linter.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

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

fn contains_wall_clock(sql: &str) -> bool {
    let up = sql.to_uppercase();
    up.contains("NOW()") || up.contains("CURRENT_DATE") || up.contains("CURRENT_TIMESTAMP")
}

fn contains_future_window_fn(sql: &str) -> bool {
    let up = sql.to_uppercase();
    up.contains("LEAD(")
        || up.contains("FOLLOWING")
        || (up.contains("OVER(") && !up.contains("CURRENT ROW"))
        || (up.contains("OVER (") && !up.contains("CURRENT ROW"))
}

pub fn validate_spec(spec: &FeatureSpec) -> ValidationReport {
    let mut findings = Vec::new();

    if spec.spine.entity_key.is_empty() {
        findings.push(LintFinding {
            code: "E_GRAIN_NO_ENTITY_KEY".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine".to_string(),
            message: "spine.entity_key is empty; entity grain cannot be verified".to_string(),
            fix_hint: "Set entity_key = [\"student_id\", \"term_id\"] on [spine].".to_string(),
        });
    }

    if spec.spine.as_of_expr.trim().is_empty() {
        findings.push(LintFinding {
            code: "E_LEAK_NO_AS_OF".to_string(),
            severity: FindingSeverity::Error,
            scope: "spine".to_string(),
            message: "spine.as_of_expr is empty; point-in-time cutoff is undefined".to_string(),
            fix_hint: "Provide a deterministic point-in-time expression such as `s.term_start_date + INTERVAL '14 days'`.".to_string(),
        });
    } else if contains_wall_clock(&spec.spine.as_of_expr) {
        findings.push(LintFinding {
            code: "W_WALL_CLOCK_AS_OF".to_string(),
            severity: FindingSeverity::Warn,
            scope: "spine".to_string(),
            message: "spine.as_of_expr uses wall-clock time (NOW/CURRENT_DATE), reducing historical backtest reproducibility".to_string(),
            fix_hint: "Prefer an explicit date column + interval for training panels; reserve NOW() for live-only scoring.".to_string(),
        });
    }

    // Bridge deduplication checks
    for b in &spec.bridges {
        if b.dedupe_by.is_empty() || b.order_by.trim().is_empty() {
            findings.push(LintFinding {
                code: "E_FANOUT_UNBOUNDED_BRIDGE".to_string(),
                severity: FindingSeverity::Error,
                scope: format!("bridges.{}", b.name),
                message: format!(
                    "bridge `{}` ({}) lacks `dedupe_by` or `order_by` — risks silent 1-to-many join fan-out",
                    b.name, b.table
                ),
                fix_hint: "Specify both `dedupe_by = [...]` and deterministic `order_by = \"updated_at DESC\"` so feakeel compiles `DISTINCT ON`.".to_string(),
            });
        }
    }

    // Feature view leakage & naming checks
    let mut seen_feature_names: HashSet<String> = HashSet::new();
    let label_table = spec.label.as_ref().map(|l| l.table.trim().to_lowercase());

    for fv in &spec.feature_views {
        let scope = format!("feature_views.{}", fv.name);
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

        if let Some(lt) = &label_table
            && fv.table.trim().to_lowercase() == *lt
            && fv.cutoff_mode != "strict_prior_term"
        {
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
            if !seen_feature_names.insert(agg.name.clone()) {
                findings.push(LintFinding {
                    code: "E_DUPLICATE_FEATURE_NAME".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!("duplicate output feature column `{}`", agg.name),
                    fix_hint: "Give every compiled feature column a unique output name.".to_string(),
                });
            }
            if contains_wall_clock(&agg.expr) || contains_future_window_fn(&agg.expr) {
                findings.push(LintFinding {
                    code: "E_LEAK_SUSPICIOUS_SQL".to_string(),
                    severity: FindingSeverity::Error,
                    scope: format!("{scope}.{}", agg.name),
                    message: format!(
                        "aggregation `{}` contains non-point-in-time SQL (`LEAD`, `FOLLOWING`, unbounded `OVER`, or `NOW()`)",
                        agg.name
                    ),
                    fix_hint: "Replace lookahead/wall-clock functions with bounded aggregates anchored to `s.__as_of`.".to_string(),
                });
            }
        }

        for wc in &fv.where_clauses {
            if contains_wall_clock(wc) {
                findings.push(LintFinding {
                    code: "E_LEAK_SUSPICIOUS_SQL".to_string(),
                    severity: FindingSeverity::Error,
                    scope: scope.clone(),
                    message: format!("WHERE clause `{wc}` references wall-clock time (NOW/CURRENT_DATE)"),
                    fix_hint: "Anchor time predicates to `s.__as_of` instead of wall-clock functions.".to_string(),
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
