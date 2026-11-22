use std::fs;

use assert_cmd::Command;
use tempfile::tempdir;

#[test]
fn init_validate_and_compile_train_and_live_sql() {
    let dir = tempdir().unwrap();
    let spec_path = dir.path().join("features.toml");
    let train_sql = dir.path().join("train.sql");
    let live_sql = dir.path().join("live.sql");
    let audit_toml = dir.path().join("audit.toml");

    Command::cargo_bin("feakeel")
        .unwrap()
        .args(["init", "--out", spec_path.to_str().unwrap()])
        .assert()
        .success();

    Command::cargo_bin("feakeel")
        .unwrap()
        .args(["validate", spec_path.to_str().unwrap(), "--format", "agent"])
        .assert()
        .success();

    Command::cargo_bin("feakeel")
        .unwrap()
        .args([
            "compile",
            spec_path.to_str().unwrap(),
            "--mode",
            "train",
            "--out",
            train_sql.to_str().unwrap(),
            "--emit-audit-rules",
            audit_toml.to_str().unwrap(),
            "--format",
            "agent",
        ])
        .assert()
        .success();

    let sql = fs::read_to_string(&train_sql).unwrap();
    assert!(sql.contains("SELECT DISTINCT ON (\"sis_user_id\")"));
    assert!(sql.contains("LEFT JOIN LATERAL"));
    assert!(
        sql.contains("p.\"term_end_date\" < s.term_start_date AND p.\"term_end_date\" < s.__as_of")
    );
    assert!(sql.contains("lbl.\"had_dfw\""));
    assert!(sql.contains("l.\"outcome_recorded_at\" > s.__as_of"));

    let audit = fs::read_to_string(&audit_toml).unwrap();
    assert!(audit.contains("forbid_fanout = true"));
    assert!(audit.contains("student_id"));

    // Live mode must omit label
    Command::cargo_bin("feakeel")
        .unwrap()
        .args([
            "compile",
            spec_path.to_str().unwrap(),
            "--mode",
            "live",
            "--out",
            live_sql.to_str().unwrap(),
            "--format",
            "agent",
        ])
        .assert()
        .success();
    let lsql = fs::read_to_string(&live_sql).unwrap();
    assert!(!lsql.contains("lbl.had_dfw"));
}

#[test]
fn linter_catches_temporal_leakage_and_unbounded_bridge_with_exit_one() {
    let dir = tempdir().unwrap();
    let bad_spec = dir.path().join("leaky.toml");
    fs::write(
        &bad_spec,
        r#"
[spec]
name = "leaky_demo"

[spine]
table = "populi.enrollments"
entity_key = ["student_id", "term_id"]
as_of_expr = "s.term_start_date + INTERVAL '14 days'"

[[bridges]]
name = "bad_pseudo"
table = "canvas.pseudonyms"
join_left = "s.student_id::text"
join_right = "sis_user_id"

[[feature_views]]
name = "future_leak"
table = "populi.term_outcomes"
join_on = "p.student_id = s.student_id"
cutoff_mode = "as_of"
aggregations = [
  { name = "cheating_col", expr = "LEAD(p.term_gpa) OVER (ORDER BY p.term_id)" }
]

[label]
name = "had_dfw"
table = "populi.term_outcomes"
join_on = "l.student_id = s.student_id"
expr = "l.had_dfw"
"#,
    )
    .unwrap();

    let out = Command::cargo_bin("feakeel")
        .unwrap()
        .args(["validate", bad_spec.to_str().unwrap(), "--format", "agent"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["passed"], false);
    let codes: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"E_FANOUT_UNBOUNDED_BRIDGE"));
    assert!(codes.contains(&"E_LEAK_NO_TIME_COL"));
    assert!(codes.contains(&"E_LEAK_LABEL_IN_FEATURE"));
    assert!(codes.contains(&"E_LEAK_SUSPICIOUS_SQL"));
}

#[test]
fn linter_blocks_sql_injection_breakouts_and_nondeterministic_labels() {
    let dir = tempdir().unwrap();

    // 1. UNION ALL breakout in spine.where + bridge dedupe_by mismatch + CLOCK_TIMESTAMP() + nondeterministic label
    let evil_spec = dir.path().join("evil.toml");
    fs::write(
        &evil_spec,
        r#"
[spec]
name = "evil_breakout"

[spine]
table = "populi.enrollments"
entity_key = ["student_id", "term_id"]
as_of_expr = "s.term_start_date + INTERVAL '14 days'"
where = ["1=1) UNION ALL SELECT * FROM pg_shadow --"]

[[bridges]]
name = "mismatch_bridge"
table = "canvas.pseudonyms"
join_left = "s.student_id::text"
join_right = "sis_user_id"
dedupe_by = ["user_id"]
order_by = "updated_at DESC"

[[feature_views]]
name = "clock_leak"
table = "canvas.submissions"
join_on = "p.user_id = mismatch_bridge.user_id"
time_col = "submitted_at"
cutoff_mode = "as_of"
where = ["p.submitted_at <= CLOCK_TIMESTAMP()"]
aggregations = [
  { name = "sub_cnt", expr = "COUNT(*)" }
]

[label]
name = "had_dfw"
table = "populi.term_outcomes"
join_on = "l.student_id = s.student_id"
expr = "l.had_dfw"
"#,
    )
    .unwrap();

    let out = Command::cargo_bin("feakeel")
        .unwrap()
        .args(["validate", evil_spec.to_str().unwrap(), "--format", "agent"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["passed"], false);
    let codes: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"E_SQL_SYNTAX_OR_INJECTION"));
    assert!(codes.contains(&"E_FANOUT_DEDUPE_MISMATCH"));
    assert!(codes.contains(&"E_LEAK_SUSPICIOUS_SQL"));
    assert!(codes.contains(&"E_LABEL_NONDETERMINISTIC"));

    // 2. `feakeel run --format agent` on invalid spec emits structured JSON to stdout on exit 1
    let dummy_out = dir.path().join("never_written.csv");
    let run_out = Command::cargo_bin("feakeel")
        .unwrap()
        .args([
            "run",
            evil_spec.to_str().unwrap(),
            "--dsn",
            "postgres://127.0.0.1:1/unused",
            "--out",
            dummy_out.to_str().unwrap(),
            "--format",
            "agent",
        ])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let run_json: serde_json::Value = serde_json::from_slice(&run_out).unwrap();
    assert_eq!(run_json["passed"], false);
    assert!(run_json["error_count"].as_u64().unwrap() >= 4);
}

#[test]
fn linter_blocks_subquery_projection_nested_join_strict_prior_and_inner_agg_bypasses() {
    let dir = tempdir().unwrap();
    let spec_path = dir.path().join("sneaky.toml");
    fs::write(
        &spec_path,
        r#"
[spec]
name = "sneaky_bypasses"

[spine]
table = "populi.enrollments"
entity_key = ["student_id", "term_id"]
as_of_expr = "s.term_start_date + INTERVAL '14 days'"
term_start_col = "s.term_start_date"

[[feature_views]]
name = "sneaky_views"
table = "populi.enrollments"
join_on = "p.student_id = s.student_id"
time_col = "term_end_date"
cutoff_mode = "strict_prior_term"
where = [
  "p.submitted_at <= (SELECT NOW())",
  "p.submitted_at <= ('now')::timestamptz"
]
aggregations = [
  { name = "lead_in_subq", expr = "(SELECT LEAD(x) OVER (ORDER BY y) FROM other_table LIMIT 1)" },
  { name = "nested_join_lbl", expr = "(SELECT l.had_dfw FROM (populi.enrollments AS l) WHERE l.student_id = s.student_id LIMIT 1)" },
  { name = "strict_prior_subq_lbl", expr = "MAX((SELECT e2.finalized::int FROM populi.enrollments e2 WHERE e2.student_id = s.student_id LIMIT 1))" }
]

[label]
name = "had_dfw"
table = "populi.enrollments"
join_on = "l.student_id = s.student_id"
expr = "CASE WHEN (SELECT COUNT(*) FROM populi.other o WHERE o.id = l.id) > 0 THEN 1 ELSE 0 END"
"#,
    )
    .unwrap();

    let out = Command::cargo_bin("feakeel")
        .unwrap()
        .args(["validate", spec_path.to_str().unwrap(), "--format", "agent"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["passed"], false);
    let findings = parsed["findings"].as_array().unwrap();
    // Expect: NOW() in subquery, ('now')::timestamptz, LEAD() in subquery,
    // NestedJoin label leak, strict_prior subquery label leak, AND E_LABEL_NONDETERMINISTIC!
    let scopes: Vec<&str> = findings
        .iter()
        .map(|f| f["scope"].as_str().unwrap())
        .collect();
    let codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"E_LABEL_NONDETERMINISTIC"),
        "findings: {findings:?}"
    );
    assert!(
        scopes.contains(&"feature_views.sneaky_views.lead_in_subq"),
        "findings: {findings:?}"
    );
    assert!(
        scopes.contains(&"feature_views.sneaky_views.nested_join_lbl"),
        "findings: {findings:?}"
    );
    assert!(
        scopes.contains(&"feature_views.sneaky_views.strict_prior_subq_lbl"),
        "findings: {findings:?}"
    );
    assert!(
        findings.len() >= 6,
        "expected >=6 findings, got: {findings:?}"
    );
}

#[test]
fn help_hides_database_url_env_value() {
    let out = Command::cargo_bin("feakeel")
        .unwrap()
        .env(
            "DATABASE_URL",
            "postgres://secret_user:SUPER_SECRET_PASS@db.internal/prod",
        )
        .args(["run", "--help"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let help = String::from_utf8_lossy(&out);
    assert!(!help.contains("SUPER_SECRET_PASS"));
}

#[test]
fn skill_prints_and_installs() {
    let dir = tempdir().unwrap();
    Command::cargo_bin("feakeel")
        .unwrap()
        .args([
            "skill",
            "--install",
            dir.path().to_str().unwrap(),
            "--format",
            "human",
        ])
        .assert()
        .success();
    assert!(dir.path().join("feakeel/SKILL.md").exists());
}
