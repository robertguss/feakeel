//! `feakeel` — Leak-free point-in-time feature store compiler for PostgreSQL.

mod cli;
mod compiler;
mod pg_run;
mod skill;
mod spec;

use std::fs;
use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Command, ResolvedFormat};
use compiler::{compile_postgres_sql, emit_auditkeel_rules};
use owo_colors::OwoColorize;
use spec::{FeatureSpec, FindingSeverity, STARTER_TOML, validate_spec};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(cli: Cli) -> Result<u8, String> {
    match cli.command {
        Command::Skill { install, format: _ } => {
            skill::handle_skill(install.as_deref())?;
            Ok(0)
        }
        Command::Init { out } => {
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
            }
            fs::write(&out, STARTER_TOML)
                .map_err(|e| format!("failed writing {}: {e}", out.display()))?;
            println!("Wrote starter feature spec -> {}", out.display());
            Ok(0)
        }
        Command::Validate {
            spec: spec_path,
            format,
        } => {
            let sp = FeatureSpec::from_file(&spec_path)?;
            let report = validate_spec(&sp);
            match format.resolve() {
                ResolvedFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap())
                }
                ResolvedFormat::Agent => println!("{}", serde_json::to_string(&report).unwrap()),
                ResolvedFormat::Human => {
                    let badge = if report.passed {
                        "PASS".green().bold().to_string()
                    } else {
                        "FAIL".red().bold().to_string()
                    };
                    println!(
                        "{} validate {} ({}) | {} (errors={}, warns={})",
                        "feakeel".bold(),
                        spec_path.display(),
                        report.spec_name,
                        badge,
                        report.error_count,
                        report.warn_count
                    );
                    for f in &report.findings {
                        let sev = match f.severity {
                            FindingSeverity::Error => "ERR ".red().bold().to_string(),
                            FindingSeverity::Warn => "WARN".yellow().to_string(),
                        };
                        println!("  [{sev}] {} ({}): {}", f.code, f.scope, f.message);
                        println!("         fix: {}", f.fix_hint);
                    }
                }
            }
            Ok(if report.passed { 0 } else { 1 })
        }
        Command::Compile {
            spec: spec_path,
            mode,
            out,
            emit_audit_rules,
            format,
        } => {
            let sp = FeatureSpec::from_file(&spec_path)?;
            let val = validate_spec(&sp);
            if !val.passed {
                match format.resolve() {
                    ResolvedFormat::Json => {
                        println!("{}", serde_json::to_string_pretty(&val).unwrap())
                    }
                    ResolvedFormat::Agent => println!("{}", serde_json::to_string(&val).unwrap()),
                    ResolvedFormat::Human => {
                        eprintln!(
                            "{} refused to compile {}: {} temporal leakage/fan-out error(s) found:",
                            "feakeel".red().bold(),
                            spec_path.display(),
                            val.error_count
                        );
                        for f in &val.findings {
                            eprintln!("  [{}] {}: {}", f.code, f.scope, f.message);
                        }
                    }
                }
                return Ok(1);
            }

            let compiled = compile_postgres_sql(&sp, mode);
            if let Some(out_p) = &out {
                if let Some(parent) = out_p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
                }
                fs::write(out_p, &compiled.sql)
                    .map_err(|e| format!("failed writing {}: {e}", out_p.display()))?;
                eprintln!("compiled zero-leakage SQL -> {}", out_p.display());
            }
            if let Some(audit_p) = &emit_audit_rules {
                let rules_toml = emit_auditkeel_rules(&sp);
                if let Some(parent) = audit_p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
                }
                fs::write(audit_p, rules_toml)
                    .map_err(|e| format!("failed writing {}: {e}", audit_p.display()))?;
                eprintln!("wrote auditkeel invariant rules -> {}", audit_p.display());
            }

            let payload = serde_json::json!({
                "tool": "feakeel",
                "version": env!("CARGO_PKG_VERSION"),
                "action": "compile",
                "spec_name": sp.spec.name,
                "mode": format!("{mode:?}").to_lowercase(),
                "feature_count": compiled.feature_count,
                "bridge_count": compiled.bridge_count,
                "sha256": compiled.sha256,
                "out": out.as_ref().map(|p| p.display().to_string()),
                "sql": compiled.sql,
            });
            match format.resolve() {
                ResolvedFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap())
                }
                ResolvedFormat::Agent => println!("{}", serde_json::to_string(&payload).unwrap()),
                ResolvedFormat::Human => {
                    if out.is_none() {
                        print!("{}", compiled.sql);
                    } else {
                        println!(
                            "{} compiled `{}` ({} features, {} bridges, mode={:?}) [sha256: {}]",
                            "feakeel".bold().green(),
                            sp.spec.name,
                            compiled.feature_count,
                            compiled.bridge_count,
                            mode,
                            &compiled.sha256[..12]
                        );
                    }
                }
            }
            Ok(0)
        }
        Command::Run {
            spec: spec_path,
            dsn,
            mode,
            limit,
            out,
            format,
        } => {
            let sp = FeatureSpec::from_file(&spec_path)?;
            let val = validate_spec(&sp);
            if !val.passed {
                match format.resolve() {
                    ResolvedFormat::Json => {
                        println!("{}", serde_json::to_string_pretty(&val).unwrap());
                    }
                    ResolvedFormat::Agent => {
                        println!("{}", serde_json::to_string(&val).unwrap());
                    }
                    ResolvedFormat::Human => {
                        eprintln!(
                            "feakeel refused to execute {}: {} leakage/fan-out error(s)",
                            spec_path.display(),
                            val.error_count
                        );
                        for f in &val.findings {
                            eprintln!("  [{}] {}: {}", f.code, f.scope, f.message);
                        }
                    }
                }
                return Ok(1);
            }
            let compiled = compile_postgres_sql(&sp, mode);
            let (rows, cols) = pg_run::materialize_readonly(&dsn, &compiled.sql, limit, &out)?;
            let payload = serde_json::json!({
                "tool": "feakeel",
                "version": env!("CARGO_PKG_VERSION"),
                "action": "run",
                "spec_name": sp.spec.name,
                "mode": format!("{mode:?}").to_lowercase(),
                "rows_materialized": rows,
                "columns": cols,
                "out": out.display().to_string(),
                "sql_sha256": compiled.sha256,
            });
            match format.resolve() {
                ResolvedFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap())
                }
                ResolvedFormat::Agent => println!("{}", serde_json::to_string(&payload).unwrap()),
                ResolvedFormat::Human => {
                    println!(
                        "{} materialized {} rows ({} cols) read-only -> {}",
                        "feakeel".bold().green(),
                        rows,
                        cols.len(),
                        out.display()
                    );
                }
            }
            Ok(0)
        }
    }
}
