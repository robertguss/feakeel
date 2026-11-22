//! Strictly READ ONLY PostgreSQL materializer exporting compiled feature panels to CSV / JSONL.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use native_tls::TlsConnector;
use postgres::config::{Host, SslMode};
use postgres::{Client, Config, NoTls};
use postgres_native_tls::MakeTlsConnector;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedSsl {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

fn scrub_dsn_error(mut msg: String) -> String {
    if let Some(scheme_end) = msg.find("://") {
        let rest = &msg[scheme_end + 3..];
        let auth_end = rest.find(['/', '?', ' ']).unwrap_or(rest.len());
        let auth = &rest[..auth_end];
        if let Some(at_pos) = auth.rfind('@')
            && auth[..at_pos].contains(':')
        {
            msg = format!("{}://***@{}", &msg[..scheme_end], &rest[at_pos + 1..]);
        }
    }
    let lower = msg.to_lowercase();
    if let Some(pw_pos) = lower.find("password=") {
        let val_start = pw_pos + "password=".len();
        let tail = &msg[val_start..];
        let val_len = if let Some(after_q) = tail.strip_prefix('\'') {
            after_q.find('\'').map(|i| i + 2).unwrap_or(tail.len())
        } else {
            tail.find(char::is_whitespace).unwrap_or(tail.len())
        };
        msg = format!("{}***{}", &msg[..val_start], &msg[val_start + val_len..]);
    }
    msg
}

fn normalize_dsn_sslmode(dsn: &str) -> (String, RequestedSsl) {
    let lower = dsn.to_lowercase();
    if lower.contains("sslmode=verify-full") {
        let rewritten = dsn
            .replace("sslmode=verify-full", "sslmode=require")
            .replace("SSLMODE=VERIFY-FULL", "sslmode=require");
        (rewritten, RequestedSsl::VerifyFull)
    } else if lower.contains("sslmode=verify-ca") {
        let rewritten = dsn
            .replace("sslmode=verify-ca", "sslmode=require")
            .replace("SSLMODE=VERIFY-CA", "sslmode=require");
        (rewritten, RequestedSsl::VerifyCa)
    } else if lower.contains("sslmode=disable") {
        (dsn.to_string(), RequestedSsl::Disable)
    } else if lower.contains("sslmode=require") {
        (dsn.to_string(), RequestedSsl::Require)
    } else {
        (dsn.to_string(), RequestedSsl::Prefer)
    }
}

fn is_loopback_config(cfg: &Config) -> bool {
    let hosts = cfg.get_hosts();
    if hosts.is_empty() {
        return true;
    }
    hosts.iter().all(|h| match h {
        #[cfg(unix)]
        Host::Unix(_) => true,
        Host::Tcp(addr) => {
            let low = addr.to_lowercase();
            low == "localhost" || low == "127.0.0.1" || low == "::1"
        }
    })
}

fn connect_pg(dsn: &str) -> Result<Client, String> {
    let (norm_dsn, req_ssl) = normalize_dsn_sslmode(dsn);
    let mut cfg = Config::from_str(&norm_dsn)
        .map_err(|e| scrub_dsn_error(format!("invalid PostgreSQL DSN: {e}")))?;
    if cfg.get_connect_timeout().is_none() {
        cfg.connect_timeout(Duration::from_secs(10));
    }

    let loopback = is_loopback_config(&cfg);
    match req_ssl {
        RequestedSsl::Disable => cfg
            .connect(NoTls)
            .map_err(|e| scrub_dsn_error(format!("PostgreSQL connection failed: {e}"))),
        RequestedSsl::Prefer if loopback => {
            cfg.ssl_mode(SslMode::Disable);
            cfg.connect(NoTls)
                .map_err(|e| scrub_dsn_error(format!("PostgreSQL local connection failed: {e}")))
        }
        RequestedSsl::Prefer | RequestedSsl::Require | RequestedSsl::VerifyFull => {
            cfg.ssl_mode(SslMode::Require);
            let connector = TlsConnector::builder()
                .build()
                .map_err(|e| format!("TLS init error: {e}"))?;
            let tls = MakeTlsConnector::new(connector);
            cfg.connect(tls)
                .map_err(|e| scrub_dsn_error(format!("PostgreSQL TLS connect failed: {e}")))
        }
        RequestedSsl::VerifyCa => {
            cfg.ssl_mode(SslMode::Require);
            let connector = TlsConnector::builder()
                .danger_accept_invalid_hostnames(true)
                .build()
                .map_err(|e| format!("TLS init error: {e}"))?;
            let tls = MakeTlsConnector::new(connector);
            cfg.connect(tls).map_err(|e| {
                scrub_dsn_error(format!("PostgreSQL TLS (verify-ca) connect failed: {e}"))
            })
        }
    }
}

pub fn materialize_readonly(
    dsn: &str,
    compiled_sql: &str,
    limit: Option<usize>,
    out_path: &Path,
) -> Result<(usize, Vec<String>), String> {
    let mut client = connect_pg(dsn)?;
    let mut tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .map_err(|e| format!("failed to start READ ONLY transaction: {e}"))?;

    tx.execute("SET LOCAL TimeZone = 'UTC'", &[])
        .map_err(|e| format!("failed setting UTC timezone: {e}"))?;
    tx.execute("SET LOCAL lock_timeout = '5s'", &[])
        .map_err(|e| format!("failed setting lock_timeout: {e}"))?;
    tx.execute("SET LOCAL statement_timeout = '120s'", &[])
        .map_err(|e| format!("failed setting statement_timeout: {e}"))?;

    let inner = compiled_sql.trim().trim_end_matches(';');

    // Inspect exact SELECT column order & reject duplicate column names (works even for 0 rows!)
    let schema_stmt = tx
        .prepare(&format!("SELECT * FROM (\n{inner}\n) AS t LIMIT 0"))
        .map_err(|e| format!("PostgreSQL schema inspection failed: {e}"))?;
    let mut col_order: Vec<String> = Vec::with_capacity(schema_stmt.columns().len());
    let mut seen_cols: HashSet<String> = HashSet::new();
    for c in schema_stmt.columns() {
        let name = c.name().to_string();
        if !seen_cols.insert(name.clone()) {
            return Err(format!(
                "compiled query emits duplicate output column `{name}` (check select_cols vs entity_key)"
            ));
        }
        col_order.push(name);
    }

    let lim_clause = limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default();
    let wrapped = format!("SELECT row_to_json(t)::text FROM (\n{inner}\n) AS t{lim_clause}");

    let rows = tx
        .query(&wrapped, &[])
        .map_err(|e| format!("PostgreSQL query failed: {e}"))?;
    let _ = tx.rollback();

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating dir: {e}"))?;
    }

    let ext = out_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let count = rows.len();
    if ext == "csv" {
        let mut wtr = csv::Writer::from_path(out_path)
            .map_err(|e| format!("failed creating CSV {}: {e}", out_path.display()))?;
        wtr.write_record(&col_order)
            .map_err(|e| format!("CSV header error: {e}"))?;
        for row in rows {
            let json_txt: String = row.get(0);
            let val: serde_json::Value =
                serde_json::from_str(&json_txt).map_err(|e| format!("JSON decode error: {e}"))?;
            let obj = val
                .as_object()
                .ok_or_else(|| "expected JSON object row".to_string())?;
            let rec: Vec<String> = col_order
                .iter()
                .map(|k| match obj.get(k) {
                    None | Some(serde_json::Value::Null) => String::new(),
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                })
                .collect();
            wtr.write_record(&rec)
                .map_err(|e| format!("CSV row error: {e}"))?;
        }
        wtr.flush().map_err(|e| format!("CSV flush error: {e}"))?;
    } else {
        let file = File::create(out_path)
            .map_err(|e| format!("failed creating {}: {e}", out_path.display()))?;
        let mut bw = BufWriter::new(file);
        for row in rows {
            let json_txt: String = row.get(0);
            // Validate & re-emit preserving exact SELECT column order
            let val: serde_json::Value =
                serde_json::from_str(&json_txt).map_err(|e| format!("JSON decode error: {e}"))?;
            let line =
                serde_json::to_string(&val).map_err(|e| format!("JSON encode error: {e}"))?;
            writeln!(bw, "{line}")
                .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
        }
        bw.flush().map_err(|e| format!("flush error: {e}"))?;
    }

    Ok((count, col_order))
}
