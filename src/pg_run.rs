//! Strictly READ ONLY PostgreSQL materializer exporting compiled feature panels to CSV / JSONL.

use std::fs;
use std::path::Path;

use native_tls::TlsConnector;
use postgres::{Client, NoTls};
use postgres_native_tls::MakeTlsConnector;

fn connect_pg(dsn: &str) -> Result<Client, String> {
    let wants_tls = dsn.contains("sslmode=require")
        || dsn.contains("sslmode=verify")
        || dsn.contains("render.com")
        || dsn.contains("neon.tech")
        || dsn.contains("supabase.co");
    if wants_tls {
        let connector = TlsConnector::builder()
            .build()
            .map_err(|e| format!("TLS init error: {e}"))?;
        let tls = MakeTlsConnector::new(connector);
        Client::connect(dsn, tls).map_err(|e| format!("PostgreSQL TLS connect failed: {e}"))
    } else {
        Client::connect(dsn, NoTls).or_else(|plain_err| {
            let connector = TlsConnector::builder()
                .build()
                .map_err(|e| format!("TLS init error: {e}"))?;
            let tls = MakeTlsConnector::new(connector);
            Client::connect(dsn, tls)
                .map_err(|tls_err| format!("PostgreSQL connect failed (plain: {plain_err}; tls: {tls_err})"))
        })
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

    let inner = compiled_sql.trim().trim_end_matches(';');
    let lim_clause = limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default();
    let wrapped = format!("SELECT row_to_json(t)::text FROM ({inner}) AS t{lim_clause}");

    let rows = tx
        .query(&wrapped, &[])
        .map_err(|e| format!("PostgreSQL query failed: {e}"))?;
    let _ = tx.rollback();

    let mut objects: Vec<serde_json::Map<String, serde_json::Value>> = Vec::with_capacity(rows.len());
    let mut col_order: Vec<String> = Vec::new();
    for row in rows {
        let json_txt: String = row.get(0);
        let val: serde_json::Value =
            serde_json::from_str(&json_txt).map_err(|e| format!("JSON decode error: {e}"))?;
        if let Some(obj) = val.as_object() {
            if col_order.is_empty() {
                col_order = obj.keys().cloned().collect();
            }
            objects.push(obj.clone());
        }
    }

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

    if ext == "csv" {
        let mut wtr = csv::Writer::from_path(out_path)
            .map_err(|e| format!("failed creating CSV {}: {e}", out_path.display()))?;
        wtr.write_record(&col_order)
            .map_err(|e| format!("CSV header error: {e}"))?;
        for obj in &objects {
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
        let mut buf = String::new();
        for obj in &objects {
            buf.push_str(&serde_json::to_string(obj).unwrap());
            buf.push('\n');
        }
        fs::write(out_path, buf)
            .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
    }

    Ok((objects.len(), col_order))
}
