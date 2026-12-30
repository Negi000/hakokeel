use crate::config::{resolve_symlink_target, StatePaths};
use crate::supabase::{
    build_supabase_sql_payload, find_postgres_bins, load_or_create_secrets_readonly,
    write_secret_file, PgLayout, PostgresBins,
};
use anyhow::{Context, Result};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn backups_dir(paths: &StatePaths) -> PathBuf {
    paths.supabase_dir.join("backups")
}

fn ensure_backups_dir(paths: &StatePaths) -> Result<PathBuf> {
    let dir = backups_dir(paths);
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir);
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

fn find_pg_dump(pg_bins: &PostgresBins) -> Result<PathBuf> {
    if let Some(parent) = pg_bins.psql.parent() {
        let candidate = parent.join("pg_dump");
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("pg_dump");
            if p.exists() {
                return Ok(p);
            }
        }
    }
    anyhow::bail!("pg_dump binary not found alongside psql or in PATH");
}

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    let mut hex = String::with_capacity(64);
    for b in d.as_ref() {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

pub fn sha256_hex_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)
        .with_context(|| format!("failed to open {} for SHA-256", path.display()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let d = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in d.as_ref() {
        hex.push_str(&format!("{:02x}", b));
    }
    Ok(hex)
}

fn utc_compact_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date from Unix epoch seconds (Howard Hinnant's algorithm).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", y, m, d, hour, min, sec)
}

fn checksum_sidecar_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_os_string();
    s.push(".sha256");
    PathBuf::from(s)
}

fn read_sidecar_sha256(file: &Path) -> Option<String> {
    let sidecar = checksum_sidecar_path(file);
    let raw = fs::read_to_string(sidecar).ok()?;
    let token = raw.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn verify_backup_checksum(file: &Path) -> Result<String> {
    if !file.exists() {
        anyhow::bail!("backup file not found: {}", file.display());
    }
    let actual = sha256_hex_file(file)?;
    if let Some(expected) = read_sidecar_sha256(file) {
        if actual != expected {
            anyhow::bail!(
                "SHA-256 mismatch for {}: expected {}, got {}",
                file.display(),
                expected,
                actual
            );
        }
    }
    Ok(actual)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub modified_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupResult {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub pruned: usize,
}

fn run_pg_dump_bytes(pg_dump: &Path, layout: &PgLayout, port: u16) -> Result<Vec<u8>> {
    let mut cmd = if layout.as_postgres_user {
        let mut c = Command::new("su");
        let shell_cmd = format!(
            "exec '{}' --clean --if-exists --no-owner --no-privileges -h '{}' -p {} -U postgres -d postgres",
            pg_dump.display(),
            layout.sock_dir.display(),
            port
        );
        c.args(["-s", "/bin/sh", "postgres", "-c", &shell_cmd]);
        c
    } else {
        let mut c = Command::new(pg_dump);
        c.args([
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            "-h",
            &layout.sock_dir.to_string_lossy(),
            "-p",
            &port.to_string(),
            "-U",
            "postgres",
            "-d",
            "postgres",
        ]);
        c
    };
    let out = cmd.output().context("failed to execute pg_dump")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("pg_dump failed ({}): {}", out.status, err.trim());
    }
    Ok(out.stdout)
}

pub fn prune_old_backups(dir: &Path, keep: usize) -> usize {
    if keep == 0 {
        return 0;
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("supabase-") && n.ends_with(".sql"))
                .unwrap_or(false)
        })
        .collect();
    // Lexicographical descending keeps newest UTC timestamped backups first.
    files.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    let mut pruned = 0usize;
    for old in files.into_iter().skip(keep) {
        if fs::remove_file(&old).is_ok() {
            let _ = fs::remove_file(checksum_sidecar_path(&old));
            pruned += 1;
        }
    }
    pruned
}

pub fn supabase_backup(
    paths: &StatePaths,
    out_path: Option<PathBuf>,
    keep: usize,
) -> Result<BackupResult> {
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let pg_dump = find_pg_dump(&pg_bins)?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);

    let default_dir = ensure_backups_dir(paths)?;
    let used_default_dir = out_path.is_none();
    let dest = out_path
        .unwrap_or_else(|| default_dir.join(format!("supabase-{}.sql", utc_compact_stamp())));
    let target = resolve_symlink_target(&dest);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let dump_bytes = run_pg_dump_bytes(&pg_dump, &layout, secrets.pg_port)?;
    let sha = sha256_hex_bytes(&dump_bytes);
    let bytes = dump_bytes.len() as u64;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.sql");
    let tmp = target.with_file_name(format!(".{}.tmp", file_name));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        f.write_all(&dump_bytes)?;
        f.flush()?;
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &target)?;

    let sidecar = checksum_sidecar_path(&target);
    write_secret_file(&sidecar, &format!("{}  {}\n", sha, file_name))?;

    let pruned = if used_default_dir {
        prune_old_backups(&default_dir, keep)
    } else {
        0
    };

    Ok(BackupResult {
        path: dest.to_string_lossy().into_owned(),
        sha256: sha,
        bytes,
        pruned,
    })
}

pub fn list_backups(paths: &StatePaths) -> Vec<BackupEntry> {
    let dir = backups_dir(paths);
    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir(&dir) else {
        return entries;
    };
    for item in rd.flatten() {
        let p = item.path();
        let is_sql = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.ends_with(".sql"))
            .unwrap_or(false);
        if !is_sql {
            continue;
        }
        let meta = match fs::metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.push(BackupEntry {
            path: p.to_string_lossy().into_owned(),
            bytes: meta.len(),
            sha256: read_sidecar_sha256(&p),
            modified_epoch_secs: modified,
        });
    }
    entries.sort_by(|a, b| b.path.cmp(&a.path));
    entries
}

fn run_psql_capture(
    pg_bins: &PostgresBins,
    layout: &PgLayout,
    port: u16,
    database: &str,
    sql: &str,
    extra_args: &[&str],
    read_only: bool,
) -> Result<String> {
    if !database
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || database.is_empty()
    {
        anyhow::bail!("invalid database name '{}'", database);
    }

    let mut cmd = if layout.as_postgres_user {
        let mut c = Command::new("su");
        let mut parts = vec![
            format!("'{}'", pg_bins.psql.display()),
            "-v".to_string(),
            "ON_ERROR_STOP=1".to_string(),
            "-h".to_string(),
            format!("'{}'", layout.sock_dir.display()),
            "-p".to_string(),
            port.to_string(),
            "-U".to_string(),
            "postgres".to_string(),
            "-d".to_string(),
            database.to_string(),
        ];
        for arg in extra_args {
            parts.push(format!("'{}'", arg.replace('\'', "'\"'\"'")));
        }
        let env_prefix = if read_only {
            "PGOPTIONS='-c default_transaction_read_only=on' "
        } else {
            ""
        };
        let shell_cmd = format!("{}exec {}", env_prefix, parts.join(" "));
        c.args(["-s", "/bin/sh", "postgres", "-c", &shell_cmd]);
        c
    } else {
        let mut c = Command::new(&pg_bins.psql);
        if read_only {
            c.env("PGOPTIONS", "-c default_transaction_read_only=on");
        }
        c.args([
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            &layout.sock_dir.to_string_lossy(),
            "-p",
            &port.to_string(),
            "-U",
            "postgres",
            "-d",
            database,
        ]);
        for arg in extra_args {
            c.arg(arg);
        }
        c
    };

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed to spawn psql")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(sql.as_bytes())?;
        stdin.flush()?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("psql failed ({}): {}", out.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn supabase_restore(paths: &StatePaths, file: &Path, yes: bool) -> Result<String> {
    if !yes {
        anyhow::bail!(
            "refusing to overwrite database without --yes. Verify first with: hakokeel supabase verify-backup {}",
            file.display()
        );
    }
    let sha = verify_backup_checksum(file)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);

    let sql = fs::read_to_string(file)
        .with_context(|| format!("failed to read backup {}", file.display()))?;
    let mut payload = sql;
    payload.push_str("\nNOTIFY pgrst, 'reload schema';\n");
    let _ = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        &payload,
        &[],
        false,
    )?;
    Ok(sha)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyBackupResult {
    pub path: String,
    pub sha256: String,
    pub restored_tables: usize,
    pub temp_database: String,
}

pub fn supabase_verify_backup(paths: &StatePaths, file: &Path) -> Result<VerifyBackupResult> {
    let sha = verify_backup_checksum(file)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);

    let sql = fs::read_to_string(file)
        .with_context(|| format!("failed to read backup {}", file.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_db = format!(
        "hakokeel_verify_{}_{}",
        std::process::id(),
        nanos % 1_000_000
    );

    run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        &format!("CREATE DATABASE {};\n", tmp_db),
        &[],
        false,
    )?;

    let verify_res = (|| -> Result<usize> {
        run_psql_capture(
            &pg_bins,
            &layout,
            secrets.pg_port,
            &tmp_db,
            &sql,
            &[],
            false,
        )?;
        let count_out = run_psql_capture(
            &pg_bins,
            &layout,
            secrets.pg_port,
            &tmp_db,
            "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema');\n",
            &["-t", "-A"],
            true,
        )?;
        let count = count_out.trim().parse::<usize>().unwrap_or(0);
        Ok(count)
    })();

    // Always clean up the temporary verification database.
    let _ = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        &format!("DROP DATABASE IF EXISTS {} WITH (FORCE);\n", tmp_db),
        &[],
        false,
    );

    let restored_tables = verify_res?;
    Ok(VerifyBackupResult {
        path: file.to_string_lossy().into_owned(),
        sha256: sha,
        restored_tables,
        temp_database: tmp_db,
    })
}

pub fn discover_migration_files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !dir.exists() {
        anyhow::bail!("migrations directory not found: {}", dir.display());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read migrations dir {}", dir.display()))?
    {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".sql") {
            items.push((name.to_string(), p));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationStatusEntry {
    pub version: String,
    pub sha256: String,
    pub applied: bool,
    pub applied_at: Option<String>,
    pub checksum_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRunResult {
    pub dir: String,
    pub applied_now: Vec<String>,
    pub already_applied: usize,
    pub pending: Vec<String>,
    pub entries: Vec<MigrationStatusEntry>,
}

fn sql_literal_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn supabase_migrate(
    paths: &StatePaths,
    dir: &Path,
    status_only: bool,
) -> Result<MigrationRunResult> {
    let files = discover_migration_files(dir)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);

    // Ensure migration tracking table exists.
    let init_sql = "\
CREATE SCHEMA IF NOT EXISTS hakokeel;
CREATE TABLE IF NOT EXISTS hakokeel.schema_migrations (
    version TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
";
    run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        init_sql,
        &[],
        false,
    )?;

    let existing_raw = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        "SELECT version || E'\\t' || sha256 || E'\\t' || to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM hakokeel.schema_migrations ORDER BY version;\n",
        &["-t", "-A"],
        true,
    )?;
    let mut applied_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in existing_raw.lines() {
        let mut parts = line.split('\t');
        if let (Some(ver), Some(hash), Some(ts)) = (parts.next(), parts.next(), parts.next()) {
            if !ver.is_empty() {
                applied_map.insert(ver.to_string(), (hash.to_string(), ts.to_string()));
            }
        }
    }

    let mut applied_now = Vec::new();
    let mut pending = Vec::new();
    let mut entries = Vec::new();
    let mut already_applied = 0usize;

    for (version, path) in files {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read migration {}", path.display()))?;
        let sha = sha256_hex_bytes(content.as_bytes());

        if let Some((stored_sha, ts)) = applied_map.get(&version) {
            let mismatch = stored_sha != &sha;
            already_applied += 1;
            entries.push(MigrationStatusEntry {
                version: version.clone(),
                sha256: sha,
                applied: true,
                applied_at: Some(ts.clone()),
                checksum_mismatch: mismatch,
            });
            if mismatch && !status_only {
                anyhow::bail!(
                    "migration '{}' was modified after being applied (stored={}, disk={})",
                    version,
                    stored_sha,
                    entries.last().map(|e| e.sha256.as_str()).unwrap_or("")
                );
            }
            continue;
        }

        if status_only {
            pending.push(version.clone());
            entries.push(MigrationStatusEntry {
                version,
                sha256: sha,
                applied: false,
                applied_at: None,
                checksum_mismatch: false,
            });
            continue;
        }

        let upper = content.to_ascii_uppercase();
        let needs_outer_tx = !upper.contains("CONCURRENTLY")
            && !upper.contains("BEGIN;")
            && !upper.contains("BEGIN\n");
        let insert_stmt = format!(
            "INSERT INTO hakokeel.schema_migrations (version, sha256) VALUES ({}, {});",
            sql_literal_quote(&version),
            sql_literal_quote(&sha)
        );
        let trimmed = content.trim();
        let body = if trimmed.ends_with(';') {
            trimmed.to_string()
        } else {
            format!("{}\n;", trimmed)
        };
        let exec_sql = if needs_outer_tx {
            format!("BEGIN;\n{}\n{}\nCOMMIT;\n", body, insert_stmt)
        } else {
            format!("{}\n{}\n", body, insert_stmt)
        };

        run_psql_capture(
            &pg_bins,
            &layout,
            secrets.pg_port,
            "postgres",
            &exec_sql,
            &[],
            false,
        )
        .with_context(|| format!("failed to apply migration '{}'", version))?;

        applied_now.push(version.clone());
        entries.push(MigrationStatusEntry {
            version,
            sha256: sha,
            applied: true,
            applied_at: Some("just now".to_string()),
            checksum_mismatch: false,
        });
    }

    if !applied_now.is_empty() {
        let _ = run_psql_capture(
            &pg_bins,
            &layout,
            secrets.pg_port,
            "postgres",
            "NOTIFY pgrst, 'reload schema';\n",
            &[],
            false,
        );
    }

    Ok(MigrationRunResult {
        dir: dir.to_string_lossy().into_owned(),
        applied_now,
        already_applied,
        pending,
        entries,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonGrantWarning {
    pub table: String,
    pub privileges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnindexedFkHint {
    pub table: String,
    pub constraint: String,
    pub columns: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionStatus {
    pub name: String,
    pub installed_version: Option<String>,
    pub available_version: Option<String>,
    pub enable_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupabaseDoctorReport {
    pub rls_disabled_tables: Vec<String>,
    pub overexposed_anon_grants: Vec<AnonGrantWarning>,
    pub unindexed_foreign_keys: Vec<UnindexedFkHint>,
    pub extensions: Vec<ExtensionStatus>,
}

pub fn supabase_doctor(paths: &StatePaths) -> Result<SupabaseDoctorReport> {
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);

    // 1. Tables in `public` without RLS enabled.
    let rls_sql = "\
SELECT c.relname
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p')
  AND NOT c.relrowsecurity
ORDER BY c.relname;
";
    let rls_raw = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        rls_sql,
        &["-t", "-A"],
        true,
    )?;
    let rls_disabled_tables: Vec<String> = rls_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    // 2. Write privileges granted to `anon` on `public` tables.
    let anon_sql = "\
SELECT table_name || E'\\t' || privilege_type
FROM information_schema.role_table_grants
WHERE grantee = 'anon'
  AND table_schema = 'public'
  AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES')
ORDER BY table_name, privilege_type;
";
    let anon_raw = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        anon_sql,
        &["-t", "-A"],
        true,
    )?;
    let mut anon_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in anon_raw.lines() {
        if let Some((tbl, priv_type)) = line.split_once('\t') {
            if !tbl.is_empty() && !priv_type.is_empty() {
                anon_map
                    .entry(tbl.to_string())
                    .or_default()
                    .push(priv_type.to_string());
            }
        }
    }
    let overexposed_anon_grants: Vec<AnonGrantWarning> = anon_map
        .into_iter()
        .map(|(table, privileges)| AnonGrantWarning { table, privileges })
        .collect();

    // 3. Foreign keys in `public` lacking a matching leading-column index.
    let fk_sql = "\
SELECT c.relname || E'\\t' || con.conname || E'\\t' ||
       (SELECT string_agg(a.attname, ', ' ORDER BY u.ord)
        FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum)
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE con.contype = 'f'
  AND n.nspname = 'public'
  AND NOT EXISTS (
      SELECT 1 FROM pg_index i
      WHERE i.indrelid = con.conrelid
        AND i.indisvalid
        AND (i.indkey::int2[])[0:array_length(con.conkey, 1) - 1] = con.conkey
  )
ORDER BY c.relname, con.conname;
";
    let fk_raw = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        fk_sql,
        &["-t", "-A"],
        true,
    )?;
    let mut unindexed_foreign_keys = Vec::new();
    for line in fk_raw.lines() {
        let mut parts = line.split('\t');
        if let (Some(table), Some(constraint), Some(columns)) =
            (parts.next(), parts.next(), parts.next())
        {
            if !table.is_empty() {
                unindexed_foreign_keys.push(UnindexedFkHint {
                    table: table.to_string(),
                    constraint: constraint.to_string(),
                    columns: columns.to_string(),
                });
            }
        }
    }

    // 4. Key extensions status (`pgcrypto`, `uuid-ossp`, `vector`, `pg_trgm`).
    let ext_sql = "\
SELECT name || E'\\t' || COALESCE(installed_version, '') || E'\\t' || COALESCE(default_version, '')
FROM pg_available_extensions
WHERE name IN ('pgcrypto', 'uuid-ossp', 'vector', 'pg_trgm')
ORDER BY name;
";
    let ext_raw = run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        ext_sql,
        &["-t", "-A"],
        true,
    )?;
    let mut ext_found: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for line in ext_raw.lines() {
        let mut parts = line.split('\t');
        if let (Some(name), Some(inst), Some(avail)) = (parts.next(), parts.next(), parts.next()) {
            ext_found.insert(
                name.to_string(),
                (
                    (!inst.is_empty()).then(|| inst.to_string()),
                    (!avail.is_empty()).then(|| avail.to_string()),
                ),
            );
        }
    }
    let mut extensions = Vec::new();
    for name in ["pgcrypto", "pg_trgm", "uuid-ossp", "vector"] {
        let (installed_version, available_version) =
            ext_found.get(name).cloned().unwrap_or((None, None));
        let enable_hint = if installed_version.is_some() {
            None
        } else if available_version.is_some() {
            Some(format!(
                "hakokeel supabase sql \"CREATE EXTENSION IF NOT EXISTS \\\"{}\\\" WITH SCHEMA extensions;\"",
                name
            ))
        } else if name == "vector" {
            Some(
                "install postgresql-<ver>-pgvector package, then CREATE EXTENSION vector"
                    .to_string(),
            )
        } else {
            Some(format!("install PostgreSQL contrib package for '{}'", name))
        };
        extensions.push(ExtensionStatus {
            name: name.to_string(),
            installed_version,
            available_version,
            enable_hint,
        });
    }

    Ok(SupabaseDoctorReport {
        rls_disabled_tables,
        overexposed_anon_grants,
        unindexed_foreign_keys,
        extensions,
    })
}

pub fn format_supabase_doctor(r: &SupabaseDoctorReport) -> String {
    let mut out = String::new();
    out.push_str("=== hakokeel supabase doctor ===\n");

    out.push_str("\n--- Security Advisors (public schema) ---\n");
    if r.rls_disabled_tables.is_empty() {
        out.push_str("[OK]   RLS enabled on all public tables (or no public tables yet)\n");
    } else {
        out.push_str(&format!(
            "[WARN] RLS disabled on {} table(s): {}\n",
            r.rls_disabled_tables.len(),
            r.rls_disabled_tables.join(", ")
        ));
        out.push_str("       Fix: ALTER TABLE public.<table> ENABLE ROW LEVEL SECURITY;\n");
    }

    if r.overexposed_anon_grants.is_empty() {
        out.push_str("[OK]   No write privileges granted to 'anon' on public tables\n");
    } else {
        for w in &r.overexposed_anon_grants {
            out.push_str(&format!(
                "[WARN] 'anon' has [{}] on public.{}\n",
                w.privileges.join(", "),
                w.table
            ));
        }
    }

    out.push_str("\n--- Index Hints ---\n");
    if r.unindexed_foreign_keys.is_empty() {
        out.push_str("[OK]   All public foreign keys have a matching index\n");
    } else {
        for fk in &r.unindexed_foreign_keys {
            out.push_str(&format!(
                "[HINT] Unindexed FK {} on public.{} ({})\n",
                fk.constraint, fk.table, fk.columns
            ));
        }
    }

    out.push_str("\n--- Extensions ---\n");
    for ext in &r.extensions {
        if let Some(ref v) = ext.installed_version {
            out.push_str(&format!("[OK]   {:<10} installed (v{})\n", ext.name, v));
        } else if let Some(ref v) = ext.available_version {
            out.push_str(&format!(
                "[INFO] {:<10} available (v{}) -> {}\n",
                ext.name,
                v,
                ext.enable_hint.as_deref().unwrap_or("")
            ));
        } else {
            out.push_str(&format!(
                "[INFO] {:<10} not installed -> {}\n",
                ext.name,
                ext.enable_hint.as_deref().unwrap_or("")
            ));
        }
    }
    out
}

/// Validates SQL before passing it to `psql` from automated/MCP callers.
/// Rejects psql backslash meta-commands (e.g. `\!`, `\copy`, `\i`) which could
/// execute host shell commands or read/write host files.
pub fn validate_mcp_sql(sql: &str, read_only: bool) -> Result<()> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        anyhow::bail!("SQL query is empty");
    }
    if trimmed.len() > 128 * 1024 {
        anyhow::bail!("SQL query exceeds 128 KiB limit");
    }
    for line in trimmed.lines() {
        let l = line.trim_start();
        if l.starts_with('\\') {
            anyhow::bail!("psql meta-commands (starting with '\\') are not allowed");
        }
    }
    if read_only {
        let lower = trimmed.to_ascii_lowercase();
        let forbidden = [
            "read write",
            "default_transaction_read_only",
            "transaction_read_only",
            "set role",
            "reset role",
            "copy ",
        ];
        for pat in forbidden {
            if lower.contains(pat) {
                anyhow::bail!(
                    "disallowed statement '{}' in read-only SQL mode",
                    pat.trim()
                );
            }
        }
    }
    Ok(())
}

pub fn supabase_sql_capture_readonly(paths: &StatePaths, sql: &str) -> Result<String> {
    validate_mcp_sql(sql, true)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);
    let trimmed = sql.trim();
    let wrapped = if trimmed.ends_with(';') {
        format!("{}\n", trimmed)
    } else {
        format!("{}\n;\n", trimmed)
    };
    run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        &wrapped,
        &[],
        true,
    )
}

pub fn supabase_sql_capture_write(paths: &StatePaths, sql: &str) -> Result<String> {
    validate_mcp_sql(sql, false)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);
    let full = build_supabase_sql_payload(sql)?;
    run_psql_capture(
        &pg_bins,
        &layout,
        secrets.pg_port,
        "postgres",
        &full,
        &[],
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_and_verify_backup_checksum() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-bk-test-{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("supabase-20261230T000000Z.sql");
        fs::write(&f, "SELECT 1;\n").unwrap();
        let expected = sha256_hex_bytes(b"SELECT 1;\n");
        fs::write(
            checksum_sidecar_path(&f),
            format!("{}  supabase-20261230T000000Z.sql\n", expected),
        )
        .unwrap();

        assert_eq!(verify_backup_checksum(&f).unwrap(), expected);

        // Tampering with backup must fail verification
        fs::write(&f, "SELECT 2;\n").unwrap();
        assert!(verify_backup_checksum(&f).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prune_old_backups_keeps_newest() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-prune-test-{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        for ts in [
            "20261227T000000Z",
            "20261228T000000Z",
            "20261229T000000Z",
            "20261230T000000Z",
        ] {
            let p = dir.join(format!("supabase-{}.sql", ts));
            fs::write(&p, "-- sql\n").unwrap();
            fs::write(checksum_sidecar_path(&p), "0".repeat(64)).unwrap();
        }

        let pruned = prune_old_backups(&dir, 2);
        assert_eq!(pruned, 2);
        assert!(!dir.join("supabase-20261227T000000Z.sql").exists());
        assert!(!dir.join("supabase-20261228T000000Z.sql").exists());
        assert!(dir.join("supabase-20261229T000000Z.sql").exists());
        assert!(dir.join("supabase-20261230T000000Z.sql").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_discover_migration_files_sorts_lexicographically() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-mig-test-{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("0002_scores.sql"), "SELECT 2;").unwrap();
        fs::write(dir.join("0001_init.sql"), "SELECT 1;").unwrap();
        fs::write(dir.join("README.md"), "ignore").unwrap();

        let list = discover_migration_files(&dir).unwrap();
        let names: Vec<String> = list.into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["0001_init.sql", "0002_scores.sql"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validate_mcp_sql_blocks_shell_escape_and_ro_bypass() {
        assert!(validate_mcp_sql("SELECT 1", true).is_ok());
        assert!(validate_mcp_sql("\\! id", true).is_err());
        assert!(validate_mcp_sql("\\! id", false).is_err());
        assert!(validate_mcp_sql("  \\copy users to '/tmp/x'", false).is_err());
        assert!(validate_mcp_sql("SET TRANSACTION READ WRITE; DROP TABLE x;", true).is_err());
        assert!(validate_mcp_sql("SET default_transaction_read_only = off;", true).is_err());
        assert!(validate_mcp_sql("CREATE TABLE x (id int);", false).is_ok());
    }
}
