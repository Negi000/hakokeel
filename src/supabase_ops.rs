use crate::config::{load_env_file, resolve_symlink_target, StatePaths};
use crate::supabase::{
    build_supabase_sql_payload, find_postgres_bins, load_or_create_secrets_readonly,
    write_secret_file, PgLayout, PostgresBins,
};
use anyhow::{Context, Result};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// CLI / caller target selection for Supabase operational commands.
#[derive(Debug, Clone, Default)]
pub struct DbTargetSelector {
    /// Named connection profile from `~/.hakokeel/supabase/targets.toml`.
    pub target: Option<String>,
    /// Database name within the selected PostgreSQL instance (defaults to `postgres` or profile default).
    pub db: Option<String>,
}

/// Admin-registered PostgreSQL connection profile stored in `~/.hakokeel/supabase/targets.toml` (mode 0600).
/// Secrets (e.g. `PGPASSWORD`) belong in `env_file` and are never accepted via CLI args or printed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupabaseTargetProfile {
    pub host: String,
    #[serde(default = "default_pg_port")]
    pub port: u16,
    #[serde(default = "default_pg_user")]
    pub user: String,
    #[serde(default = "default_pg_database")]
    pub database: String,
    /// Optional maintenance DB used for CREATE/DROP DATABASE during verify-backup (defaults to `postgres`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_db: Option<String>,
    /// Optional mode-0600 env file containing `PGPASSWORD=...`, `PGSSLMODE=...`, etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<String>,
    /// Whether to run `psql`/`pg_dump` via `su -s /bin/sh postgres` (defaults to false for external targets).
    #[serde(default)]
    pub as_postgres_user: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SupabaseTargetsConfig {
    #[serde(default)]
    pub targets: BTreeMap<String, SupabaseTargetProfile>,
}

fn default_pg_port() -> u16 {
    5432
}

fn default_pg_user() -> String {
    "postgres".to_string()
}

fn default_pg_database() -> String {
    "postgres".to_string()
}

pub fn targets_config_path(paths: &StatePaths) -> PathBuf {
    paths.supabase_dir.join("targets.toml")
}

pub fn validate_db_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        anyhow::bail!(
            "invalid database name '{}': must be 1..=63 characters",
            name
        );
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphabetic() || first == '_') {
        anyhow::bail!(
            "invalid database name '{}': must start with an ASCII letter or '_'",
            name
        );
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!(
            "invalid database name '{}': only ASCII letters, digits, '_', and '-' are allowed",
            name
        );
    }
    Ok(())
}

pub fn validate_target_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        anyhow::bail!(
            "invalid target profile name '{}': must be 1..=64 characters",
            name
        );
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!(
            "invalid target profile name '{}': only ASCII letters, digits, '_', and '-' are allowed",
            name
        );
    }
    Ok(())
}

fn validate_pg_token(label: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        anyhow::bail!("{} cannot be empty", label);
    }
    if value.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        anyhow::bail!("{} contains invalid control characters", label);
    }
    Ok(())
}

fn shell_quote_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

/// Resolved PostgreSQL connection parameters for an operational command.
/// Note: `env` is intentionally private and excluded from `Debug`/serialization so secrets are never leaked.
#[derive(Clone)]
pub struct ResolvedDbTarget {
    pub profile_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub maintenance_db: String,
    pub as_postgres_user: bool,
    env: BTreeMap<String, String>,
}

impl std::fmt::Debug for ResolvedDbTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedDbTarget")
            .field("profile_name", &self.profile_name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("database", &self.database)
            .field("maintenance_db", &self.maintenance_db)
            .field("as_postgres_user", &self.as_postgres_user)
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ResolvedDbTarget {
    pub fn is_default_supabase_db(&self) -> bool {
        self.profile_name.is_none() && self.database == "postgres"
    }

    pub fn label(&self) -> String {
        match &self.profile_name {
            Some(p) => format!("target={}/db={}", p, self.database),
            None if self.database == "postgres" => "postgres (default)".to_string(),
            None => format!("db={}", self.database),
        }
    }
}

pub fn load_targets_config(paths: &StatePaths) -> Result<SupabaseTargetsConfig> {
    let p = targets_config_path(paths);
    if !p.exists() {
        return Ok(SupabaseTargetsConfig::default());
    }
    let raw = fs::read_to_string(&p)
        .with_context(|| format!("failed to read Supabase targets config {}", p.display()))?;
    toml::from_str::<SupabaseTargetsConfig>(&raw)
        .with_context(|| format!("failed to parse {}", p.display()))
}

pub fn resolve_db_target(
    paths: &StatePaths,
    selector: &DbTargetSelector,
) -> Result<ResolvedDbTarget> {
    if let Some(ref db) = selector.db {
        validate_db_name(db)?;
    }

    if let Some(ref prof_name) = selector.target {
        validate_target_name(prof_name)?;
        let cfg = load_targets_config(paths)?;
        let prof = cfg.targets.get(prof_name).ok_or_else(|| {
            anyhow::anyhow!(
                "Supabase target profile '{}' not found in {} (refusing to fall back to default DB)",
                prof_name,
                targets_config_path(paths).display()
            )
        })?;
        let db = selector.db.clone().unwrap_or_else(|| prof.database.clone());
        validate_db_name(&db)?;
        let maint_db = prof
            .maintenance_db
            .clone()
            .unwrap_or_else(|| "postgres".to_string());
        validate_db_name(&maint_db)?;
        validate_pg_token("target host", &prof.host)?;
        validate_pg_token("target user", &prof.user)?;
        let env = if let Some(ref ef) = prof.env_file {
            load_env_file(Path::new(ef))
                .with_context(|| format!("failed to load env_file for target '{}'", prof_name))?
        } else {
            BTreeMap::new()
        };
        return Ok(ResolvedDbTarget {
            profile_name: Some(prof_name.clone()),
            host: prof.host.clone(),
            port: prof.port,
            user: prof.user.clone(),
            database: db,
            maintenance_db: maint_db,
            as_postgres_user: prof.as_postgres_user,
            env,
        });
    }

    let secrets = load_or_create_secrets_readonly(paths)?;
    let layout = PgLayout::resolve(paths);
    let db = selector
        .db
        .clone()
        .unwrap_or_else(|| "postgres".to_string());
    validate_db_name(&db)?;

    Ok(ResolvedDbTarget {
        profile_name: None,
        host: layout.sock_dir.to_string_lossy().into_owned(),
        port: secrets.pg_port,
        user: "postgres".to_string(),
        database: db,
        maintenance_db: "postgres".to_string(),
        as_postgres_user: layout.as_postgres_user,
        env: BTreeMap::new(),
    })
}

pub fn backups_dir(paths: &StatePaths) -> PathBuf {
    paths.supabase_dir.join("backups")
}

pub fn backups_dir_for(paths: &StatePaths, target: &ResolvedDbTarget) -> PathBuf {
    let base = backups_dir(paths);
    if target.is_default_supabase_db() {
        base
    } else if let Some(ref prof) = target.profile_name {
        base.join("targets").join(prof).join(&target.database)
    } else {
        base.join("db").join(&target.database)
    }
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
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
    digest_to_hex(&d)
}

fn digest_to_hex(d: &digest::Digest) -> String {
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
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(digest_to_hex(&ctx.finish()))
}

fn utc_compact_stamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let nanos = dur.subsec_nanos();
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
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z_{:09}",
        y, m, d, hour, min, sec, nanos
    )
}

/// Atomically publishes a temporary backup file into `dir` under an auto-generated
/// name without ever overwriting an existing backup file (even within the same second
/// or nanosecond). Uses `_` (0x5F > '.' 0x2E) so lexicographical order strictly
/// matches chronological creation order.
fn commit_auto_named_backup(tmp: &Path, dir: &Path, prefix: &str, stamp: &str) -> Result<PathBuf> {
    for seq in 0u32..1000 {
        let name = if seq == 0 {
            format!("{}-{}.sql", prefix, stamp)
        } else {
            format!("{}-{}_{:03}.sql", prefix, stamp, seq)
        };
        let candidate = dir.join(name);
        match fs::hard_link(tmp, &candidate) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!(
        "failed to allocate unique auto-named backup file in {} for stamp {}",
        dir.display(),
        stamp
    )
}

const BACKUP_SCOPE_HEADER: &str = "# hakokeel-backup-scope: owners=excluded privileges=excluded";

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

/// Reads optional non-secret backup scope metadata from the `.sha256` sidecar.
/// Returns `("unknown", "unknown")` for arbitrary SQL files without a hakokeel scope marker.
pub fn read_sidecar_backup_scope(file: &Path) -> (String, String) {
    let sidecar = checksum_sidecar_path(file);
    let Ok(raw) = fs::read_to_string(sidecar) else {
        return ("unknown".to_string(), "unknown".to_string());
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# hakokeel-backup-scope:") {
            let mut owners = "unknown";
            let mut privileges = "unknown";
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("owners=") {
                    if matches!(v, "excluded" | "included") {
                        owners = v;
                    }
                } else if let Some(v) = tok.strip_prefix("privileges=") {
                    if matches!(v, "excluded" | "included") {
                        privileges = v;
                    }
                }
            }
            return (owners.to_string(), privileges.to_string());
        }
    }
    ("unknown".to_string(), "unknown".to_string())
}

fn format_backup_scope_note(kind: &str, owners: &str, privileges: &str) -> String {
    match kind {
        "backup" => "owners (--no-owner) and privileges (--no-privileges) are excluded; verify/re-apply object owners and GRANT/REVOKE after restore".to_string(),
        "verify" => {
            if owners == "excluded" && privileges == "excluded" {
                "restore test checks SQL replay and table count only; owners and privileges are excluded from this backup — verify object owners and app-role GRANT/REVOKE separately after restore".to_string()
            } else {
                "restore test checks SQL replay and table count only; owners/privileges scope is unknown (unverified) for this SQL file — verify object owners and app-role GRANT/REVOKE separately after restore".to_string()
            }
        }
        _ => {
            if owners == "excluded" && privileges == "excluded" {
                "owners and privileges were excluded from this backup; verify/re-apply object owners and GRANT/REVOKE for app roles".to_string()
            } else {
                "owners/privileges scope is unknown (unverified) for this SQL file; verify object owners and GRANT/REVOKE for app roles".to_string()
            }
        }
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
    pub target: String,
    pub database: String,
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub pruned: usize,
    pub owners_scope: String,
    pub privileges_scope: String,
    pub scope_note: String,
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        let rem = limit.saturating_sub(out.len());
        if rem > 0 {
            out.extend_from_slice(&buf[..n.min(rem)]);
        }
    }
    out
}

/// Streams `pg_dump` stdout directly into `tmp_path` (mode 0600) while computing SHA-256
/// incrementally in constant memory (~64 KiB buffer). Removes `tmp_path` on any failure.
fn run_pg_dump_streaming(
    pg_dump: &Path,
    target: &ResolvedDbTarget,
    tmp_path: &Path,
) -> Result<(String, u64)> {
    let mut cmd = if target.as_postgres_user {
        let mut c = Command::new("su");
        let shell_cmd = format!(
            "exec {} --clean --if-exists --no-owner --no-privileges -h {} -p {} -U {} -d {}",
            shell_quote_single(&pg_dump.to_string_lossy()),
            shell_quote_single(&target.host),
            target.port,
            shell_quote_single(&target.user),
            shell_quote_single(&target.database),
        );
        c.args(["-s", "/bin/sh", "postgres", "-c", &shell_cmd]);
        c
    } else {
        let mut c = Command::new(pg_dump);
        c.envs(&target.env);
        c.args([
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            "-h",
            &target.host,
            "-p",
            &target.port.to_string(),
            "-U",
            &target.user,
            "-d",
            &target.database,
        ]);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed to execute pg_dump")?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("failed to capture pg_dump stdout"))?;
    let stderr_pipe = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, MAX_STDERR_BYTES))
            .unwrap_or_default()
    });

    let stream_res = (|| -> Result<(String, u64)> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(tmp_path)
            .with_context(|| format!("failed to open temp backup {}", tmp_path.display()))?;
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, file);
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        let mut total_bytes = 0u64;
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
            total_bytes += n as u64;
        }
        writer.flush()?;
        Ok((digest_to_hex(&ctx.finish()), total_bytes))
    })();

    let status = child.wait().context("failed to wait for pg_dump")?;
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        let _ = fs::remove_file(tmp_path);
        let err = String::from_utf8_lossy(&stderr_bytes);
        anyhow::bail!(
            "pg_dump failed for {} ({}): {}",
            target.label(),
            status,
            err.trim()
        );
    }

    match stream_res {
        Ok((sha, bytes)) => {
            let _ = fs::set_permissions(tmp_path, fs::Permissions::from_mode(0o600));
            Ok((sha, bytes))
        }
        Err(e) => {
            let _ = fs::remove_file(tmp_path);
            Err(e)
        }
    }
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
                .map(|n| !n.starts_with('.') && n.ends_with(".sql"))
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
    let target = resolve_db_target(paths, &DbTargetSelector::default())?;
    supabase_backup_for(paths, &target, out_path, keep)
}

pub fn supabase_backup_for(
    paths: &StatePaths,
    target: &ResolvedDbTarget,
    out_path: Option<PathBuf>,
    keep: usize,
) -> Result<BackupResult> {
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let pg_dump = find_pg_dump(&pg_bins)?;

    let default_dir = backups_dir_for(paths, target);
    ensure_dir_0700(&default_dir)?;
    let used_default_dir = out_path.is_none();
    let prefix = if target.is_default_supabase_db() {
        "supabase".to_string()
    } else {
        format!("supabase-{}", target.database)
    };
    let stamp = utc_compact_stamp();

    let (staging_parent, tmp_hint_name) = match &out_path {
        Some(custom) => {
            let resolved = resolve_symlink_target(custom);
            if let Some(parent) = resolved.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let parent = resolved
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let fname = resolved
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("backup.sql")
                .to_string();
            (parent, fname)
        }
        None => (default_dir.clone(), format!("{}-{}.sql", prefix, stamp)),
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = staging_parent.join(format!(
        ".{}.tmp.{}.{}",
        tmp_hint_name,
        std::process::id(),
        nanos % 1_000_000
    ));

    let (sha, bytes) = run_pg_dump_streaming(&pg_dump, target, &tmp)?;

    let (display_dest, committed_file) = match out_path {
        Some(custom) => {
            let resolved = resolve_symlink_target(&custom);
            if let Err(e) = fs::rename(&tmp, &resolved) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            (custom, resolved)
        }
        None => match commit_auto_named_backup(&tmp, &default_dir, &prefix, &stamp) {
            Ok(final_path) => (final_path.clone(), final_path),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        },
    };

    let final_name = committed_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.sql");
    let sidecar = checksum_sidecar_path(&committed_file);
    write_secret_file(
        &sidecar,
        &format!("{}  {}\n{}\n", sha, final_name, BACKUP_SCOPE_HEADER),
    )?;

    let pruned = if used_default_dir {
        prune_old_backups(&default_dir, keep)
    } else {
        0
    };

    let owners_scope = "excluded".to_string();
    let privileges_scope = "excluded".to_string();
    let scope_note = format_backup_scope_note("backup", &owners_scope, &privileges_scope);

    Ok(BackupResult {
        target: target.label(),
        database: target.database.clone(),
        path: display_dest.to_string_lossy().into_owned(),
        sha256: sha,
        bytes,
        pruned,
        owners_scope,
        privileges_scope,
        scope_note,
    })
}

pub fn list_backups(paths: &StatePaths) -> Vec<BackupEntry> {
    list_backups_in_dir(&backups_dir(paths))
}

pub fn list_backups_for(paths: &StatePaths, target: &ResolvedDbTarget) -> Vec<BackupEntry> {
    list_backups_in_dir(&backups_dir_for(paths, target))
}

fn list_backups_in_dir(dir: &Path) -> Vec<BackupEntry> {
    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return entries;
    };
    for item in rd.flatten() {
        let p = item.path();
        if !p.is_file() {
            continue;
        }
        let is_sql = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| !n.starts_with('.') && n.ends_with(".sql"))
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

fn build_psql_command(
    pg_bins: &PostgresBins,
    target: &ResolvedDbTarget,
    database_override: Option<&str>,
    extra_args: &[&str],
    read_only: bool,
) -> Result<Command> {
    let database = database_override.unwrap_or(&target.database);
    validate_db_name(database)?;

    let cmd = if target.as_postgres_user {
        let mut c = Command::new("su");
        let mut parts = vec![
            shell_quote_single(&pg_bins.psql.to_string_lossy()),
            "-v".to_string(),
            "ON_ERROR_STOP=1".to_string(),
            "-h".to_string(),
            shell_quote_single(&target.host),
            "-p".to_string(),
            target.port.to_string(),
            "-U".to_string(),
            shell_quote_single(&target.user),
            "-d".to_string(),
            shell_quote_single(database),
        ];
        for arg in extra_args {
            parts.push(shell_quote_single(arg));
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
        c.envs(&target.env);
        if read_only {
            c.env("PGOPTIONS", "-c default_transaction_read_only=on");
        }
        c.args([
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            &target.host,
            "-p",
            &target.port.to_string(),
            "-U",
            &target.user,
            "-d",
            database,
        ]);
        for arg in extra_args {
            c.arg(arg);
        }
        c
    };
    Ok(cmd)
}

fn run_psql_capture(
    pg_bins: &PostgresBins,
    target: &ResolvedDbTarget,
    database_override: Option<&str>,
    sql: &str,
    extra_args: &[&str],
    read_only: bool,
) -> Result<String> {
    let mut cmd = build_psql_command(pg_bins, target, database_override, extra_args, read_only)?;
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

/// Streams a SQL file directly into `psql` via an inherited file descriptor (`Stdio::from(file)`),
/// avoiding loading the entire dump into CLI memory while keeping `0600` file permissions intact.
fn run_psql_from_file(
    pg_bins: &PostgresBins,
    target: &ResolvedDbTarget,
    database_override: Option<&str>,
    file: &Path,
) -> Result<()> {
    let f =
        File::open(file).with_context(|| format!("failed to open SQL file {}", file.display()))?;
    let mut cmd = build_psql_command(pg_bins, target, database_override, &[], false)?;
    cmd.stdin(Stdio::from(f))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed to spawn psql")?;
    let stderr_pipe = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_bounded(r, MAX_STDERR_BYTES))
            .unwrap_or_default()
    });
    let status = child.wait().context("failed to wait for psql")?;
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        anyhow::bail!("psql failed ({}): {}", status, stderr.trim());
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub target: String,
    pub database: String,
    pub path: String,
    pub sha256: String,
    pub reloaded_postgrest: bool,
    pub owners_scope: String,
    pub privileges_scope: String,
    pub scope_note: String,
}

pub fn supabase_restore(
    _paths: &StatePaths,
    target: &ResolvedDbTarget,
    file: &Path,
    yes: bool,
) -> Result<RestoreResult> {
    if !yes {
        anyhow::bail!(
            "refusing to overwrite database '{}' ({}) without --yes. Verify first with: hakokeel supabase verify-backup {}",
            target.database,
            target.label(),
            file.display()
        );
    }
    // Verify checksum in streaming chunks BEFORE touching PostgreSQL.
    let sha = verify_backup_checksum(file)?;
    let (owners_scope, privileges_scope) = read_sidecar_backup_scope(file);
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;

    // Stream backup file directly into psql (constant CLI memory).
    run_psql_from_file(&pg_bins, target, None, file)?;

    // Only reload PostgREST schema when restoring into the default Supabase database.
    let reloaded_postgrest = if target.is_default_supabase_db() {
        let _ = run_psql_capture(
            &pg_bins,
            target,
            None,
            "NOTIFY pgrst, 'reload schema';\n",
            &[],
            false,
        );
        true
    } else {
        false
    };

    let scope_note = format_backup_scope_note("restore", &owners_scope, &privileges_scope);
    Ok(RestoreResult {
        target: target.label(),
        database: target.database.clone(),
        path: file.to_string_lossy().into_owned(),
        sha256: sha,
        reloaded_postgrest,
        owners_scope,
        privileges_scope,
        scope_note,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyBackupResult {
    pub target: String,
    pub path: String,
    pub sha256: String,
    pub restored_tables: usize,
    pub temp_database: String,
    pub owners_scope: String,
    pub privileges_scope: String,
    pub scope_note: String,
}

pub fn supabase_verify_backup(
    paths: &StatePaths,
    target: &ResolvedDbTarget,
    file: &Path,
) -> Result<VerifyBackupResult> {
    let _ = paths;
    // Verify checksum in streaming chunks BEFORE touching PostgreSQL.
    let sha = verify_backup_checksum(file)?;
    let (owners_scope, privileges_scope) = read_sidecar_backup_scope(file);
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;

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
        target,
        Some(&target.maintenance_db),
        &format!("CREATE DATABASE {};\n", tmp_db),
        &[],
        false,
    )?;

    let verify_res = (|| -> Result<usize> {
        run_psql_from_file(&pg_bins, target, Some(&tmp_db), file)?;
        let count_out = run_psql_capture(
            &pg_bins,
            target,
            Some(&tmp_db),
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
        target,
        Some(&target.maintenance_db),
        &format!("DROP DATABASE IF EXISTS {} WITH (FORCE);\n", tmp_db),
        &[],
        false,
    );

    let restored_tables = verify_res?;
    let scope_note = format_backup_scope_note("verify", &owners_scope, &privileges_scope);
    Ok(VerifyBackupResult {
        target: target.label(),
        path: file.to_string_lossy().into_owned(),
        sha256: sha,
        restored_tables,
        temp_database: tmp_db,
        owners_scope,
        privileges_scope,
        scope_note,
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
    pub target: String,
    pub database: String,
    pub dir: String,
    pub initialized: bool,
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
    target: &ResolvedDbTarget,
    dir: &Path,
    status_only: bool,
) -> Result<MigrationRunResult> {
    let _ = paths;
    let files = discover_migration_files(dir)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;

    let initialized: bool;
    let mut applied_map: BTreeMap<String, (String, String)> = BTreeMap::new();

    if status_only {
        // Strictly read-only inspection: never execute DDL on --status.
        // Connection/permission errors propagate directly instead of being treated as uninitialized.
        let exists_raw = run_psql_capture(
            &pg_bins,
            target,
            None,
            "SELECT to_regclass('hakokeel.schema_migrations') IS NOT NULL;\n",
            &["-t", "-A"],
            true,
        )?;
        initialized = exists_raw.trim() == "t";
        if initialized {
            let existing_raw = run_psql_capture(
                &pg_bins,
                target,
                None,
                "SELECT version || E'\\t' || sha256 || E'\\t' || to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM hakokeel.schema_migrations ORDER BY version;\n",
                &["-t", "-A"],
                true,
            )?;
            for line in existing_raw.lines() {
                let mut parts = line.split('\t');
                if let (Some(ver), Some(hash), Some(ts)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if !ver.is_empty() {
                        applied_map.insert(ver.to_string(), (hash.to_string(), ts.to_string()));
                    }
                }
            }
        }
    } else {
        // Apply mode: initialize tracking schema & table, then read existing history.
        let init_sql = "\
CREATE SCHEMA IF NOT EXISTS hakokeel;
CREATE TABLE IF NOT EXISTS hakokeel.schema_migrations (
    version TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
";
        run_psql_capture(&pg_bins, target, None, init_sql, &[], false)?;
        initialized = true;

        let existing_raw = run_psql_capture(
            &pg_bins,
            target,
            None,
            "SELECT version || E'\\t' || sha256 || E'\\t' || to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM hakokeel.schema_migrations ORDER BY version;\n",
            &["-t", "-A"],
            true,
        )?;
        for line in existing_raw.lines() {
            let mut parts = line.split('\t');
            if let (Some(ver), Some(hash), Some(ts)) = (parts.next(), parts.next(), parts.next()) {
                if !ver.is_empty() {
                    applied_map.insert(ver.to_string(), (hash.to_string(), ts.to_string()));
                }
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

        run_psql_capture(&pg_bins, target, None, &exec_sql, &[], false)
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

    if !applied_now.is_empty() && target.is_default_supabase_db() {
        let _ = run_psql_capture(
            &pg_bins,
            target,
            None,
            "NOTIFY pgrst, 'reload schema';\n",
            &[],
            false,
        );
    }

    Ok(MigrationRunResult {
        target: target.label(),
        database: target.database.clone(),
        dir: dir.to_string_lossy().into_owned(),
        initialized,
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
    pub target: String,
    pub database: String,
    pub rls_disabled_tables: Vec<String>,
    pub overexposed_anon_grants: Vec<AnonGrantWarning>,
    pub unindexed_foreign_keys: Vec<UnindexedFkHint>,
    pub extensions: Vec<ExtensionStatus>,
}

pub fn supabase_doctor(paths: &StatePaths) -> Result<SupabaseDoctorReport> {
    let target = resolve_db_target(paths, &DbTargetSelector::default())?;
    supabase_doctor_for(&target)
}

pub fn supabase_doctor_for(target: &ResolvedDbTarget) -> Result<SupabaseDoctorReport> {
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;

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
    let rls_raw = run_psql_capture(&pg_bins, target, None, rls_sql, &["-t", "-A"], true)?;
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
    let anon_raw = run_psql_capture(&pg_bins, target, None, anon_sql, &["-t", "-A"], true)?;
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
    let fk_raw = run_psql_capture(&pg_bins, target, None, fk_sql, &["-t", "-A"], true)?;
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
    let ext_raw = run_psql_capture(&pg_bins, target, None, ext_sql, &["-t", "-A"], true)?;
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
        target: target.label(),
        database: target.database.clone(),
        rls_disabled_tables,
        overexposed_anon_grants,
        unindexed_foreign_keys,
        extensions,
    })
}

pub fn format_supabase_doctor(r: &SupabaseDoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== hakokeel supabase doctor ({}) ===\n",
        r.target
    ));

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

pub fn supabase_sql_exec_for(
    target: &ResolvedDbTarget,
    query: Option<String>,
    file: Option<PathBuf>,
) -> Result<String> {
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let sql = match (query, file) {
        (Some(q), None) => q,
        (None, Some(f)) => fs::read_to_string(&f)
            .with_context(|| format!("failed to read SQL file {}", f.display()))?,
        (Some(_), Some(_)) => anyhow::bail!("specify either inline SQL or --file, not both"),
        (None, None) => anyhow::bail!("provide an inline SQL query or --file <path>"),
    };
    let payload = if target.is_default_supabase_db() {
        build_supabase_sql_payload(&sql)?
    } else {
        let trimmed = sql.trim();
        if trimmed.is_empty() {
            anyhow::bail!("SQL query is empty");
        }
        if trimmed.ends_with(';') {
            format!("{}\n", trimmed)
        } else {
            format!("{}\n;\n", trimmed)
        }
    };
    run_psql_capture(&pg_bins, target, None, &payload, &[], false)
}

pub fn supabase_sql_capture_readonly(paths: &StatePaths, sql: &str) -> Result<String> {
    validate_mcp_sql(sql, true)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let target = resolve_db_target(paths, &DbTargetSelector::default())?;
    let trimmed = sql.trim();
    let wrapped = if trimmed.ends_with(';') {
        format!("{}\n", trimmed)
    } else {
        format!("{}\n;\n", trimmed)
    };
    run_psql_capture(&pg_bins, &target, None, &wrapped, &[], true)
}

pub fn supabase_sql_capture_write(paths: &StatePaths, sql: &str) -> Result<String> {
    validate_mcp_sql(sql, false)?;
    let (_v, pg_bins) = find_postgres_bins().context("PostgreSQL binaries not found")?;
    let target = resolve_db_target(paths, &DbTargetSelector::default())?;
    let full = build_supabase_sql_payload(sql)?;
    run_psql_capture(&pg_bins, &target, None, &full, &[], false)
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
    fn test_prune_old_backups_keeps_newest_and_ignores_temp_files() {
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
        // Hidden temp files must not be counted or listed as valid backups.
        fs::write(dir.join(".supabase-20261231T000000Z.sql.tmp"), "-- partial").unwrap();

        let pruned = prune_old_backups(&dir, 2);
        assert_eq!(pruned, 2);
        assert!(!dir.join("supabase-20261227T000000Z.sql").exists());
        assert!(!dir.join("supabase-20261228T000000Z.sql").exists());
        assert!(dir.join("supabase-20261229T000000Z.sql").exists());
        assert!(dir.join("supabase-20261230T000000Z.sql").exists());

        let listed = list_backups_in_dir(&dir);
        assert_eq!(listed.len(), 2);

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

    #[test]
    fn test_validate_db_name_and_target_isolation() {
        assert!(validate_db_name("postgres").is_ok());
        assert!(validate_db_name("mugen_rehearsal_a").is_ok());
        assert!(validate_db_name("mugen-b").is_ok());
        assert!(validate_db_name("").is_err());
        assert!(validate_db_name("1starts_with_digit").is_err());
        assert!(validate_db_name("bad;drop").is_err());
        assert!(validate_db_name("../escape").is_err());

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = PathBuf::from(format!("/tmp/hakokeel-target-test-{}", nanos));
        let paths = StatePaths::from_home(root.clone());
        fs::create_dir_all(&paths.supabase_dir).unwrap();

        let env_file = root.join("mugen.env");
        fs::write(&env_file, "PGPASSWORD=super_secret_pw_do_not_leak\n").unwrap();
        let targets_toml = format!(
            "[targets.mugen-lab]\nhost = \"127.0.0.1\"\nport = 15433\nuser = \"mugen\"\ndatabase = \"mugen_db\"\nenv_file = \"{}\"\n",
            env_file.display()
        );
        fs::write(targets_config_path(&paths), targets_toml).unwrap();

        // Unknown target must fail rather than falling back to default postgres.
        let missing = resolve_db_target(
            &paths,
            &DbTargetSelector {
                target: Some("does-not-exist".to_string()),
                db: None,
            },
        );
        assert!(missing.is_err());

        // Named target loads env_file without exposing secret in Debug or label.
        let resolved = resolve_db_target(
            &paths,
            &DbTargetSelector {
                target: Some("mugen-lab".to_string()),
                db: None,
            },
        )
        .unwrap();
        assert_eq!(resolved.database, "mugen_db");
        assert!(!resolved.is_default_supabase_db());
        let dbg_str = format!("{:?}", resolved);
        assert!(!dbg_str.contains("super_secret_pw_do_not_leak"));
        assert!(!resolved.label().contains("super_secret_pw_do_not_leak"));

        // Backup directories are isolated per target/DB.
        let default_target = ResolvedDbTarget {
            profile_name: None,
            host: "/tmp".to_string(),
            port: 15432,
            user: "postgres".to_string(),
            database: "postgres".to_string(),
            maintenance_db: "postgres".to_string(),
            as_postgres_user: false,
            env: BTreeMap::new(),
        };
        let db_a = ResolvedDbTarget {
            database: "rehearsal_a".to_string(),
            ..default_target.clone()
        };
        assert_eq!(
            backups_dir_for(&paths, &default_target),
            backups_dir(&paths)
        );
        assert_eq!(
            backups_dir_for(&paths, &db_a),
            backups_dir(&paths).join("db").join("rehearsal_a")
        );
        assert_eq!(
            backups_dir_for(&paths, &resolved),
            backups_dir(&paths)
                .join("targets")
                .join("mugen-lab")
                .join("mugen_db")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_commit_auto_named_backup_never_overwrites_same_timestamp() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-same-ts-test-{}", nanos));
        fs::create_dir_all(&dir).unwrap();

        let stamp = "20270101T065500Z-123456789";
        let mut paths = Vec::new();
        for (idx, body) in ["row1\n", "row1\nrow2\n", "row1\nrow2\nrow3\n"]
            .iter()
            .enumerate()
        {
            let tmp = dir.join(format!(".tmp-{}.sql", idx));
            fs::write(&tmp, body).unwrap();
            let committed = commit_auto_named_backup(&tmp, &dir, "supabase-qa", stamp).unwrap();
            assert!(!tmp.exists());
            let sha = sha256_hex_bytes(body.as_bytes());
            let fname = committed.file_name().unwrap().to_str().unwrap();
            fs::write(
                checksum_sidecar_path(&committed),
                format!("{}  {}\n", sha, fname),
            )
            .unwrap();
            paths.push(committed);
        }

        // All 3 commits must have distinct paths, distinct intact contents, and valid checksums.
        assert_ne!(paths[0], paths[1]);
        assert_ne!(paths[1], paths[2]);
        assert_eq!(fs::read_to_string(&paths[0]).unwrap(), "row1\n");
        assert_eq!(fs::read_to_string(&paths[1]).unwrap(), "row1\nrow2\n");
        assert_eq!(fs::read_to_string(&paths[2]).unwrap(), "row1\nrow2\nrow3\n");
        for p in &paths {
            assert!(verify_backup_checksum(p).is_ok());
        }

        // Listing is reverse chronological (newest first) and pruning keeps the 2 newest.
        let listed = list_backups_in_dir(&dir);
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].path, paths[2].to_string_lossy());
        assert_eq!(listed[2].path, paths[0].to_string_lossy());

        let pruned = prune_old_backups(&dir, 2);
        assert_eq!(pruned, 1);
        assert!(!paths[0].exists());
        assert!(paths[1].exists());
        assert!(paths[2].exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sidecar_backup_scope_excluded_vs_unknown_and_sha256_compat() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-scope-test-{}", nanos));
        fs::create_dir_all(&dir).unwrap();

        // 1. hakokeel-generated backup with scope comment line in .sha256 sidecar.
        let hk_file = dir.join("supabase-20270101T130000Z_000000001.sql");
        fs::write(&hk_file, "SELECT 1;\n").unwrap();
        let sha = sha256_hex_bytes(b"SELECT 1;\n");
        fs::write(
            checksum_sidecar_path(&hk_file),
            format!(
                "{}  supabase-20270101T130000Z_000000001.sql\n{}\n",
                sha, BACKUP_SCOPE_HEADER
            ),
        )
        .unwrap();
        assert_eq!(verify_backup_checksum(&hk_file).unwrap(), sha);
        assert_eq!(
            read_sidecar_backup_scope(&hk_file),
            ("excluded".to_string(), "excluded".to_string())
        );

        // 2. Arbitrary SQL file with plain 1-line sidecar -> scope is unknown (unverified).
        let plain_file = dir.join("external.sql");
        fs::write(&plain_file, "SELECT 2;\n").unwrap();
        let sha2 = sha256_hex_bytes(b"SELECT 2;\n");
        fs::write(
            checksum_sidecar_path(&plain_file),
            format!("{}  external.sql\n", sha2),
        )
        .unwrap();
        assert_eq!(verify_backup_checksum(&plain_file).unwrap(), sha2);
        assert_eq!(
            read_sidecar_backup_scope(&plain_file),
            ("unknown".to_string(), "unknown".to_string())
        );

        // 3. Arbitrary SQL file with no sidecar -> scope is unknown (unverified).
        let no_sidecar = dir.join("raw.sql");
        fs::write(&no_sidecar, "SELECT 3;\n").unwrap();
        assert_eq!(
            read_sidecar_backup_scope(&no_sidecar),
            ("unknown".to_string(), "unknown".to_string())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
