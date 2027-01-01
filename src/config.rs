use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct StatePaths {
    pub home: PathBuf,
    pub config: PathBuf,
    pub sock: PathBuf,
    pub daemon_pid: PathBuf,
    pub daemon_log: PathBuf,
    pub logs_dir: PathBuf,
    pub bins_dir: PathBuf,
    pub certs_dir: PathBuf,
    pub supabase_dir: PathBuf,
}

impl StatePaths {
    pub fn resolve() -> Self {
        let home = std::env::var_os("HAKOKEEL_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_user_home_dir().map(|h| h.join(".hakokeel")))
            .unwrap_or_else(|| {
                let uid = unsafe { libc::geteuid() };
                let fallback = PathBuf::from(format!("/tmp/.hakokeel-{}", uid));
                eprintln!(
                    "warning: could not determine home directory; falling back to {}",
                    fallback.display()
                );
                fallback
            });
        Self::from_home(home)
    }

    pub fn from_home(home: PathBuf) -> Self {
        let config = home.join("hakokeel.toml");
        let sock = home.join("hakokeel.sock");
        let daemon_pid = home.join("daemon.pid");
        let daemon_log = home.join("daemon.log");
        let logs_dir = home.join("logs");
        let bins_dir = home.join("bin");
        let certs_dir = home.join("certs");
        let supabase_dir = home.join("supabase");
        Self {
            home,
            config,
            sock,
            daemon_pid,
            daemon_log,
            logs_dir,
            bins_dir,
            certs_dir,
            supabase_dir,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.home);
            let _ = fs::set_permissions(&self.home, fs::Permissions::from_mode(0o700));
        }
        fs::create_dir_all(&self.logs_dir)
            .with_context(|| format!("failed to create state dir {}", self.logs_dir.display()))?;
        fs::create_dir_all(&self.bins_dir)
            .with_context(|| format!("failed to create bin dir {}", self.bins_dir.display()))?;
        fs::create_dir_all(&self.certs_dir)
            .with_context(|| format!("failed to create certs dir {}", self.certs_dir.display()))?;
        fs::create_dir_all(&self.supabase_dir).with_context(|| {
            format!(
                "failed to create supabase dir {}",
                self.supabase_dir.display()
            )
        })?;
        Ok(())
    }

    pub fn service_log(&self, name: &str) -> PathBuf {
        self.logs_dir.join(format!("{}.log", name))
    }

    pub fn service_log_rotated(&self, name: &str) -> PathBuf {
        self.logs_dir.join(format!("{}.log.1", name))
    }
}

pub fn parse_passwd_home_for_uid(contents: &str, uid: u32) -> Option<PathBuf> {
    let uid_str = uid.to_string();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(':').collect();
        if fields.len() >= 6 && fields[2] == uid_str && !fields[5].is_empty() {
            return Some(PathBuf::from(fields[5]));
        }
    }
    None
}

pub fn parse_passwd_username_for_uid(contents: &str, uid: u32) -> Option<String> {
    let uid_str = uid.to_string();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(':').collect();
        if fields.len() >= 3 && fields[2] == uid_str && !fields[0].is_empty() {
            return Some(fields[0].to_string());
        }
    }
    None
}

fn getpwuid_lookup(uid: u32) -> Option<(Option<String>, Option<PathBuf>)> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let mut buf_len = 1024usize;
    loop {
        let mut buf = vec![0u8; buf_len];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 65_536 {
            buf_len = buf_len.saturating_mul(2).min(65_536);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let name = if pwd.pw_name.is_null() {
            None
        } else {
            let bytes = unsafe { CStr::from_ptr(pwd.pw_name).to_bytes() };
            if bytes.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
        };
        let home = if pwd.pw_dir.is_null() {
            None
        } else {
            let bytes = unsafe { CStr::from_ptr(pwd.pw_dir).to_bytes() };
            if bytes.is_empty() {
                None
            } else {
                Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
            }
        };
        return Some((name, home));
    }
}

pub fn resolve_user_home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(h));
    }
    let uid = unsafe { libc::geteuid() };
    if let Some((_, Some(dir))) = getpwuid_lookup(uid) {
        return Some(dir);
    }
    fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|s| parse_passwd_home_for_uid(&s, uid))
}

pub fn resolve_username_for_uid(uid: u32) -> Option<String> {
    if let Some((Some(name), _)) = getpwuid_lookup(uid) {
        return Some(name);
    }
    fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|s| parse_passwd_username_for_uid(&s, uid))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Config {
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,
}

fn default_proxy_listen() -> String {
    "127.0.0.1:18080".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_proxy_listen")]
    pub listen: String,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supabase_api_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supabase_api_keys_file: Option<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_proxy_listen(),
            routes: BTreeMap::new(),
            supabase_api_keys: Vec::new(),
            supabase_api_keys_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_dir: Option<String>,
    #[serde(default = "default_true")]
    pub strip_prefix: bool,
    #[serde(default)]
    pub cors: bool,
    #[serde(default)]
    pub supabase_apikey_auth: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
    Never,
}

fn default_restart_delay_ms() -> u64 {
    2000
}

fn default_max_restart_delay_ms() -> u64 {
    30_000
}

fn default_max_restarts() -> u32 {
    10
}

fn default_stable_window_secs() -> u64 {
    60
}

fn default_health_check_interval_secs() -> u64 {
    10
}

fn default_health_check_retries() -> u32 {
    3
}

fn default_health_start_grace_secs() -> u64 {
    30
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default, ValueEnum)]
#[serde(rename_all = "UPPERCASE")]
pub enum StopSignal {
    #[default]
    #[serde(alias = "term", alias = "sigterm", alias = "SIGTERM")]
    Sigterm,
    #[serde(alias = "int", alias = "sigint", alias = "SIGINT")]
    Sigint,
    #[serde(alias = "quit", alias = "sigquit", alias = "SIGQUIT")]
    Sigquit,
}

impl StopSignal {
    pub fn as_libc_signal(self) -> i32 {
        match self {
            StopSignal::Sigterm => libc::SIGTERM,
            StopSignal::Sigint => libc::SIGINT,
            StopSignal::Sigquit => libc::SIGQUIT,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            StopSignal::Sigterm => "SIGTERM",
            StopSignal::Sigint => "SIGINT",
            StopSignal::Sigquit => "SIGQUIT",
        }
    }
}

fn is_default_stop_signal(sig: &StopSignal) -> bool {
    *sig == StopSignal::Sigterm
}

fn default_stop_timeout_secs() -> u64 {
    10
}

fn is_default_stop_timeout_secs(secs: &u64) -> bool {
    *secs == default_stop_timeout_secs()
}

/// Returns only field names that differ between two service definitions (never secret values).
pub fn diff_service_config_fields(old: &ServiceConfig, new: &ServiceConfig) -> Vec<String> {
    let mut changed = Vec::new();
    if old.command != new.command {
        changed.push("command".to_string());
    }
    if old.cwd != new.cwd {
        changed.push("cwd".to_string());
    }
    if old.env != new.env {
        let mut keys = std::collections::BTreeSet::new();
        for (k, v) in &old.env {
            if new.env.get(k) != Some(v) {
                keys.insert(k.as_str());
            }
        }
        for (k, v) in &new.env {
            if old.env.get(k) != Some(v) {
                keys.insert(k.as_str());
            }
        }
        let key_list: Vec<&str> = keys.into_iter().collect();
        changed.push(format!("env[{}]", key_list.join(",")));
    }
    if old.env_file != new.env_file {
        changed.push("env_file".to_string());
    }
    if old.depends_on != new.depends_on {
        changed.push("depends_on".to_string());
    }
    if old.restart != new.restart {
        changed.push("restart".to_string());
    }
    if old.restart_delay_ms != new.restart_delay_ms {
        changed.push("restart_delay_ms".to_string());
    }
    if old.max_restart_delay_ms != new.max_restart_delay_ms {
        changed.push("max_restart_delay_ms".to_string());
    }
    if old.max_restarts != new.max_restarts {
        changed.push("max_restarts".to_string());
    }
    if old.stable_window_secs != new.stable_window_secs {
        changed.push("stable_window_secs".to_string());
    }
    if old.autostart != new.autostart {
        changed.push("autostart".to_string());
    }
    if old.health_port != new.health_port {
        changed.push("health_port".to_string());
    }
    if old.health_check_interval_secs != new.health_check_interval_secs {
        changed.push("health_check_interval_secs".to_string());
    }
    if old.health_check_retries != new.health_check_retries {
        changed.push("health_check_retries".to_string());
    }
    if old.health_start_grace_secs != new.health_start_grace_secs {
        changed.push("health_start_grace_secs".to_string());
    }
    if old.stop_signal != new.stop_signal {
        changed.push("stop_signal".to_string());
    }
    if old.stop_timeout_secs != new.stop_timeout_secs {
        changed.push("stop_timeout_secs".to_string());
    }
    changed
}

/// Summary of how saving `hakokeel.toml` affected other (non-target) services,
/// distinguishing serialized default-key normalization from semantic changes (never prints values).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OtherServicesSaveDiff {
    pub other_service_count: usize,
    pub semantic_changed_services: usize,
    pub default_normalized_keys: BTreeMap<String, usize>,
}

pub fn summarize_other_services_save_diff(
    old_raw_toml: Option<&str>,
    new_cfg: &Config,
    target_service: &str,
) -> OtherServicesSaveDiff {
    let mut summary = OtherServicesSaveDiff::default();
    let Some(old_raw) = old_raw_toml else {
        return summary;
    };
    let Ok(old_cfg) = toml::from_str::<Config>(old_raw) else {
        return summary;
    };
    let Ok(old_val) = toml::from_str::<toml::Value>(old_raw) else {
        return summary;
    };
    let Ok(new_raw) = toml::to_string_pretty(new_cfg) else {
        return summary;
    };
    let Ok(new_val) = toml::from_str::<toml::Value>(&new_raw) else {
        return summary;
    };

    let old_svcs_val = old_val.get("services").and_then(|v| v.as_table());
    let new_svcs_val = new_val.get("services").and_then(|v| v.as_table());

    for (name, old_svc) in &old_cfg.services {
        if name == target_service {
            continue;
        }
        summary.other_service_count += 1;
        if let Some(new_svc) = new_cfg.services.get(name) {
            if old_svc != new_svc {
                summary.semantic_changed_services += 1;
                continue;
            }
            if let (Some(ot), Some(nt)) = (
                old_svcs_val
                    .and_then(|m| m.get(name))
                    .and_then(|v| v.as_table()),
                new_svcs_val
                    .and_then(|m| m.get(name))
                    .and_then(|v| v.as_table()),
            ) {
                for key in nt.keys() {
                    if !ot.contains_key(key) {
                        *summary
                            .default_normalized_keys
                            .entry(key.clone())
                            .or_insert(0) += 1;
                    }
                }
            }
        }
    }
    summary
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceConfig {
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default = "default_restart_delay_ms")]
    pub restart_delay_ms: u64,
    #[serde(default = "default_max_restart_delay_ms")]
    pub max_restart_delay_ms: u64,
    /// Consecutive failure limit before marking the service `failed` (0 = unlimited).
    #[serde(default = "default_max_restarts")]
    pub max_restarts: u32,
    /// Uptime required before resetting the consecutive failure counter.
    #[serde(default = "default_stable_window_secs")]
    pub stable_window_secs: u64,
    #[serde(default = "default_true")]
    pub autostart: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_port: Option<u16>,
    /// Runtime TCP health-check interval in seconds (0 = disabled).
    #[serde(default = "default_health_check_interval_secs")]
    pub health_check_interval_secs: u64,
    /// Consecutive failed runtime probes before restarting.
    #[serde(default = "default_health_check_retries")]
    pub health_check_retries: u32,
    /// Grace period after spawn before runtime health-check failures count.
    #[serde(default = "default_health_start_grace_secs")]
    pub health_start_grace_secs: u64,
    /// Signal used for graceful stop (e.g. SIGINT for PostgreSQL fast shutdown).
    #[serde(default, skip_serializing_if = "is_default_stop_signal")]
    pub stop_signal: StopSignal,
    /// Seconds to wait after stop_signal before escalating to SIGKILL.
    #[serde(
        default = "default_stop_timeout_secs",
        skip_serializing_if = "is_default_stop_timeout_secs"
    )]
    pub stop_timeout_secs: u64,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            command: String::new(),
            cwd: None,
            env: BTreeMap::new(),
            env_file: None,
            depends_on: Vec::new(),
            restart: RestartPolicy::default(),
            restart_delay_ms: default_restart_delay_ms(),
            max_restart_delay_ms: default_max_restart_delay_ms(),
            max_restarts: default_max_restarts(),
            stable_window_secs: default_stable_window_secs(),
            autostart: true,
            health_port: None,
            health_check_interval_secs: default_health_check_interval_secs(),
            health_check_retries: default_health_check_retries(),
            health_start_grace_secs: default_health_start_grace_secs(),
            stop_signal: StopSignal::Sigterm,
            stop_timeout_secs: default_stop_timeout_secs(),
        }
    }
}

/// Returns service names in deterministic dependency-first start order.
/// Unknown dependencies are ignored and cycles are broken in lexicographical order.
/// Shutdown order is simply the reverse of this vector.
pub fn topological_start_order(services: &BTreeMap<String, ServiceConfig>) -> Vec<String> {
    use std::collections::BTreeSet;

    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut order = Vec::with_capacity(services.len());

    fn visit(
        name: &str,
        services: &BTreeMap<String, ServiceConfig>,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if visited.contains(name) || !visiting.insert(name.to_string()) {
            return;
        }
        if let Some(cfg) = services.get(name) {
            for dep in &cfg.depends_on {
                if dep != name && services.contains_key(dep) {
                    visit(dep, services, visited, visiting, order);
                }
            }
        }
        visiting.remove(name);
        if visited.insert(name.to_string()) {
            order.push(name.to_string());
        }
    }

    for name in services.keys() {
        visit(name, services, &mut visited, &mut visiting, &mut order);
    }
    order
}

pub fn load_config(path: &Path) -> Result<Config> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let cfg: Config =
        toml::from_str(&content).with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(cfg)
}

pub fn resolve_symlink_target(path: &Path) -> PathBuf {
    let is_link = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_link {
        return path.to_path_buf();
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let Ok(link_target) = fs::read_link(path) {
        if link_target.is_absolute() {
            return link_target;
        }
        if let Some(parent) = path.parent() {
            return parent.join(link_target);
        }
        return link_target;
    }
    path.to_path_buf()
}

pub fn save_config(path: &Path, cfg: &Config) -> Result<()> {
    let target = resolve_symlink_target(path);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }
    let content = toml::to_string_pretty(cfg).context("failed to serialize config to TOML")?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hakokeel.toml");
    let tmp = target.with_file_name(format!(".{}.tmp", file_name));
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        drop(f);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &target)
        .with_context(|| format!("failed to rename {} to {}", tmp.display(), target.display()))?;
    Ok(())
}

pub fn resolve_relative_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn unquote_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    trimmed.to_string()
}

pub fn parse_env_file(content: &str) -> Result<BTreeMap<String, String>> {
    let mut vars = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let (key, val) = body
            .split_once('=')
            .with_context(|| format!("invalid env file entry on line {}", idx + 1))?;
        let key = key.trim();
        if key.is_empty() {
            anyhow::bail!("empty env variable name on line {}", idx + 1);
        }
        vars.insert(key.to_string(), unquote_env_value(val));
    }
    Ok(vars)
}

pub fn load_env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read env_file {}", path.display()))?;
    parse_env_file(&content).with_context(|| format!("failed to parse env_file {}", path.display()))
}

pub fn format_env_file(vars: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in vars {
        let needs_quote = v.is_empty()
            || v.chars().any(|c| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '#' | '$' | '\n' | '\r' | '\t')
            });
        if needs_quote {
            let mut escaped = String::with_capacity(v.len());
            for c in v.chars() {
                match c {
                    '\\' => escaped.push_str("\\\\"),
                    '"' => escaped.push_str("\\\""),
                    '\n' => escaped.push_str("\\n"),
                    '\r' => escaped.push_str("\\r"),
                    '\t' => escaped.push_str("\\t"),
                    other => escaped.push(other),
                }
            }
            out.push_str(&format!("{}=\"{}\"\n", k, escaped));
        } else {
            out.push_str(&format!("{}={}\n", k, v));
        }
    }
    out
}

pub fn parse_api_keys_file(content: &str) -> Result<Vec<String>> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    if trimmed.starts_with('{') {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).context("invalid JSON in supabase_api_keys_file")?;
        for field in ["anon_key", "service_role_key"] {
            if let Some(s) = val.get(field).and_then(|v| v.as_str()) {
                if !s.is_empty() && !keys.iter().any(|k| k == s) {
                    keys.push(s.to_string());
                }
            }
        }
        if let Some(arr) = val.get("api_keys").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() && !keys.iter().any(|k| k == s) {
                        keys.push(s.to_string());
                    }
                }
            }
        }
        return Ok(keys);
    }

    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let body = l.strip_prefix("export ").map(str::trim_start).unwrap_or(l);
        if let Some((k, v)) = body.split_once('=') {
            let k = k.trim();
            if k == "SUPABASE_ANON_KEY" || k == "SUPABASE_SERVICE_ROLE_KEY" {
                let unquoted = unquote_env_value(v);
                if !unquoted.is_empty() && !keys.iter().any(|x| x == &unquoted) {
                    keys.push(unquoted);
                }
            }
        } else if !keys.iter().any(|x| x == body) {
            keys.push(body.to_string());
        }
    }
    Ok(keys)
}

pub fn load_api_keys_file(path: &Path) -> Result<Vec<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read supabase_api_keys_file {}", path.display()))?;
    parse_api_keys_file(&content)
        .with_context(|| format!("failed to parse supabase_api_keys_file {}", path.display()))
}

pub fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        anyhow::bail!(
            "invalid service name '{}': use 1..64 ASCII alphanumeric, '-', '_', or '.' chars",
            name
        );
    }
    if name == "." || name == ".." {
        anyhow::bail!("invalid service name '{}'", name);
    }
    Ok(())
}

pub fn normalize_unit_name(unit: &str) -> String {
    unit.strip_suffix(".service").unwrap_or(unit).to_string()
}

pub fn normalize_route_prefix(prefix: &str) -> Result<String> {
    let trimmed = prefix.trim();
    if !trimmed.starts_with('/') {
        anyhow::bail!("route prefix '{}' must start with '/'", prefix);
    }
    if trimmed.contains('?') || trimmed.contains('#') || trimmed.chars().any(|c| c.is_whitespace())
    {
        anyhow::bail!(
            "route prefix '{}' must not contain whitespace, '?', or '#'",
            prefix
        );
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(stripped.to_string())
    }
}

pub fn normalize_upstream_addr(upstream: &str) -> Result<String> {
    let trimmed = upstream.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        anyhow::bail!(
            "https:// upstream '{}' is not supported yet; use plain http://host:port or host:port",
            upstream
        );
    } else {
        trimmed
    };
    let host_port = rest.trim_end_matches('/');
    if host_port.contains('/') || host_port.contains('?') || host_port.contains('#') {
        anyhow::bail!(
            "upstream '{}' must be host:port without a path (e.g. 127.0.0.1:3000)",
            upstream
        );
    }
    let (host, port_str) = host_port.rsplit_once(':').with_context(|| {
        format!(
            "upstream '{}' must include a port (e.g. 127.0.0.1:3000)",
            upstream
        )
    })?;
    if host.is_empty() {
        anyhow::bail!("upstream '{}' is missing a host", upstream);
    }
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port '{}' in upstream '{}'", port_str, upstream))?;
    if port == 0 {
        anyhow::bail!("upstream port must be 1..65535");
    }
    Ok(format!("{}:{}", host, port))
}

pub fn extract_listen_port(listen: &str) -> Result<u16> {
    let (_host, port_str) = listen
        .rsplit_once(':')
        .with_context(|| format!("invalid proxy listen address '{}'", listen))?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in proxy listen address '{}'", listen))?;
    if port == 0 {
        anyhow::bail!("proxy listen port must be 1..65535");
    }
    Ok(port)
}

pub fn sample_config_toml() -> &'static str {
    r#"# hakokeel configuration
# Add services manually or run:
#   hakokeel run my-app --health-port 3000 -- node server.js
# Add proxy routes:
#   hakokeel proxy route /game --static-dir /root/my-game
#   hakokeel proxy route /ai --upstream 127.0.0.1:8000
# Or launch Docker-free Supabase Core:
#   hakokeel supabase up

[proxy]
enabled = false
listen = "127.0.0.1:18080"

# [proxy.routes."/game"]
# static_dir = "/root/my-game"
# strip_prefix = true

# [proxy.routes."/ai"]
# upstream = "127.0.0.1:8000"
# strip_prefix = true

# [services.ai-agent]
# command = "python3 agent.py"
# cwd = "/root/ai-agent"
# restart = "always"
# restart_delay_ms = 2000
# max_restart_delay_ms = 30000
# max_restarts = 10
# autostart = true

# [services.browser-game]
# command = "node server.js"
# cwd = "/root/game"
# health_port = 3000
# health_check_interval_secs = 10
# restart = "on-failure"
# autostart = true
# [services.browser-game.env]
# PORT = "3000"
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_toml_roundtrip() {
        let mut cfg = Config::default();
        cfg.proxy.enabled = true;
        cfg.proxy.listen = "127.0.0.1:18080".to_string();
        cfg.proxy.supabase_api_keys = vec!["anon-key".to_string(), "service-key".to_string()];
        cfg.proxy.routes.insert(
            "/game".to_string(),
            RouteConfig {
                upstream: None,
                static_dir: Some("/root/game".to_string()),
                strip_prefix: true,
                cors: false,
                supabase_apikey_auth: false,
            },
        );
        cfg.proxy.routes.insert(
            "/rest/v1".to_string(),
            RouteConfig {
                upstream: Some("127.0.0.1:13000".to_string()),
                static_dir: None,
                strip_prefix: true,
                cors: true,
                supabase_apikey_auth: true,
            },
        );

        let mut env = BTreeMap::new();
        env.insert("PORT".to_string(), "3000".to_string());
        cfg.services.insert(
            "web".to_string(),
            ServiceConfig {
                command: "node server.js".to_string(),
                cwd: Some("/root/web".to_string()),
                env,
                restart: RestartPolicy::OnFailure,
                restart_delay_ms: 1500,
                autostart: true,
                health_port: Some(3000),
                ..ServiceConfig::default()
            },
        );
        cfg.services.insert(
            "worker".to_string(),
            ServiceConfig {
                command: "sleep 10".to_string(),
                cwd: None,
                env: BTreeMap::new(),
                restart: RestartPolicy::Always,
                restart_delay_ms: 2000,
                autostart: true,
                health_port: None,
                ..ServiceConfig::default()
            },
        );

        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn test_normalize_unit_name() {
        assert_eq!(normalize_unit_name("worker.service"), "worker");
        assert_eq!(normalize_unit_name("worker"), "worker");
    }

    #[test]
    fn test_validate_service_name() {
        assert!(validate_service_name("test-worker_1.0").is_ok());
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("../bad").is_err());
        assert!(validate_service_name("bad name").is_err());
    }

    #[test]
    fn test_normalize_route_prefix() {
        assert_eq!(normalize_route_prefix("/").unwrap(), "/");
        assert_eq!(normalize_route_prefix("///").unwrap(), "/");
        assert_eq!(normalize_route_prefix("/game/").unwrap(), "/game");
        assert_eq!(normalize_route_prefix("/game/api").unwrap(), "/game/api");
        assert!(normalize_route_prefix("game").is_err());
        assert!(normalize_route_prefix("/game?foo=1").is_err());
        assert!(normalize_route_prefix("/game#top").is_err());
        assert!(normalize_route_prefix("/my game").is_err());
    }

    #[test]
    fn test_normalize_upstream_addr() {
        assert_eq!(
            normalize_upstream_addr("127.0.0.1:3000").unwrap(),
            "127.0.0.1:3000"
        );
        assert_eq!(
            normalize_upstream_addr("http://127.0.0.1:8080/").unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            normalize_upstream_addr("localhost:9000").unwrap(),
            "localhost:9000"
        );
        assert!(normalize_upstream_addr("https://127.0.0.1:8443").is_err());
        assert!(normalize_upstream_addr("127.0.0.1:3000/api").is_err());
        assert!(normalize_upstream_addr("127.0.0.1").is_err());
        assert!(normalize_upstream_addr("127.0.0.1:0").is_err());
    }

    #[test]
    fn test_parse_passwd_helpers() {
        let passwd = "\
# comment
malformed:line
root:x:0:0:root:/root:/bin/bash
negi:x:1000:1000:Negi,,,:/home/negi:/bin/bash
emptyhome:x:1001:1001:::/usr/sbin/nologin
";
        assert_eq!(
            parse_passwd_home_for_uid(passwd, 0),
            Some(PathBuf::from("/root"))
        );
        assert_eq!(
            parse_passwd_home_for_uid(passwd, 1000),
            Some(PathBuf::from("/home/negi"))
        );
        assert_eq!(parse_passwd_home_for_uid(passwd, 1001), None);
        assert_eq!(parse_passwd_home_for_uid(passwd, 9999), None);
        assert_eq!(
            parse_passwd_username_for_uid(passwd, 0),
            Some("root".to_string())
        );
        assert_eq!(
            parse_passwd_username_for_uid(passwd, 1000),
            Some("negi".to_string())
        );
    }

    #[test]
    fn test_env_file_roundtrip_and_quoting() {
        let mut vars = BTreeMap::new();
        vars.insert("SIMPLE".to_string(), "value123".to_string());
        vars.insert("WITH_SPACE".to_string(), "hello world".to_string());
        vars.insert("WITH_SPECIAL".to_string(), "a\"b\\c$d#e\nf".to_string());
        vars.insert("EMPTY".to_string(), String::new());

        let formatted = format_env_file(&vars);
        let parsed = parse_env_file(&formatted).unwrap();
        assert_eq!(parsed, vars);

        let extra = parse_env_file("# comment\nexport SINGLE='literal $val'\nKEY=a=b=c\n").unwrap();
        assert_eq!(
            extra.get("SINGLE").map(String::as_str),
            Some("literal $val")
        );
        assert_eq!(extra.get("KEY").map(String::as_str), Some("a=b=c"));
    }

    #[test]
    fn test_parse_api_keys_file_json_and_dotenv() {
        let json = r#"{"anon_key":"k1","service_role_key":"k2","api_keys":["k2","k3"]}"#;
        assert_eq!(
            parse_api_keys_file(json).unwrap(),
            vec!["k1".to_string(), "k2".to_string(), "k3".to_string()]
        );

        let dotenv = "\
# comment
SUPABASE_URL=http://127.0.0.1:18080
SUPABASE_ANON_KEY=\"anon-v\"
export SUPABASE_SERVICE_ROLE_KEY='svc-v'
bare-key-1
";
        assert_eq!(
            parse_api_keys_file(dotenv).unwrap(),
            vec![
                "anon-v".to_string(),
                "svc-v".to_string(),
                "bare-key-1".to_string()
            ]
        );
    }

    #[test]
    fn test_save_config_preserves_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = PathBuf::from(format!("/tmp/hakokeel-symlink-test-{}", nanos));
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&link_dir).unwrap();

        let real_cfg = real_dir.join("hakokeel.toml");
        let link_cfg = link_dir.join("hakokeel.toml");
        fs::write(&real_cfg, "").unwrap();
        symlink(&real_cfg, &link_cfg).unwrap();

        let mut cfg = Config::default();
        cfg.proxy.listen = "127.0.0.1:19090".to_string();
        save_config(&link_cfg, &cfg).unwrap();

        assert!(fs::symlink_metadata(&link_cfg)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link_cfg).unwrap(), real_cfg);
        let mode = fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            load_config(&link_cfg).unwrap().proxy.listen,
            "127.0.0.1:19090"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_topological_start_order_and_stop_signal() {
        let mut svcs = BTreeMap::new();
        svcs.insert(
            "supabase-auth".to_string(),
            ServiceConfig {
                command: "auth".to_string(),
                depends_on: vec!["supabase-db".to_string()],
                ..ServiceConfig::default()
            },
        );
        svcs.insert(
            "supabase-rest".to_string(),
            ServiceConfig {
                command: "rest".to_string(),
                depends_on: vec!["supabase-db".to_string()],
                ..ServiceConfig::default()
            },
        );
        svcs.insert(
            "supabase-db".to_string(),
            ServiceConfig {
                command: "db".to_string(),
                stop_signal: StopSignal::Sigint,
                stop_timeout_secs: 15,
                ..ServiceConfig::default()
            },
        );
        svcs.insert(
            "app".to_string(),
            ServiceConfig {
                command: "app".to_string(),
                depends_on: vec!["supabase-rest".to_string(), "missing".to_string()],
                ..ServiceConfig::default()
            },
        );

        let order = topological_start_order(&svcs);
        let pos = |k: &str| order.iter().position(|x| x == k).unwrap();
        assert!(pos("supabase-db") < pos("supabase-auth"));
        assert!(pos("supabase-db") < pos("supabase-rest"));
        assert!(pos("supabase-rest") < pos("app"));

        let toml_in = "command = \"pg\"\nstop_signal = \"sigint\"\nstop_timeout_secs = 20\n";
        let parsed: ServiceConfig = toml::from_str(toml_in).unwrap();
        assert_eq!(parsed.stop_signal, StopSignal::Sigint);
        assert_eq!(parsed.stop_timeout_secs, 20);
        let ser = toml::to_string(&parsed).unwrap();
        assert!(ser.contains("stop_signal = \"SIGINT\""));
    }

    #[test]
    fn test_stop_timeout_secs_default_omitted_and_diff_helpers() {
        let mut s1 = ServiceConfig {
            command: "sleep 600".to_string(),
            ..ServiceConfig::default()
        };
        let ser_default = toml::to_string(&s1).unwrap();
        assert!(!ser_default.contains("stop_timeout_secs"));

        s1.stop_timeout_secs = 15;
        let ser_custom = toml::to_string(&s1).unwrap();
        assert!(ser_custom.contains("stop_timeout_secs = 15"));

        let mut s2 = s1.clone();
        s2.command = "sleep 900".to_string();
        s2.env
            .insert("API_SECRET".to_string(), "super_secret_val".to_string());
        let fields = diff_service_config_fields(&s1, &s2);
        assert_eq!(fields, vec!["command", "env[API_SECRET]"]);
        assert!(!fields.join(",").contains("super_secret_val"));

        let old_raw = "[proxy]\nenabled = false\n\n[services.existing]\ncommand = \"sleep 600\"\nrestart = \"always\"\nrestart_delay_ms = 2000\nmax_restart_delay_ms = 30000\nmax_restarts = 10\nstable_window_secs = 60\nautostart = true\nhealth_check_interval_secs = 10\nhealth_check_retries = 3\nhealth_start_grace_secs = 15\n";
        let mut cfg: Config = toml::from_str(old_raw).unwrap();
        cfg.services.insert(
            "added".to_string(),
            ServiceConfig {
                command: "sleep 300".to_string(),
                ..ServiceConfig::default()
            },
        );
        let diff = summarize_other_services_save_diff(Some(old_raw), &cfg, "added");
        assert_eq!(diff.other_service_count, 1);
        assert_eq!(diff.semantic_changed_services, 0);
        assert!(diff.default_normalized_keys.is_empty());
    }
}
