use crate::config::{
    normalize_unit_name, resolve_user_home_dir, resolve_username_for_uid, validate_service_name,
    StatePaths,
};
use anyhow::{Context, Result};
use clap::ValueEnum;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SystemdUnitMode {
    /// Run `hakokeel up --foreground` directly under systemd supervision (recommended)
    Simple,
    /// Run `hakokeel up` / `hakokeel down` as a oneshot unit with `KillMode=process`
    Oneshot,
}

#[derive(Debug, Clone)]
pub struct UnitRenderOptions {
    pub unit_name: String,
    pub mode: SystemdUnitMode,
    pub exe_path: PathBuf,
    pub user_scope: bool,
    pub user_name: Option<String>,
    pub user_home: PathBuf,
    pub hakokeel_home: PathBuf,
    pub required_mounts: Vec<PathBuf>,
}

const VIRTUAL_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "autofs",
];

fn unescape_mount_field(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if oct.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                if let Ok(val) = u8::from_str_radix(oct, 8) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn find_mount_point_for_path(mounts_content: &str, canonical_path: &Path) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for line in mounts_content.lines() {
        let mut fields = line.split_whitespace();
        let _source = match fields.next() {
            Some(v) => v,
            None => continue,
        };
        let raw_mp = match fields.next() {
            Some(v) => v,
            None => continue,
        };
        let fstype = match fields.next() {
            Some(v) => v,
            None => continue,
        };
        if VIRTUAL_FS_TYPES.contains(&fstype) {
            continue;
        }
        let mp = PathBuf::from(unescape_mount_field(raw_mp));
        if canonical_path.starts_with(&mp) {
            let len = mp.as_os_str().len();
            if best.as_ref().map(|(blen, _)| len > *blen).unwrap_or(true) {
                best = Some((len, mp));
            }
        }
    }
    best.map(|(_, mp)| mp).filter(|mp| mp != Path::new("/"))
}

pub fn detect_required_mounts(paths: &StatePaths) -> Vec<PathBuf> {
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    let mut found = BTreeSet::new();
    let candidates = [
        paths.home.as_path(),
        paths.config.as_path(),
        Path::new("/var/lib/hakokeel"),
    ];
    for cand in candidates {
        if !cand.exists() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(cand) {
            if let Some(mp) = find_mount_point_for_path(&mounts, &canon) {
                found.insert(mp);
            }
        }
    }
    found.into_iter().collect()
}

fn quote_if_whitespace(s: &str) -> String {
    if s.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

fn format_env_assignment(key: &str, val: &str) -> String {
    if val.chars().any(|c| c.is_whitespace() || c == '"') {
        format!(
            "\"{key}={}\"",
            val.replace('\\', "\\\\").replace('"', "\\\"")
        )
    } else {
        format!("{key}={val}")
    }
}

pub fn render_unit(opts: &UnitRenderOptions) -> String {
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str(&format!(
        "Description=hakokeel supervisor ({})\n",
        opts.unit_name
    ));
    out.push_str("After=network-online.target\n");
    out.push_str("Wants=network-online.target\n");
    if !opts.required_mounts.is_empty() {
        let joined = opts
            .required_mounts
            .iter()
            .map(|p| quote_if_whitespace(&p.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!("RequiresMountsFor={}\n", joined));
    }

    let exe = quote_if_whitespace(&opts.exe_path.to_string_lossy());
    let home_str = opts.user_home.to_string_lossy();
    let hako_home_str = opts.hakokeel_home.to_string_lossy();

    out.push_str("\n[Service]\n");
    match opts.mode {
        SystemdUnitMode::Simple => {
            out.push_str("Type=simple\n");
            out.push_str(&format!("ExecStart={} up --foreground\n", exe));
            out.push_str(&format!("ExecReload={} up\n", exe));
            out.push_str("Restart=on-failure\n");
            out.push_str("RestartSec=3\n");
            out.push_str("TimeoutStartSec=300\n");
            out.push_str("TimeoutStopSec=30\n");
            out.push_str("KillMode=mixed\n");
        }
        SystemdUnitMode::Oneshot => {
            out.push_str("Type=oneshot\n");
            out.push_str("RemainAfterExit=yes\n");
            out.push_str(&format!("ExecStart={} up\n", exe));
            out.push_str(&format!("ExecStop={} down\n", exe));
            out.push_str("TimeoutStartSec=300\n");
            out.push_str("KillMode=process\n");
        }
    }
    if !opts.user_scope {
        if let Some(ref user) = opts.user_name {
            out.push_str(&format!("User={}\n", user));
        }
    }
    out.push_str(&format!(
        "Environment={}\n",
        format_env_assignment("HOME", &home_str)
    ));
    out.push_str(&format!(
        "Environment={}\n",
        format_env_assignment("HAKOKEEL_HOME", &hako_home_str)
    ));
    out.push_str(&format!(
        "WorkingDirectory={}\n",
        quote_if_whitespace(&home_str)
    ));

    out.push_str("\n[Install]\n");
    if opts.user_scope {
        out.push_str("WantedBy=default.target\n");
    } else {
        out.push_str("WantedBy=multi-user.target\n");
    }
    out
}

fn build_render_options(
    paths: &StatePaths,
    raw_name: &str,
    mode: SystemdUnitMode,
    user_scope: bool,
    extra_mounts: &[PathBuf],
) -> Result<UnitRenderOptions> {
    let unit_name = normalize_unit_name(raw_name);
    validate_service_name(&unit_name)?;
    let exe_path =
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/hakokeel"));
    let uid = unsafe { libc::geteuid() };
    let user_name = resolve_username_for_uid(uid);
    let user_home = resolve_user_home_dir().unwrap_or_else(|| PathBuf::from("/root"));

    let mut mounts: BTreeSet<PathBuf> = detect_required_mounts(paths).into_iter().collect();
    for m in extra_mounts {
        if m != Path::new("/") {
            mounts.insert(m.clone());
        }
    }

    Ok(UnitRenderOptions {
        unit_name,
        mode,
        exe_path,
        user_scope,
        user_name,
        user_home,
        hakokeel_home: paths.home.clone(),
        required_mounts: mounts.into_iter().collect(),
    })
}

fn unit_file_path(unit_name: &str, user_scope: bool) -> Result<PathBuf> {
    let filename = format!("{}.service", unit_name);
    if user_scope {
        let home = resolve_user_home_dir()
            .context("could not resolve home directory for --user systemd unit")?;
        Ok(home.join(".config/systemd/user").join(filename))
    } else {
        Ok(PathBuf::from("/etc/systemd/system").join(filename))
    }
}

fn ensure_systemd_available() -> Result<()> {
    if !Path::new("/run/systemd/system").exists() {
        anyhow::bail!(
            "systemd does not appear to be running (/run/systemd/system not found). On containers/proot without systemd, use `hakokeel autostart --enable` instead."
        );
    }
    Ok(())
}

fn systemctl_cmd(user_scope: bool) -> Command {
    let mut cmd = Command::new("systemctl");
    if user_scope {
        cmd.arg("--user");
    }
    cmd
}

pub fn print_unit(
    paths: &StatePaths,
    raw_name: &str,
    mode: SystemdUnitMode,
    user_scope: bool,
    extra_mounts: &[PathBuf],
) -> Result<()> {
    let opts = build_render_options(paths, raw_name, mode, user_scope, extra_mounts)?;
    print!("{}", render_unit(&opts));
    Ok(())
}

pub fn install_unit(
    paths: &StatePaths,
    raw_name: &str,
    mode: SystemdUnitMode,
    user_scope: bool,
    extra_mounts: &[PathBuf],
    start_now: bool,
) -> Result<()> {
    ensure_systemd_available()?;
    let opts = build_render_options(paths, raw_name, mode, user_scope, extra_mounts)?;
    let target = unit_file_path(&opts.unit_name, user_scope)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let content = render_unit(&opts);
    let tmp = target.with_extension("service.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        f.write_all(content.as_bytes())
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        f.flush()?;
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp, &target)
        .with_context(|| format!("failed to rename {} to {}", tmp.display(), target.display()))?;

    let unit_arg = format!("{}.service", opts.unit_name);
    let reload = systemctl_cmd(user_scope)
        .arg("daemon-reload")
        .status()
        .context("failed to run systemctl daemon-reload")?;
    if !reload.success() {
        anyhow::bail!("systemctl daemon-reload failed with status {}", reload);
    }

    let mut enable_args = vec!["enable"];
    if start_now {
        enable_args.push("--now");
    }
    enable_args.push(&unit_arg);
    let enable = systemctl_cmd(user_scope)
        .args(&enable_args)
        .status()
        .with_context(|| format!("failed to run systemctl enable for {}", unit_arg))?;
    if !enable.success() {
        anyhow::bail!(
            "systemctl enable {} failed with status {}",
            unit_arg,
            enable
        );
    }

    println!("installed systemd unit: {}", target.display());
    let scope_flag = if user_scope { "--user " } else { "" };
    if start_now {
        println!(
            "enabled and started {} (check logs with: journalctl {}-u {} -f)",
            unit_arg, scope_flag, unit_arg
        );
    } else {
        println!(
            "enabled {} (start now with: systemctl {}start {})",
            unit_arg, scope_flag, unit_arg
        );
    }
    Ok(())
}

pub fn uninstall_unit(raw_name: &str, user_scope: bool) -> Result<()> {
    ensure_systemd_available()?;
    let unit_name = normalize_unit_name(raw_name);
    validate_service_name(&unit_name)?;
    let unit_arg = format!("{}.service", unit_name);
    let target = unit_file_path(&unit_name, user_scope)?;

    let _ = systemctl_cmd(user_scope)
        .args(["disable", "--now", &unit_arg])
        .status();
    if target.exists() {
        fs::remove_file(&target)
            .with_context(|| format!("failed to remove {}", target.display()))?;
        println!("removed systemd unit: {}", target.display());
    } else {
        println!("systemd unit not present: {}", target.display());
    }
    let _ = systemctl_cmd(user_scope).arg("daemon-reload").status();
    Ok(())
}

pub fn status_unit(raw_name: &str, user_scope: bool) -> Result<()> {
    let unit_name = normalize_unit_name(raw_name);
    validate_service_name(&unit_name)?;
    let unit_arg = format!("{}.service", unit_name);
    let target = unit_file_path(&unit_name, user_scope)?;

    println!("unit      : {}", unit_arg);
    println!(
        "file      : {} ({})",
        target.display(),
        if target.exists() {
            "installed"
        } else {
            "not installed"
        }
    );
    if !Path::new("/run/systemd/system").exists() {
        println!("systemd   : unavailable");
        return Ok(());
    }
    let enabled = systemctl_cmd(user_scope)
        .args(["is-enabled", &unit_arg])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let active = systemctl_cmd(user_scope)
        .args(["is-active", &unit_arg])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("enabled   : {}", enabled);
    println!("active    : {}", active);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_mount_point_for_path() {
        let mounts = "\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev 0 0
/dev/sda1 /srv/data ext4 rw,relatime 0 0
/dev/sdb1 /srv/data/my\\040disk ext4 rw,relatime 0 0
";
        assert_eq!(
            find_mount_point_for_path(mounts, Path::new("/srv/data/hakokeel-home/hakokeel.toml")),
            Some(PathBuf::from("/srv/data"))
        );
        assert_eq!(
            find_mount_point_for_path(mounts, Path::new("/srv/data/my disk/state")),
            Some(PathBuf::from("/srv/data/my disk"))
        );
        assert_eq!(
            find_mount_point_for_path(mounts, Path::new("/root/.hakokeel")),
            None
        );
        assert_eq!(
            find_mount_point_for_path(mounts, Path::new("/tmp/hakokeel-test")),
            None
        );
    }

    #[test]
    fn test_render_unit_simple_and_oneshot() {
        let opts_simple = UnitRenderOptions {
            unit_name: "hakokeel".to_string(),
            mode: SystemdUnitMode::Simple,
            exe_path: PathBuf::from("/usr/local/bin/hakokeel"),
            user_scope: false,
            user_name: Some("root".to_string()),
            user_home: PathBuf::from("/root"),
            hakokeel_home: PathBuf::from("/root/.hakokeel"),
            required_mounts: vec![PathBuf::from("/srv/data")],
        };
        let simple = render_unit(&opts_simple);
        assert!(simple.contains("Type=simple\n"));
        assert!(simple.contains("ExecStart=/usr/local/bin/hakokeel up --foreground\n"));
        assert!(simple.contains("ExecReload=/usr/local/bin/hakokeel up\n"));
        assert!(simple.contains("KillMode=mixed\n"));
        assert!(simple.contains("Restart=on-failure\n"));
        assert!(simple.contains("RequiresMountsFor=/srv/data\n"));
        assert!(simple.contains("User=root\n"));
        assert!(simple.contains("Environment=HOME=/root\n"));
        assert!(simple.contains("Environment=HAKOKEEL_HOME=/root/.hakokeel\n"));
        assert!(simple.contains("WantedBy=multi-user.target\n"));

        let opts_oneshot = UnitRenderOptions {
            mode: SystemdUnitMode::Oneshot,
            user_scope: true,
            ..opts_simple
        };
        let oneshot = render_unit(&opts_oneshot);
        assert!(oneshot.contains("Type=oneshot\n"));
        assert!(oneshot.contains("RemainAfterExit=yes\n"));
        assert!(oneshot.contains("ExecStart=/usr/local/bin/hakokeel up\n"));
        assert!(oneshot.contains("ExecStop=/usr/local/bin/hakokeel down\n"));
        assert!(oneshot.contains("KillMode=process\n"));
        assert!(!oneshot.contains("User="));
        assert!(oneshot.contains("WantedBy=default.target\n"));
    }
}
