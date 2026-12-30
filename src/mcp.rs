use crate::config::{validate_service_name, StatePaths};
use crate::daemon::{is_daemon_running, send_request};
use crate::doctor;
use crate::protocol::{inspect_daemon_state, read_rss_bytes, Request};
use crate::supabase_ops;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub allow_write: bool,
    pub allowed_services: BTreeSet<String>,
    pub expires_secs: Option<u64>,
}

impl McpConfig {
    fn is_service_allowed(&self, name: &str) -> bool {
        self.allowed_services.is_empty() || self.allowed_services.contains(name)
    }
}

fn audit_log_path(paths: &StatePaths) -> PathBuf {
    paths.home.join("mcp-audit.log")
}

fn utc_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn append_audit_log(
    paths: &StatePaths,
    tool: &str,
    allow_write: bool,
    outcome: &str,
    detail: &str,
) {
    let _ = paths.ensure_dirs();
    let path = audit_log_path(paths);
    let safe_detail: String = detail
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(240)
        .collect();
    let line = format!(
        "ts={} mode={} tool={} outcome={} detail={}\n",
        utc_epoch_secs(),
        if allow_write { "rw" } else { "ro" },
        tool,
        outcome,
        safe_detail
    );
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = f.write_all(line.as_bytes());
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

fn tool_definitions(allow_write: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "hakokeel_status",
            "description": "Return hakokeel daemon info (version, PID, restart_required), proxy routes, and supervised service statuses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "hakokeel_doctor",
            "description": "Return host/sandbox diagnostics: OS, cgroup v2 quotas, capabilities, listening TCP ports, and daemon status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "hakokeel_logs",
            "description": "Read the last N log lines of a supervised service (max 500 lines).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Supervised service name" },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
                },
                "required": ["service"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "hakokeel_supabase_doctor",
            "description": "Run read-only Supabase database advisors (RLS disabled tables, anon write grants, unindexed FKs, and extensions).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "hakokeel_supabase_backups",
            "description": "List available Supabase SQL backups and their SHA-256 checksums.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "hakokeel_supabase_sql_read",
            "description": "Execute a read-only SQL query against the Supabase PostgreSQL database (enforced by default_transaction_read_only=on).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string", "description": "Read-only SQL query (SELECT/EXPLAIN/SHOW)" }
                },
                "required": ["sql"],
                "additionalProperties": false
            }
        }),
    ];

    if allow_write {
        tools.push(json!({
            "name": "hakokeel_service_restart",
            "description": "Restart a supervised service (requires --allow-write and respects --allowed-services).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Service name to restart" }
                },
                "required": ["service"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "hakokeel_supabase_backup",
            "description": "Create a SHA-256 verified pg_dump backup of the Supabase PostgreSQL database (requires --allow-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "keep": { "type": "integer", "minimum": 0, "maximum": 100, "default": 7 }
                },
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "hakokeel_supabase_sql_write",
            "description": "Execute write/DDL SQL against the Supabase database and reload PostgREST schema cache (requires --allow-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string", "description": "SQL statement(s) to execute" }
                },
                "required": ["sql"],
                "additionalProperties": false
            }
        }));
    }

    tools
}

fn read_tail_lines(path: &PathBuf, max_lines: usize) -> Result<String> {
    if !path.exists() {
        return Ok(format!("(no log file yet: {})", path.display()));
    }
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut ring = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        ring.push(line);
    }
    let start = ring.len().saturating_sub(max_lines);
    Ok(ring[start..].join("\n"))
}

fn execute_tool(paths: &StatePaths, cfg: &McpConfig, name: &str, args: &Value) -> Result<Value> {
    match name {
        "hakokeel_status" => {
            let daemon_up = is_daemon_running(paths);
            let (daemon_raw, mut services, proxy) = if daemon_up {
                let resp = send_request(paths, &Request::Status)?;
                (resp.daemon, resp.services.unwrap_or_default(), resp.proxy)
            } else {
                (None, Vec::new(), None)
            };
            let insp = inspect_daemon_state(paths, daemon_up, daemon_raw.as_ref());
            services.retain(|s| cfg.is_service_allowed(&s.name));
            for s in &mut services {
                if s.state == "running" {
                    if let Some(pid) = s.pid {
                        s.rss_bytes = read_rss_bytes(pid).or(s.rss_bytes);
                    }
                }
            }
            Ok(json!({
                "daemon_running": insp.running,
                "binary_version": insp.binary_version,
                "daemon_version": insp.daemon_version,
                "daemon_pid": insp.daemon_pid,
                "daemon_uptime_secs": insp.daemon_uptime_secs,
                "restart_required": insp.restart_required,
                "proxy": proxy,
                "services": services,
            }))
        }
        "hakokeel_doctor" => {
            let report = doctor::collect_report();
            Ok(serde_json::to_value(report)?)
        }
        "hakokeel_logs" => {
            let svc = args
                .get("service")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required string argument 'service'"))?;
            validate_service_name(svc)?;
            if !cfg.is_service_allowed(svc) {
                anyhow::bail!(
                    "access denied: service '{}' is not in --allowed-services",
                    svc
                );
            }
            let lines = args
                .get("lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 500) as usize;
            let content = read_tail_lines(&paths.service_log(svc), lines)?;
            Ok(json!({ "service": svc, "lines": lines, "logs": content }))
        }
        "hakokeel_supabase_doctor" => {
            let report = supabase_ops::supabase_doctor(paths)?;
            Ok(serde_json::to_value(report)?)
        }
        "hakokeel_supabase_backups" => {
            let list = supabase_ops::list_backups(paths);
            Ok(json!({ "backups": list }))
        }
        "hakokeel_supabase_sql_read" => {
            let sql = args
                .get("sql")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required string argument 'sql'"))?;
            let output = supabase_ops::supabase_sql_capture_readonly(paths, sql)?;
            Ok(json!({ "output": output }))
        }
        "hakokeel_service_restart" => {
            if !cfg.allow_write {
                anyhow::bail!("write tool 'hakokeel_service_restart' requires --allow-write");
            }
            let svc = args
                .get("service")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required string argument 'service'"))?;
            validate_service_name(svc)?;
            if !cfg.is_service_allowed(svc) {
                anyhow::bail!(
                    "access denied: service '{}' is not in --allowed-services",
                    svc
                );
            }
            let resp = send_request(
                paths,
                &Request::Restart {
                    name: svc.to_string(),
                },
            )?;
            if !resp.ok {
                anyhow::bail!("{}", resp.message);
            }
            Ok(json!({ "ok": true, "message": resp.message }))
        }
        "hakokeel_supabase_backup" => {
            if !cfg.allow_write {
                anyhow::bail!("write tool 'hakokeel_supabase_backup' requires --allow-write");
            }
            let keep = args
                .get("keep")
                .and_then(|v| v.as_u64())
                .unwrap_or(7)
                .min(100) as usize;
            let res = supabase_ops::supabase_backup(paths, None, keep)?;
            Ok(serde_json::to_value(res)?)
        }
        "hakokeel_supabase_sql_write" => {
            if !cfg.allow_write {
                anyhow::bail!("write tool 'hakokeel_supabase_sql_write' requires --allow-write");
            }
            let sql = args
                .get("sql")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required string argument 'sql'"))?;
            let output = supabase_ops::supabase_sql_capture_write(paths, sql)?;
            Ok(json!({ "output": output }))
        }
        other => anyhow::bail!("unknown tool '{}'", other),
    }
}

pub fn handle_jsonrpc_message(
    paths: &StatePaths,
    cfg: &McpConfig,
    started_at: Instant,
    raw_line: &str,
) -> Option<Value> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {}", e) }
            }));
        }
    };

    let id = msg.get("id").cloned();
    let method = match msg.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|id_val| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": { "code": -32600, "message": "Invalid Request: missing method" }
                })
            });
        }
    };

    // Notifications have no `id` and expect no response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id_val = id.unwrap_or(Value::Null);

    if let Some(ttl) = cfg.expires_secs {
        if started_at.elapsed() >= Duration::from_secs(ttl) {
            append_audit_log(paths, method, cfg.allow_write, "denied", "session expired");
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32001, "message": format!("MCP session expired after {}s", ttl) }
            }));
        }
    }

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "hakokeel",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "tools": tool_definitions(cfg.allow_write)
            }
        })),
        "tools/call" => {
            let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = match params.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": { "code": -32602, "message": "Invalid params: missing tool name" }
                    }));
                }
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let arg_summary = args.to_string();
            match execute_tool(paths, cfg, tool_name, &args) {
                Ok(val) => {
                    append_audit_log(paths, tool_name, cfg.allow_write, "ok", &arg_summary);
                    let text =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }))
                }
                Err(e) => {
                    let msg_str = format!("{e:#}");
                    let outcome = if msg_str.contains("denied")
                        || msg_str.contains("requires --allow-write")
                    {
                        "denied"
                    } else {
                        "error"
                    };
                    append_audit_log(paths, tool_name, cfg.allow_write, outcome, &msg_str);
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{ "type": "text", "text": msg_str }],
                            "isError": true
                        }
                    }))
                }
            }
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": -32601, "message": format!("Method not found: {}", other) }
        })),
    }
}

pub fn run_mcp_stdio(paths: &StatePaths, cfg: McpConfig) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let started_at = Instant::now();

    for line in stdin.lock().lines() {
        let line = line?;
        if let Some(resp) = handle_jsonrpc_message(paths, &cfg, started_at, &line) {
            let serialized = serde_json::to_string(&resp)?;
            writeln!(out, "{}", serialized)?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(label: &str) -> StatePaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/hakokeel-mcp-test-{}-{}", label, nanos));
        fs::create_dir_all(&dir).unwrap();
        StatePaths::from_home(dir)
    }

    #[test]
    fn test_mcp_initialize_and_tools_list_ro_vs_rw() {
        let paths = temp_paths("init");
        let ro_cfg = McpConfig {
            allow_write: false,
            allowed_services: BTreeSet::new(),
            expires_secs: None,
        };
        let now = Instant::now();

        let init = handle_jsonrpc_message(
            &paths,
            &ro_cfg,
            now,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "hakokeel");

        let list_ro = handle_jsonrpc_message(
            &paths,
            &ro_cfg,
            now,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .unwrap();
        let names_ro: Vec<&str> = list_ro["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names_ro.contains(&"hakokeel_status"));
        assert!(names_ro.contains(&"hakokeel_supabase_sql_read"));
        assert!(!names_ro.contains(&"hakokeel_service_restart"));
        assert!(!names_ro.contains(&"hakokeel_supabase_sql_write"));

        let rw_cfg = McpConfig {
            allow_write: true,
            allowed_services: BTreeSet::new(),
            expires_secs: None,
        };
        let list_rw = handle_jsonrpc_message(
            &paths,
            &rw_cfg,
            now,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        )
        .unwrap();
        let names_rw: Vec<&str> = list_rw["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names_rw.contains(&"hakokeel_service_restart"));
        assert!(names_rw.contains(&"hakokeel_supabase_backup"));
        assert!(names_rw.contains(&"hakokeel_supabase_sql_write"));

        let _ = fs::remove_dir_all(&paths.home);
    }

    #[test]
    fn test_mcp_write_denied_in_ro_and_service_scope_enforced_and_audited() {
        let paths = temp_paths("scope");
        let mut allowed = BTreeSet::new();
        allowed.insert("allowed-svc".to_string());
        let ro_cfg = McpConfig {
            allow_write: false,
            allowed_services: allowed,
            expires_secs: None,
        };
        let now = Instant::now();

        let denied_write = handle_jsonrpc_message(
            &paths,
            &ro_cfg,
            now,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"hakokeel_service_restart","arguments":{"service":"allowed-svc"}}}"#,
        )
        .unwrap();
        assert_eq!(denied_write["result"]["isError"], true);
        assert!(denied_write["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--allow-write"));

        let denied_svc = handle_jsonrpc_message(
            &paths,
            &ro_cfg,
            now,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"hakokeel_logs","arguments":{"service":"other-svc"}}}"#,
        )
        .unwrap();
        assert_eq!(denied_svc["result"]["isError"], true);
        assert!(denied_svc["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not in --allowed-services"));

        let audit = fs::read_to_string(audit_log_path(&paths)).unwrap();
        assert!(audit.contains("tool=hakokeel_service_restart outcome=denied"));
        assert!(audit.contains("tool=hakokeel_logs outcome=denied"));

        let _ = fs::remove_dir_all(&paths.home);
    }
}
