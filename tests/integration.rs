use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_home(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = PathBuf::from(format!("/tmp/bp-it-{}-{}", label, nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_supervisor_lifecycle_crash_recovery_and_systemctl_shim() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("life");

    // Start a worker that prints heartbeats forever.
    let out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args([
            "run",
            "test-worker",
            "--",
            "/bin/sh",
            "-c",
            "i=0; while true; do echo \"hb-$i\"; i=$((i+1)); sleep 1; done",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Wait for initial heartbeat.
    std::thread::sleep(Duration::from_millis(1200));

    let status_out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(payload["daemon_running"], true);
    assert_eq!(payload["daemon_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(payload["binary_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(payload["restart_required"], false);
    assert!(payload["daemon_pid"].as_u64().unwrap() > 0);
    let svc = &payload["services"][0];
    assert_eq!(svc["name"], "test-worker");
    assert_eq!(svc["state"], "running");
    let pid1 = svc["pid"].as_u64().unwrap() as i32;
    assert!(pid1 > 0);

    // Verify logs captured stdout.
    let logs_out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["logs", "test-worker", "-n", "10"])
        .output()
        .unwrap();
    let logs_text = String::from_utf8_lossy(&logs_out.stdout);
    assert!(
        logs_text.contains("hb-0"),
        "logs missing hb-0: {}",
        logs_text
    );

    // Simulate a crash (SIGKILL) and verify auto-restart.
    unsafe {
        libc::kill(pid1, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(3200));

    let status_after = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let payload2: serde_json::Value = serde_json::from_slice(&status_after.stdout).unwrap();
    let svc2 = &payload2["services"][0];
    assert_eq!(svc2["state"], "running");
    assert_eq!(svc2["restarts"].as_u64().unwrap(), 1);
    let pid2 = svc2["pid"].as_u64().unwrap() as i32;
    assert_ne!(pid1, pid2);

    // Test systemctl symlink shim in temp dir.
    let shim = home.join("systemctl");
    symlink(bin, &shim).unwrap();
    let sc_out = Command::new(&shim)
        .env("HAKOKEEL_HOME", &home)
        .args(["is-active", "test-worker.service"])
        .output()
        .unwrap();
    assert!(sc_out.status.success());
    assert_eq!(String::from_utf8_lossy(&sc_out.stdout).trim(), "active");

    let sc_status = Command::new(&shim)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "test-worker"])
        .output()
        .unwrap();
    assert!(sc_status.status.success());
    assert!(String::from_utf8_lossy(&sc_status.stdout).contains("active (running)"));

    // Clean shutdown.
    let down_out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output()
        .unwrap();
    assert!(down_out.status.success());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_crash_loop_backoff_hits_failed_and_recovers_on_manual_start() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("backoff");
    let cfg = r#"
[proxy]
enabled = false

[services.flaky]
command = "exit 1"
restart = "always"
restart_delay_ms = 100
max_restart_delay_ms = 200
max_restarts = 3
autostart = true
"#;
    fs::write(home.join("hakokeel.toml"), cfg).unwrap();

    let up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(
        up.status.success(),
        "up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    // Wait for 3 failures with 100ms + 200ms backoff (~0.3s + spawn overhead).
    let mut reached_failed = false;
    let mut restarts_at_failed = 0u64;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(150));
        let st = Command::new(bin)
            .env("HAKOKEEL_HOME", &home)
            .args(["status", "--json"])
            .output()
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        let svcs = &payload["services"];
        if svcs[0]["state"] == "failed" {
            reached_failed = true;
            restarts_at_failed = svcs[0]["restarts"].as_u64().unwrap();
            break;
        }
    }
    assert!(reached_failed, "service did not reach failed state");
    assert_eq!(restarts_at_failed, 2);

    // Wait longer to confirm daemon does NOT keep restarting a failed service.
    std::thread::sleep(Duration::from_millis(600));
    let st_later = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let payload_later: serde_json::Value = serde_json::from_slice(&st_later.stdout).unwrap();
    let svcs_later = &payload_later["services"];
    assert_eq!(svcs_later[0]["state"], "failed");
    assert_eq!(svcs_later[0]["restarts"].as_u64().unwrap(), 2);

    // systemctl shim is-active should report "failed" (exit 3).
    let shim = home.join("systemctl");
    symlink(bin, &shim).unwrap();
    let sc = Command::new(&shim)
        .env("HAKOKEEL_HOME", &home)
        .args(["is-active", "flaky"])
        .output()
        .unwrap();
    assert_eq!(sc.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&sc.stdout).trim(), "failed");

    // Fix the service, reload (should NOT auto-start a failed service), then start manually.
    let fixed_cfg = cfg.replace("exit 1", "sleep 30");
    fs::write(home.join("hakokeel.toml"), fixed_cfg).unwrap();
    let up2 = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(up2.status.success());

    let st_after_reload = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let payload_reload: serde_json::Value =
        serde_json::from_slice(&st_after_reload.stdout).unwrap();
    let svcs_reload = &payload_reload["services"];
    assert_eq!(
        svcs_reload[0]["state"], "failed",
        "reload must not auto-start a failed service"
    );

    let start_out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["start", "flaky"])
        .output()
        .unwrap();
    assert!(start_out.status.success());
    std::thread::sleep(Duration::from_millis(300));
    let st_fixed = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let payload_fixed: serde_json::Value = serde_json::from_slice(&st_fixed.stdout).unwrap();
    let svcs_fixed = &payload_fixed["services"];
    assert_eq!(svcs_fixed[0]["state"], "running");
    assert!(svcs_fixed[0]["pid"].as_u64().unwrap() > 0);

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_runtime_health_port_restarts_unhealthy_service() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("health");
    let marker = home.join("seen");
    let script = home.join("srv.py");

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    fs::write(
        &script,
        format!(
            r#"import os, socket, time
port = {port}
marker = {marker:?}
first = not os.path.exists(marker)
if first:
    open(marker, "w").write("1")
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(8)
if first:
    time.sleep(0.8)
    s.close()
    time.sleep(30)
else:
    while True:
        try:
            c, _ = s.accept()
            c.close()
        except OSError:
            break
"#,
            port = port,
            marker = marker.to_string_lossy()
        ),
    )
    .unwrap();

    let cfg = format!(
        r#"
[proxy]
enabled = false

[services.probe]
command = "exec python3 {}"
restart = "always"
restart_delay_ms = 200
health_port = {}
health_check_interval_secs = 1
health_check_retries = 2
health_start_grace_secs = 5
autostart = true
"#,
        script.display(),
        port
    );
    fs::write(home.join("hakokeel.toml"), cfg).unwrap();

    let up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(up.status.success());

    std::thread::sleep(Duration::from_millis(500));
    let st1 = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let payload1: serde_json::Value = serde_json::from_slice(&st1.stdout).unwrap();
    let svcs1 = &payload1["services"];
    let pid1 = svcs1[0]["pid"].as_u64().unwrap();

    let mut restarted = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(300));
        let st = Command::new(bin)
            .env("HAKOKEEL_HOME", &home)
            .args(["status", "--json"])
            .output()
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        let svcs = &payload["services"];
        if svcs[0]["restarts"].as_u64().unwrap_or(0) >= 1 && svcs[0]["state"] == "running" {
            let pid2 = svcs[0]["pid"].as_u64().unwrap();
            assert_ne!(pid1, pid2);
            restarted = true;
            break;
        }
    }
    assert!(
        restarted,
        "unhealthy service was not restarted by health probe"
    );

    let logs = fs::read_to_string(home.join("logs/probe.log")).unwrap_or_default();
    assert!(
        logs.contains("health check failed"),
        "expected health check failure log, got: {}",
        logs
    );

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_graceful_grandchild_sigterm_on_parent_exit() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("grandchild");
    let marker = home.join("caught.txt");

    let cmd_str = format!(
        "(trap 'echo caught-term > \"{}\"; exit 0' TERM; while true; do sleep 0.1; done) & sleep 0.3; exit 0",
        marker.display()
    );
    let out = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args([
            "run",
            "parent-exit",
            "--restart",
            "never",
            "--",
            "/bin/sh",
            "-c",
            &cmd_str,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut caught = false;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(150));
        if let Ok(text) = fs::read_to_string(&marker) {
            if text.trim() == "caught-term" {
                caught = true;
                break;
            }
        }
    }
    assert!(
        caught,
        "grandchild did not receive graceful SIGTERM before SIGKILL"
    );

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_up_missing_config_fails_and_allow_empty_succeeds() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("missing-cfg");

    let fail_up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(
        !fail_up.status.success(),
        "expected up without config to fail"
    );
    let stderr = String::from_utf8_lossy(&fail_up.stderr);
    assert!(
        stderr.contains("config file not found"),
        "unexpected stderr: {}",
        stderr
    );

    let ok_up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up", "--allow-empty"])
        .output()
        .unwrap();
    assert!(
        ok_up.status.success(),
        "up --allow-empty failed: {}",
        String::from_utf8_lossy(&ok_up.stderr)
    );

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_up_foreground_exits_cleanly_on_sigterm() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("foreground");
    fs::write(
        home.join("hakokeel.toml"),
        "[proxy]\nenabled = false\n\n[services.sleeper]\ncommand = \"sleep 30\"\nautostart = true\n",
    )
    .unwrap();

    let mut child = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up", "--foreground"])
        .spawn()
        .unwrap();

    let mut online = false;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        let st = Command::new(bin)
            .env("HAKOKEEL_HOME", &home)
            .args(["status", "--json"])
            .output()
            .unwrap();
        if st.status.success() {
            if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&st.stdout) {
                if payload["services"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|s| s["state"].as_str())
                    == Some("running")
                {
                    online = true;
                    break;
                }
            }
        }
    }
    assert!(online, "foreground daemon did not start sleeper service");

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let mut exited = None;
    for _ in 0..50 {
        if let Some(status) = child.try_wait().unwrap() {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = exited.expect("foreground daemon did not exit on SIGTERM");
    assert!(status.success(), "unexpected exit status: {:?}", status);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_env_file_injection_and_inline_override() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("envfile");
    let env_file = home.join("secrets.env");
    let out_file = home.join("captured.txt");
    fs::write(&env_file, "SECRET_A=from_file\nOVERRIDE_ME=file_val\n").unwrap();

    let cmd_str = format!(
        "echo \"$SECRET_A:$OVERRIDE_ME\" > \"{}\"; sleep 5",
        out_file.display()
    );
    let run = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args([
            "run",
            "envtest",
            "--env-file",
            "secrets.env",
            "--env",
            "OVERRIDE_ME=inline_val",
            "--",
            "/bin/sh",
            "-c",
            &cmd_str,
        ])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let mut captured = String::new();
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        if let Ok(s) = fs::read_to_string(&out_file) {
            if !s.trim().is_empty() {
                captured = s;
                break;
            }
        }
    }
    assert_eq!(captured.trim(), "from_file:inline_val");

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_home_unset_resolves_via_passwd_in_systemd_print() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let out = Command::new(bin)
        .env_remove("HOME")
        .env_remove("HAKOKEEL_HOME")
        .args(["systemd", "print"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "systemd print failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let unit = String::from_utf8_lossy(&out.stdout);
    assert!(unit.contains("Type=simple\n"), "unit:\n{}", unit);
    assert!(unit.contains("Environment=HOME=/"), "unit:\n{}", unit);
    assert!(
        unit.contains("/.hakokeel\n") && !unit.contains("/tmp/.hakokeel"),
        "expected passwd-resolved HOME/.hakokeel, got unit:\n{}",
        unit
    );
}

#[test]
fn test_dependency_order_ready_start_and_sigint_reverse_stop() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("dep-order");
    let events_file = home.join("events.log");

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let db_port = listener.local_addr().unwrap().port();
    drop(listener);

    let db_script = home.join("fake_db.py");
    fs::write(
        &db_script,
        format!(
            r#"import signal, socket, sys, time
events = {events:?}
def record(msg):
    with open(events, "a") as f:
        f.write(msg + "\n")
def on_int(signum, frame):
    record("db_stop_sigint")
    sys.exit(0)
signal.signal(signal.SIGINT, on_int)
time.sleep(0.4)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", {port}))
s.listen(8)
record("db_ready")
while True:
    time.sleep(0.2)
"#,
            events = events_file.to_string_lossy(),
            port = db_port
        ),
    )
    .unwrap();

    let app_script = home.join("fake_app.py");
    fs::write(
        &app_script,
        format!(
            r#"import signal, sys, time
events = {events:?}
def record(msg):
    with open(events, "a") as f:
        f.write(msg + "\n")
def on_term(signum, frame):
    record("app_stop_sigterm")
    sys.exit(0)
signal.signal(signal.SIGTERM, on_term)
record("app_started")
while True:
    time.sleep(0.2)
"#,
            events = events_file.to_string_lossy()
        ),
    )
    .unwrap();

    // Name `aaa-app` lexicographically BEFORE `zzz-db` so only depends_on can enforce ordering.
    let cfg = format!(
        r#"
[proxy]
enabled = false

[services.aaa-app]
command = "exec python3 {app}"
depends_on = ["zzz-db"]
restart = "never"
autostart = true

[services.zzz-db]
command = "exec python3 {db}"
health_port = {port}
health_check_interval_secs = 1
health_start_grace_secs = 10
stop_signal = "SIGINT"
stop_timeout_secs = 5
restart = "never"
autostart = true
"#,
        app = app_script.display(),
        db = db_script.display(),
        port = db_port
    );
    fs::write(home.join("hakokeel.toml"), cfg).unwrap();

    let up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(
        up.status.success(),
        "up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    // Wait for zzz-db to report ready=true AND aaa-app Python process to finish startup.
    let mut ready_seen = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(150));
        let st = Command::new(bin)
            .env("HAKOKEEL_HOME", &home)
            .args(["status", "--json"])
            .output()
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        let events_now = fs::read_to_string(&events_file).unwrap_or_default();
        if let Some(arr) = payload["services"].as_array() {
            let db_ok = arr
                .iter()
                .any(|s| s["name"] == "zzz-db" && s["ready"] == true);
            let app_ok = arr
                .iter()
                .any(|s| s["name"] == "aaa-app" && s["state"] == "running");
            if db_ok && app_ok && events_now.contains("app_started") {
                ready_seen = true;
                break;
            }
        }
    }
    assert!(ready_seen, "expected zzz-db ready=true and aaa-app started");

    let down = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output()
        .unwrap();
    assert!(down.status.success());

    let events: Vec<String> = fs::read_to_string(&events_file)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        events,
        vec![
            "db_ready".to_string(),
            "app_started".to_string(),
            "app_stop_sigterm".to_string(),
            "db_stop_sigint".to_string(),
        ],
        "unexpected lifecycle event order: {:?}",
        events
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_stop_timeout_escalates_to_sigkill_and_logs() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("sigkill-log");

    let cfg = r#"
[proxy]
enabled = false

[services.stubborn]
command = "trap '' TERM; while true; do sleep 0.2; done"
restart = "never"
stop_timeout_secs = 1
autostart = true
"#;
    fs::write(home.join("hakokeel.toml"), cfg).unwrap();

    let up = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["up"])
        .output()
        .unwrap();
    assert!(up.status.success());
    std::thread::sleep(Duration::from_millis(300));

    let stop = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["stop", "stubborn"])
        .output()
        .unwrap();
    assert!(stop.status.success());

    let logs = fs::read_to_string(home.join("logs/stubborn.log")).unwrap_or_default();
    assert!(
        logs.contains("escalating to SIGKILL"),
        "expected SIGKILL escalation log, got:\n{}",
        logs
    );

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_mcp_stdio_roundtrip_and_audit_log() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("mcp-e2e");

    let mut child = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"hakokeel_status","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"hakokeel_service_restart","arguments":{{"service":"foo"}}}}}}"#
        )
        .unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "hakokeel");
    assert!(lines[1]["result"]["tools"].as_array().unwrap().len() >= 6);
    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["isError"], true);

    let audit = fs::read_to_string(home.join("mcp-audit.log")).unwrap();
    assert!(audit.contains("tool=hakokeel_status outcome=ok"));
    assert!(audit.contains("tool=hakokeel_service_restart outcome=denied"));

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn test_run_existing_name_protection_and_replace_flow() {
    let bin = env!("CARGO_BIN_EXE_hakokeel");
    let home = temp_home("run-protect");

    // 1. Register and start `sample`
    let r1 = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "sample", "--", "sleep", "600"])
        .output()
        .unwrap();
    assert!(
        r1.status.success(),
        "initial run failed: {}",
        String::from_utf8_lossy(&r1.stderr)
    );
    std::thread::sleep(Duration::from_millis(300));

    let st1 = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let p1: serde_json::Value = serde_json::from_slice(&st1.stdout).unwrap();
    let pid1 = p1["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "sample")
        .unwrap()["pid"]
        .as_u64()
        .unwrap();

    // 2. Identical re-run succeeds without modifying config or PID.
    let r_same = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "sample", "--", "sleep", "600"])
        .output()
        .unwrap();
    assert!(r_same.status.success());
    let same_out = String::from_utf8_lossy(&r_same.stdout);
    assert!(
        same_out.contains("unchanged"),
        "unexpected output: {}",
        same_out
    );

    // 3. Different command/env without --replace must fail and preserve original definition
    //    without leaking command arguments or secret env values (Issue #7).
    let arg_sentinel = "sentinel_arg_do_not_leak";
    let env_sentinel = "sentinel_secret_do_not_leak";
    let r_conflict = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args([
            "run",
            "sample",
            "--env",
            &format!("MY_SECRET={}", env_sentinel),
            "--",
            "sh",
            "-c",
            &format!("sleep 900 # {}", arg_sentinel),
        ])
        .output()
        .unwrap();
    assert!(!r_conflict.status.success());
    let conflict_err = String::from_utf8_lossy(&r_conflict.stderr);
    assert!(conflict_err.contains("already exists"));
    assert!(conflict_err.contains("command"));
    assert!(conflict_err.contains("env[MY_SECRET]"));
    assert!(!conflict_err.contains(arg_sentinel));
    assert!(!conflict_err.contains(env_sentinel));

    let toml_after_conflict = fs::read_to_string(home.join("hakokeel.toml")).unwrap();
    assert!(toml_after_conflict.contains("sleep 600"));
    assert!(!toml_after_conflict.contains(arg_sentinel));
    assert!(!toml_after_conflict.contains("stop_timeout_secs"));

    // 4. With --replace, config updates while keeping existing running PID intact (restart pending).
    let r_replace = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "sample", "--replace", "--", "sleep", "900"])
        .output()
        .unwrap();
    assert!(
        r_replace.status.success(),
        "replace failed: {}",
        String::from_utf8_lossy(&r_replace.stderr)
    );
    let rep_out = String::from_utf8_lossy(&r_replace.stdout);
    assert!(
        rep_out.contains("restart pending"),
        "unexpected output: {}",
        rep_out
    );

    let toml_after_replace = fs::read_to_string(home.join("hakokeel.toml")).unwrap();
    assert!(toml_after_replace.contains("sleep 900"));

    let st2 = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let p2: serde_json::Value = serde_json::from_slice(&st2.stdout).unwrap();
    let pid2 = p2["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "sample")
        .unwrap()["pid"]
        .as_u64()
        .unwrap();
    assert_eq!(
        pid1, pid2,
        "existing running service PID must not change on --replace"
    );

    // 4b. Re-running with the newly saved definition while old PID is still alive must
    //     continue surfacing `restart pending` (Issue #8).
    let r_retry = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "sample", "--", "sleep", "900"])
        .output()
        .unwrap();
    assert!(r_retry.status.success());
    let retry_out = String::from_utf8_lossy(&r_retry.stdout);
    assert!(
        retry_out.contains("restart pending"),
        "expected restart pending to persist until restarted, got: {}",
        retry_out
    );

    // 4c. After `hakokeel restart sample`, PID changes and `restart pending` clears.
    let r_restart = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["restart", "sample"])
        .output()
        .unwrap();
    assert!(r_restart.status.success());
    std::thread::sleep(Duration::from_millis(250));

    let r_after_restart = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "sample", "--", "sleep", "900"])
        .output()
        .unwrap();
    assert!(r_after_restart.status.success());
    let after_out = String::from_utf8_lossy(&r_after_restart.stdout);
    assert!(
        !after_out.contains("restart pending"),
        "restart pending should clear after restart, got: {}",
        after_out
    );
    assert!(
        after_out.contains("runtime definition match not verified"),
        "expected explicit unverified note, got: {}",
        after_out
    );

    // 5. Adding a second service produces 0 changes to existing service & omits default stop_timeout_secs.
    let r_other = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["run", "other", "--", "sleep", "600"])
        .output()
        .unwrap();
    assert!(r_other.status.success());
    let other_out = String::from_utf8_lossy(&r_other.stdout);
    assert!(
        other_out.contains("other 1 service(s): 0 changes"),
        "unexpected output: {}",
        other_out
    );
    let toml_final = fs::read_to_string(home.join("hakokeel.toml")).unwrap();
    assert!(!toml_final.contains("stop_timeout_secs"));

    let _ = Command::new(bin)
        .env("HAKOKEEL_HOME", &home)
        .args(["down"])
        .output();
    let _ = fs::remove_dir_all(&home);
}
