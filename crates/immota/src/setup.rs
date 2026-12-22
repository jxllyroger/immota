use crate::{fim, gate, guard};
use immota_core::{db, os};
use std::path::PathBuf;

pub async fn install_all() {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("immota"));
    println!("[SYS] Initializing database & default configuration...");
    if let Ok(conn) = db::open() {
        if db::get_config(&conn, "gate", "upstream", "").is_empty() {
            db::set_config(&conn, "gate", "upstream", "1.1.1.1:53");
        }
        db::set_config(&conn, "gate", "fallback", "auto");
        db::set_config(&conn, "wall", "target", "127.0.0.1:3000");
        db::set_config(&conn, "wall", "rpm", "60");
        gate::seed_defaults(&conn);
    }

    println!("[SYS] Syncing DNS blocklists...");
    let count = gate::update_lists().await;
    println!("[SYS] Loaded {} domains into blocklist.", count);

    println!("[SYS] Baselining critical system files...");
    fim::baseline_all();

    println!("[SYS] Registering background service & tray...");
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let dir = PathBuf::from(&home).join(".config/systemd/user");
            let _ = std::fs::create_dir_all(&dir);
            let unit = format!(
                "[Unit]\nDescription=Immota Security Daemon\nAfter=network.target\n\n\
                 [Service]\nType=simple\nExecStart={} daemon\nRestart=always\nRestartSec=2\n\n\
                 [Install]\nWantedBy=default.target\n",
                exe.display()
            );
            let _ = std::fs::write(dir.join("immota.service"), unit);
            for old in ["immota-dns.service","immota-wall.service","immota-ui.service","immota-fim.service","immota-fim.timer","immota-update.service","immota-update.timer","immota-gate.service"] { let _ = std::fs::remove_file(PathBuf::from(&home).join(".config/systemd/user").join(old)); }
            let _ = os::cmd("loginctl").args(["enable-linger", &std::env::var("USER").unwrap_or_default()]).status();
            let _ = os::cmd("systemctl").args(["--user", "daemon-reload"]).status();
            let _ = os::cmd("systemctl").args(["--user", "enable", "--now", "immota.service"]).status();
            let auto = PathBuf::from(&home).join(".config/autostart");
            if std::env::var("XDG_CURRENT_DESKTOP").is_ok() || auto.exists() {
                let _ = std::fs::create_dir_all(&auto);
                let dt = format!("[Desktop Entry]\nType=Application\nName=Immota Tray\nExec={} tray\nX-GNOME-Autostart-enabled=true\n", exe.display());
                let _ = std::fs::write(auto.join("immota-tray.desktop"), dt);
            }
            let _ = std::process::Command::new(&exe).arg("tray").spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let dir = PathBuf::from(&home).join("Library/LaunchAgents");
            let _ = std::fs::create_dir_all(&dir);
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://apple.com\">\n\
                 <plist version=\"1.0\"><dict><key>Label</key><string>com.immotatech.immota</string>\
                 <key>ProgramArguments</key><array><string>{}</string><string>daemon</string></array>\
                 <key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n",
                exe.display()
            );
            let p = dir.join("com.immotatech.immota.plist");
            let _ = std::fs::write(&p, plist);
            let _ = os::cmd("launchctl").args(["load", "-w"]).arg(&p).status();
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = os::cmd("schtasks").args(["/End", "/TN", r"Immota\immota"]).status();
        let ps = format!(
            "$a = New-ScheduledTaskAction -Execute '{}' -Argument 'daemon'; \
             $t = New-ScheduledTaskTrigger -AtLogOn; \
             $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); \
             Register-ScheduledTask -TaskName 'immota' -TaskPath '\\Immota\\' -Action $a -Trigger $t -Settings $s -RunLevel Highest -Force | Out-Null",
            exe.display().to_string().replace('\'', "''")
        );
        let reg_ok = os::cmd("powershell").args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]).status().map(|s| s.success()).unwrap_or(false);
        let run_ok = os::cmd("schtasks").args(["/Run", "/TN", r"Immota\immota"]).status().map(|s| s.success()).unwrap_or(false);
        if !reg_ok || !run_ok {
            eprintln!("[WARN] Scheduled task registration/start failed (run terminal as Administrator).");
        }
        let tray_cmd = format!("\"{}\" tray", exe.display());
        let _ = os::cmd("reg").args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "ImmotaTray", "/t", "REG_SZ", "/d", &tray_cmd, "/f"]).status();
        let _ = os::cmd(&exe).arg("tray").spawn();
    }

    println!("[SYS] Configuring system DNS to 127.0.0.1...");
    os::set_system_dns(true, "auto");
    println!("[SYS] Immota installed & active at http://127.0.0.1:8085");
}

pub fn uninstall_all() {
    let fb = db::open().map(|c| db::get_config(&c, "gate", "fallback", "auto")).unwrap_or_else(|_| "auto".into());
    os::set_system_dns(false, &fb);
    guard::flush_all();

    #[cfg(target_os = "linux")]
    if let Ok(home) = std::env::var("HOME") {
        let _ = os::cmd("systemctl").args(["--user", "disable", "--now", "immota.service"]).status();
        let _ = std::fs::remove_file(PathBuf::from(&home).join(".config/systemd/user/immota.service"));
        for old in ["immota-dns.service","immota-wall.service","immota-ui.service","immota-fim.service","immota-fim.timer","immota-update.service","immota-update.timer","immota-gate.service"] { let _ = std::fs::remove_file(PathBuf::from(&home).join(".config/systemd/user").join(old)); }
        let _ = os::cmd("loginctl").args(["disable-linger", &std::env::var("USER").unwrap_or_default()]).status();
        let _ = std::fs::remove_file(PathBuf::from(&home).join(".config/autostart/immota-tray.desktop"));
        let _ = os::cmd("systemctl").args(["--user", "daemon-reload"]).status();
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(&home).join("Library/LaunchAgents/com.immotatech.immota.plist");
        let _ = os::cmd("launchctl").args(["unload", "-w"]).arg(&p).status();
        let _ = std::fs::remove_file(&p);
    }
    #[cfg(target_os = "windows")]
    {
        let _ = os::cmd("schtasks").args(["/End", "/TN", r"Immota\immota"]).status();
        let _ = os::cmd("schtasks").args(["/Delete", "/TN", r"Immota\immota", "/F"]).status();
        let _ = os::cmd("schtasks").args(["/Delete", "/TN", "Immota", "/F"]).status();
        let _ = os::cmd("reg").args(["delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "ImmotaTray", "/f"]).status();
    }
    println!("[SYS] Immota services, DNS, and firewall rules cleanly removed.");
}