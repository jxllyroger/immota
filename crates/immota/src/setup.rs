use immota_core::{core_db_path, get_config, open_core_db, service_ctl, set_config};
use std::path::PathBuf;
use std::process::Command;

fn bin_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn run_setup() -> Result<(), Box<dyn std::error::Error>> {
    let dir = bin_dir();
    let conn = open_core_db(&core_db_path())?;
    if get_config(&conn, "gate", "upstream", "").is_empty() {
        set_config(&conn, "gate", "upstream", "1.1.1.1:53");
    }
    set_config(&conn, "gate", "fallback", "auto");
    set_config(&conn, "wall", "target", "127.0.0.1:3000");
    set_config(&conn, "wall", "rpm", "60");

    let gate_bin = dir.join(if cfg!(windows) { "immota-gate.exe" } else { "immota-gate" });
    let fim_bin = dir.join(if cfg!(windows) { "immota-fim.exe" } else { "immota-fim" });

    let _ = Command::new(&gate_bin).arg("init").status();
    let _ = Command::new(&fim_bin).arg("init").status();

    #[cfg(target_os = "linux")]
    setup_linux(&dir)?;

    #[cfg(target_os = "windows")]
    setup_windows(&dir)?;

    let mut dns_cmd = Command::new(&gate_bin);
    dns_cmd.args(["sysdns", "on"]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        dns_cmd.creation_flags(0x08000000);
    }
    let _ = dns_cmd.status();
    println!("[SYS] Immota setup complete across all modules.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn setup_linux(dir: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let home = std::env::var("HOME")?;
    let unit_dir = PathBuf::from(&home).join(".config/systemd/user");
    std::fs::create_dir_all(&unit_dir)?;
    let d = dir.display();

    let units = [
        ("immota-dns.service", format!(
            "[Unit]\nDescription=Immota Outbound DNS Sinkhole\nAfter=network.target\n\n\
             [Service]\nType=simple\nExecStart={d}/immota-gate dns --bind 127.0.0.1:53\nExecReload=/bin/kill -HUP $MAINPID\n\
             Restart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=default.target\n"
        )),
        ("immota-wall.service", format!(
            "[Unit]\nDescription=Immota Inbound WAF & IPS\nAfter=network.target\n\n\
             [Service]\nType=simple\nExecStart={d}/immota-wall\n\
             Restart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=default.target\n"
        )),
        ("immota-ui.service", format!(
            "[Unit]\nDescription=Immota Unified Control Plane\nAfter=network.target\n\n\
             [Service]\nType=simple\nExecStart={d}/immota ui --bind 127.0.0.1:8085\n\
             Restart=always\nRestartSec=1\n\n[Install]\nWantedBy=default.target\n"
        )),
        ("immota-fim.service", format!(
            "[Unit]\nDescription=Immota File Integrity Scan\n\n\
             [Service]\nType=oneshot\nExecStart={d}/immota-fim scan\n"
        )),
        ("immota-fim.timer",
            "[Unit]\nDescription=Hourly Immota FIM Scan\n\n\
             [Timer]\nOnBootSec=5min\nOnUnitActiveSec=1h\n\n[Install]\nWantedBy=timers.target\n".into()
        ),
        ("immota-update.service", format!(
            "[Unit]\nDescription=Immota Gate Blocklist Update\n\n\
             [Service]\nType=oneshot\nExecStart={d}/immota-gate update\n"
        )),
        ("immota-update.timer",
            "[Unit]\nDescription=Daily Immota Blocklist Update\n\n\
             [Timer]\nOnBootSec=10min\nOnUnitActiveSec=24h\n\n[Install]\nWantedBy=timers.target\n".into()
        ),
    ];

    for (name, body) in units {
        std::fs::write(unit_dir.join(name), body)?;
    }

    let autostart = PathBuf::from(&home).join(".config/autostart");
    if std::env::var("XDG_CURRENT_DESKTOP").is_ok() || autostart.exists() {
        let _ = std::fs::create_dir_all(&autostart);
        let dt = format!("[Desktop Entry]\nType=Application\nName=Immota Tray\nExec={d}/immota-tray\nX-GNOME-Autostart-enabled=true\n");
        let _ = std::fs::write(autostart.join("immota-tray.desktop"), dt);
    }
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
    for svc in ["immota-dns.service", "immota-wall.service", "immota-ui.service", "immota-fim.timer", "immota-update.timer"] {
        service_ctl("enable", svc);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn setup_windows(dir: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let d = dir.display();
    let tasks = [
        ("immota-dns", format!("{d}\\immota-gate.exe"), "dns --bind 127.0.0.1:53", "ONLOGON"),
        ("immota-wall", format!("{d}\\immota-wall.exe"), "", "ONLOGON"),
        ("immota-ui", format!("{d}\\immota.exe"), "ui --bind 127.0.0.1:8085", "ONLOGON"),
        ("immota-fim", format!("{d}\\immota-fim.exe"), "scan", "HOURLY"),
        ("immota-update", format!("{d}\\immota-gate.exe"), "update", "DAILY"),
    ];
    for (name, exe, args, sched) in tasks {
        let act = if args.is_empty() {
            format!("New-ScheduledTaskAction -Execute '{}'", exe.replace('\'', "''"))
        } else {
            format!("New-ScheduledTaskAction -Execute '{}' -Argument '{}'", exe.replace('\'', "''"), args.replace('\'', "''"))
        };
        let trig = match sched {
            "ONLOGON" => "New-ScheduledTaskTrigger -AtLogOn",
            "HOURLY" => "New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours 1)",
            _ => "New-ScheduledTaskTrigger -Daily -At 3am",
        };
        let ps = format!(
            "$a = {act}; $t = {trig}; \
             $st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); \
             Register-ScheduledTask -TaskName '{name}' -TaskPath '\\Immota\\' -Action $a -Trigger $t -Settings $st -RunLevel Highest -Force | Out-Null"
        );
        let _ = Command::new("powershell").args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]).status();
        if sched == "ONLOGON" {
            service_ctl("start", name);
        }
    }
    let tray_cmd = format!("\"{d}\\immota-tray.exe\"");
    let _ = Command::new("reg")
        .args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "ImmotaTray", "/t", "REG_SZ", "/d", &tray_cmd, "/f"])
        .status();
    Ok(())
}