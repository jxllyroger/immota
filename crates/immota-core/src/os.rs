use std::ffi::OsStr;
use std::process::{Command, Output};

pub fn cmd<S: AsRef<OsStr>>(prog: S) -> Command {
    let mut c = Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    let _ = &mut c;
    c
}

pub fn set_system_dns(enable: bool, fallback: &str) {
    #[cfg(target_os = "linux")]
    {
        let Ok(out) = cmd("nmcli").args(["-t", "-f", "NAME", "connection", "show", "--active"]).output() else { return };
        let name = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string();
        if name.is_empty() { return; }
        if enable {
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"]).status();
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", "127.0.0.1"]).status();
        } else if fallback == "auto" || fallback.is_empty() {
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", ""]).status();
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "no"]).status();
        } else {
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.ignore-auto-dns", "yes"]).status();
            let _ = cmd("nmcli").args(["con", "mod", &name, "ipv4.dns", fallback]).status();
        }
        let _ = cmd("nmcli").args(["con", "up", &name]).status();
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = cmd("networksetup").arg("-listallnetworkservices").output() else { return };
        for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
            let svc = line.trim();
            if svc.is_empty() || svc.starts_with('*') { continue; }
            if enable {
                let _ = cmd("networksetup").args(["-setdnsservers", svc, "127.0.0.1"]).status();
            } else if fallback == "auto" || fallback.is_empty() {
                let _ = cmd("networksetup").args(["-setdnsservers", svc, "empty"]).status();
            } else {
                let _ = cmd("networksetup").args(["-setdnsservers", svc, fallback]).status();
            }
        }
        let _ = cmd("dscacheutil").arg("-flushcache").status();
        let _ = cmd("killall").args(["-HUP", "mDNSResponder"]).status();
    }
    #[cfg(target_os = "windows")]
    {
        let Ok(out) = cmd("powershell")
            .args(["-NoProfile", "-Command", "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name"])
            .output() else { return };
        for iface in String::from_utf8_lossy(&out.stdout).lines().map(str::trim).filter(|s| !s.is_empty()) {
            if enable {
                let _ = cmd("netsh").args(["interface", "ip", "set", "dns", iface, "static", "127.0.0.1"]).status();
            } else if fallback == "auto" || fallback.is_empty() {
                let _ = cmd("netsh").args(["interface", "ip", "set", "dns", iface, "dhcp"]).status();
            } else {
                let _ = cmd("netsh").args(["interface", "ip", "set", "dns", iface, "static", fallback]).status();
            }
        }
        let _ = cmd("ipconfig").arg("/flushdns").status();
    }
}

pub fn apply_firewall_ban(ip: &str, ban: bool) -> bool {
    if ip.parse::<std::net::IpAddr>().is_err() { return false; }
    #[cfg(target_os = "linux")]
    {
        let op = if ban { vec!["-n", "/usr/sbin/ufw", "insert", "1", "deny", "from", ip] }
                 else { vec!["-n", "/usr/sbin/ufw", "delete", "deny", "from", ip] };
        cmd("sudo").args(&op).status().map(|s| s.success()).unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        let flag = if ban { "add" } else { "delete" };
        cmd("sudo").args(["-n", "/sbin/pfctl", "-t", "immota_bans", "-T", flag, ip])
            .status().map(|s| s.success()).unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        let rule = format!("ImmotaBan_{}", ip);
        if ban {
            cmd("netsh").args(["advfirewall", "firewall", "add", "rule", &format!("name={}", rule), "dir=in", "action=block", &format!("remoteip={}", ip)])
                .status().map(|s| s.success()).unwrap_or(false)
        } else {
            cmd("netsh").args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule)])
                .status().map(|s| s.success()).unwrap_or(false)
        }
    }
}

pub fn firewall_status() -> String {
    #[cfg(target_os = "linux")]
    let out: Result<Output, _> = cmd("sudo").args(["-n", "/usr/sbin/ufw", "status"]).output();
    #[cfg(target_os = "macos")]
    let out: Result<Output, _> = cmd("sudo").args(["-n", "/sbin/pfctl", "-t", "immota_bans", "-T", "show"]).output();
    #[cfg(target_os = "windows")]
    let out: Result<Output, _> = cmd("netsh").args(["advfirewall", "show", "allprofiles", "state"]).output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

pub fn active_sockets() -> String {
    #[cfg(target_os = "linux")]
    return cmd("ss").args(["-tupn"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    #[cfg(target_os = "macos")]
    return cmd("lsof").args(["-i", "-n", "-P"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    #[cfg(target_os = "windows")]
    return cmd("netstat").args(["-ano"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
}
