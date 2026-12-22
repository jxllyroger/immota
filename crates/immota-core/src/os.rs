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
    if enable && !sinkhole_answers() {
        eprintln!("[ERR] Nothing is resolving on 127.0.0.1:53; system DNS left unchanged.");
        return;
    }
 if enable { if let Some(dns) = capture_dhcp_dns() { if let Ok(c) = crate::db::open() { crate::db::set_config(&c, "gate", "detected_upstream", &dns); } } }
    #[cfg(target_os = "linux")]
    {
        let Ok(out) = cmd("nmcli").args(["-t", "-f", "NAME", "connection", "show", "--active"]).output() else { return };
        for raw in String::from_utf8_lossy(&out.stdout).lines() {
            let name = raw.trim();
            if name.is_empty() || name == "lo" { continue; }
            if enable {
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.ignore-auto-dns", "yes"]).status();
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.dns", "127.0.0.1"]).status();
            } else if fallback == "auto" || fallback.is_empty() {
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.dns", ""]).status();
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.ignore-auto-dns", "no"]).status();
            } else {
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.ignore-auto-dns", "yes"]).status();
                let _ = cmd("nmcli").args(["con", "mod", name, "ipv4.dns", fallback]).status();
            }
            let _ = cmd("nmcli").args(["con", "up", name]).status();
        }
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
pub fn capture_dhcp_dns() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let out = cmd("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -and $_.ServerAddresses[0] -ne '127.0.0.1' } | Select-Object -First 1).ServerAddresses[0]",
            ])
            .output()
            .ok()?;
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !ip.is_empty() && ip != "127.0.0.1" {
            return Some(format!("{}:53", ip));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in txt.lines() {
                if let Some(ip) = line.trim().strip_prefix("nameserver ") {
                    let ip = ip.trim();
                    if !ip.starts_with("127.") && ip != "::1" {
                        return Some(format!("{}:53", ip));
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let out = cmd("scutil").args(["--dns"]).output().ok()?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(ip) = line.trim().strip_prefix("nameserver[0] :") {
                let ip = ip.trim();
                if !ip.starts_with("127.") && ip != "::1" {
                    return Some(format!("{}:53", ip));
                }
            }
        }
    }
    None
}

fn sinkhole_answers() -> bool {
    use std::net::UdpSocket;
    use std::time::Duration;
    // DNS query: example.com, type A
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else { return false };
    if sock.connect("127.0.0.1:53").is_err() || sock.set_read_timeout(Some(Duration::from_secs(1))).is_err() {
        return false;
    }
    let mut buf = [0u8; 4096];
    for _ in 0..8 {
        if sock.send(query).is_ok() {
            if let Ok(n) = sock.recv(&mut buf) {
                if n >= 12 && buf[..2] == query[..2] && buf[3] & 0x0f == 0 { return true; }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}
