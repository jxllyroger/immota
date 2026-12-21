use clap::Parser;

#[derive(Parser)]
#[command(name = "immota-audit", version, about = "Immota Socket Auditor")]
struct Cli {
    /// Refresh live every 2 seconds
    #[arg(short, long)]
    watch: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    loop {
        if cli.watch {
            print!("\x1B[2J\x1B[1;1H");
        }
        println!("[SYS] IMMOTA-AUDIT // ACTIVE SOCKETS & PROCESSES\n");
        dump_sockets();
        if !cli.watch {
            break;
        }
        println!("\n[SYS] Watching live (Ctrl+C to exit)...");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    Ok(())
}

fn dump_sockets() {
    #[cfg(target_os = "linux")]
    {
        let _ = silent_cmd("ss").args(["-tupn"]).status();
    }
    #[cfg(target_os = "windows")]
    {
        use std::collections::HashMap;
        let mut pids = HashMap::new();
        if let Ok(out) = silent_cmd("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() >= 2 {
                    let name = parts[0].trim_matches('"').to_string();
                    let pid = parts[1].trim_matches('"').to_string();
                    pids.insert(pid, name);
                }
            }
        }
        if let Ok(out) = silent_cmd("netstat").args(["-ano"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trim = line.trim();
                if trim.starts_with("TCP") || trim.starts_with("UDP") {
                    if let Some(pid) = trim.split_whitespace().last() {
                        let proc_name = pids.get(pid).map(|s| s.as_str()).unwrap_or("-");
                        println!("{:<72} [{}]", trim, proc_name);
                        continue;
                    }
                }
                println!("{}", line);
            }
        }
    }
}

fn silent_cmd<S: AsRef<std::ffi::OsStr>>(prog: S) -> std::process::Command {
    let c = std::process::Command::new(prog);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    c
}
