use clap::Parser;
use std::process::Command;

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
        let _ = Command::new("ss").args(["-tupn"]).status();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("netstat").args(["-ano"]).status();
    }
}
