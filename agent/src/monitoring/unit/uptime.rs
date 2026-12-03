use std::fs;
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::monitoring::unit::proc_root;

pub fn parse_proc_uptime(s: &str) -> Option<u64> {
    let first = s.split_whitespace().next()?;
    let v: f64 = first.parse().ok()?;
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    Some(v as u64)
}

pub fn uptime_from_path(path: &Path) -> Result<u64, String> {
    if let Ok(data) = fs::read_to_string(path) {
        if let Some(up) = parse_proc_uptime(&data) {
            return Ok(up);
        }
    }
    fallback_uptime()
}

pub fn uptime() -> Result<u64, String> {
    #[cfg(target_os = "linux")]
    {
        // Prefer /proc/uptime over sysinfo(2): inside LXC/LXD containers lxcfs virtualizes /proc/uptime.
        let root = proc_root();
        uptime_from_path(&Path::new(&root).join("uptime"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        fallback_uptime()
    }
}

fn fallback_uptime() -> Result<u64, String> {
    #[cfg(target_os = "linux")]
    {
        let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
        if unsafe { libc::sysinfo(&mut info) } == 0 {
            let up = info.uptime as i64;
            if up >= 0 {
                return Ok(up as u64);
            }
        }
        Err("sysinfo uptime failed".to_string())
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "kern.boottime"])
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let sec = text
            .split("sec = ")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<i64>().ok())
            .ok_or_else(|| "parse kern.boottime failed".to_string())?;
        let now = chrono::Utc::now().timestamp();
        Ok(now.saturating_sub(sec).max(0) as u64)
    }

    #[cfg(windows)]
    {
        extern "system" {
            fn GetTickCount64() -> u64;
        }
        Ok(unsafe { GetTickCount64() } / 1000)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        Err("uptime unsupported on this platform".to_string())
    }
}
