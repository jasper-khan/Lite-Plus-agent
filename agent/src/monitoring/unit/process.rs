#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;

pub fn process_count() -> i32 {
    #[cfg(target_os = "linux")]
    {
        let mut proc_dir = "/proc".to_string();
        let hp = crate::cmd::flags::global().host_proc;
        if !hp.is_empty() && Path::new(&hp).is_dir() {
            proc_dir = hp;
        }
        let Ok(entries) = fs::read_dir(proc_dir) else {
            return 0;
        };
        let mut count = 0i32;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.parse::<i64>().is_ok() {
                    count += 1;
                }
            }
        }
        count
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(out) = std::process::Command::new("ps").arg("-A").output() else {
            return 0;
        };
        let lines = String::from_utf8_lossy(&out.stdout).lines().count();
        lines.saturating_sub(1) as i32
    }

    #[cfg(target_os = "freebsd")]
    {
        let Ok(out) = std::process::Command::new("ps").arg("-ax").output() else {
            return 0;
        };
        let lines = String::from_utf8_lossy(&out.stdout).lines().count();
        lines.saturating_sub(1) as i32
    }

    #[cfg(windows)]
    {
        extern "system" {
            fn K32EnumProcesses(
                lpid_process: *mut u32,
                cb: u32,
                lpcb_needed: *mut u32,
            ) -> i32;
        }
        let mut pids = vec![0u32; 4096];
        let mut needed: u32 = 0;
        let ok = unsafe {
            K32EnumProcesses(
                pids.as_mut_ptr(),
                (pids.len() * std::mem::size_of::<u32>()) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return 0;
        }
        let count = (needed as usize / 4).min(pids.len());
        count as i32
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        0
    }
}
