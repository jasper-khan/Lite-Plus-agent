#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::monitoring::unit::proc_root;

#[derive(Debug, Clone, Copy, Default)]
pub struct LoadInfo {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

pub fn load() -> LoadInfo {
    #[cfg(target_os = "linux")]
    {
        let root = proc_root();
        if let Ok(content) = fs::read_to_string(Path::new(&root).join("loadavg")) {
            let mut parts = content.split_whitespace();
            let l1 = parts.next().and_then(|s| s.parse::<f64>().ok());
            let l5 = parts.next().and_then(|s| s.parse::<f64>().ok());
            let l15 = parts.next().and_then(|s| s.parse::<f64>().ok());
            if let (Some(load1), Some(load5), Some(load15)) = (l1, l5, l15) {
                return LoadInfo {
                    load1,
                    load5,
                    load15,
                };
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let mut avg = [0.0_f64; 3];
        let rc = unsafe { libc::getloadavg(avg.as_mut_ptr(), 3) };
        if rc == 3 {
            return LoadInfo {
                load1: avg[0],
                load5: avg[1],
                load15: avg[2],
            };
        }
    }

    LoadInfo::default()
}
