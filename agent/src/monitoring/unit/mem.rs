use std::fs;
use std::path::Path;
use std::process::Command;

use crate::cmd::flags;
use crate::monitoring::unit::proc_root;
use crate::runtimeconfig;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RamInfo {
    pub total: u64,
    pub used: u64,
    pub mode: String,
}

pub type SwapInfo = RamInfo;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcMeminfo {
    pub mem_total: u64,
    pub mem_free: u64,
    pub mem_available: u64,
    pub buffers: u64,
    pub cached: u64,
    pub swap_total: u64,
    pub swap_free: u64,
    pub swap_cached: u64,
    pub shmem: u64,
    pub sreclaimable: u64,
    pub zswap: u64,
    pub zswapped: u64,
}

pub fn parse_proc_meminfo(content: &str) -> ProcMeminfo {
    let mut info = ProcMeminfo::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(raw_key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            continue;
        };
        let Ok(kb) = val_str.parse::<u64>() else {
            continue;
        };
        let val = kb.saturating_mul(1024);
        match raw_key.trim_end_matches(':') {
            "MemTotal" => info.mem_total = val,
            "MemFree" => info.mem_free = val,
            "MemAvailable" => info.mem_available = val,
            "Buffers" => info.buffers = val,
            "Cached" => info.cached = val,
            "SwapTotal" => info.swap_total = val,
            "SwapFree" => info.swap_free = val,
            "SwapCached" => info.swap_cached = val,
            "Shmem" => info.shmem = val,
            "SReclaimable" => info.sreclaimable = val,
            "Zswap" => info.zswap = val,
            "Zswapped" => info.zswapped = val,
            _ => {}
        }
    }
    info
}

pub fn read_proc_meminfo() -> Result<ProcMeminfo, String> {
    let root = proc_root();
    let content = fs::read_to_string(Path::new(&root).join("meminfo"))
        .map_err(|e| format!("read /proc/meminfo: {e}"))?;
    Ok(parse_proc_meminfo(&content))
}

pub fn calc_mem_htop_like(info: &ProcMeminfo) -> RamInfo {
    let mut raminfo = RamInfo {
        total: 0,
        used: 0,
        mode: "htoplike".to_string(),
    };
    if info.mem_total == 0 {
        return raminfo;
    }
    raminfo.total = info.mem_total;
    let used_diff = info
        .mem_free
        .saturating_add(info.cached)
        .saturating_add(info.sreclaimable)
        .saturating_add(info.buffers);
    if info.mem_total >= used_diff {
        raminfo.used = info.mem_total - used_diff;
    } else {
        raminfo.used = info.mem_total.saturating_sub(info.mem_free);
    }
    raminfo.used = raminfo.used.saturating_add(info.shmem);
    raminfo
}

pub fn get_mem_htop_like() -> RamInfo {
    if cfg!(target_os = "linux") {
        if let Ok(info) = read_proc_meminfo() {
            if info.mem_total > 0 {
                return calc_mem_htop_like(&info);
            }
        }
    }
    RamInfo {
        total: 0,
        used: 0,
        mode: "htoplike".to_string(),
    }
}

struct VirtualMemoryStats {
    total: u64,
    free: u64,
    available: u64,
}

fn read_virtual_memory() -> Option<VirtualMemoryStats> {
    #[cfg(target_os = "linux")]
    {
        let info = read_proc_meminfo().ok()?;
        let available = if info.mem_available > 0 {
            info.mem_available
        } else {
            info.mem_free
                .saturating_add(info.buffers)
                .saturating_add(info.cached)
        };
        Some(VirtualMemoryStats {
            total: info.mem_total,
            free: info.mem_free,
            available,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let total = Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())?;
        let vm = Command::new("vm_stat").output().ok()?;
        let text = String::from_utf8_lossy(&vm.stdout);
        let page_size = text
            .lines()
            .next()
            .and_then(|l| l.split("page size of ").nth(1))
            .and_then(|s| s.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(4096);
        let mut free_pages = 0u64;
        let mut inactive_pages = 0u64;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let n = v.trim().trim_end_matches('.').parse::<u64>().unwrap_or(0);
                match k.trim() {
                    "Pages free" => free_pages = n,
                    "Pages inactive" => inactive_pages = n,
                    _ => {}
                }
            }
        }
        let free = free_pages.saturating_mul(page_size);
        let available = free_pages
            .saturating_add(inactive_pages)
            .saturating_mul(page_size);
        Some(VirtualMemoryStats {
            total,
            free,
            available,
        })
    }

    #[cfg(target_os = "freebsd")]
    {
        let total = Command::new("sysctl")
            .args(["-n", "hw.physmem"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())?;
        let page_size = Command::new("sysctl")
            .args(["-n", "hw.pagesize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .unwrap_or(4096);
        let free_pages = Command::new("sysctl")
            .args(["-n", "vm.stats.vm.v_free_count"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .unwrap_or(0);
        let inactive_pages = Command::new("sysctl")
            .args(["-n", "vm.stats.vm.v_inactive_count"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .unwrap_or(0);
        let free = free_pages.saturating_mul(page_size);
        let available = free_pages
            .saturating_add(inactive_pages)
            .saturating_mul(page_size);
        Some(VirtualMemoryStats {
            total,
            free,
            available,
        })
    }

    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
            Some(VirtualMemoryStats {
                total: st.ull_total_phys,
                free: st.ull_avail_phys,
                available: st.ull_avail_phys,
            })
        } else {
            None
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        None
    }
}

pub fn get_mem_gopsutil() -> RamInfo {
    let mut raminfo = RamInfo {
        total: 0,
        used: 0,
        mode: "gopsutil".to_string(),
    };
    if let Some(v) = read_virtual_memory() {
        raminfo.total = v.total;
        raminfo.used = v.total.saturating_sub(v.available);
    }
    raminfo
}

pub fn call_free() -> RamInfo {
    let mut raminfo = RamInfo {
        total: 0,
        used: 0,
        mode: "callFree".to_string(),
    };
    if !(cfg!(target_os = "linux") || cfg!(target_os = "freebsd")) {
        return raminfo;
    }
    let Ok(out) = Command::new("free").arg("-b").output() else {
        return raminfo;
    };
    if !out.status.success() {
        return raminfo;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        if line.starts_with("Mem:") {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 {
                if let Ok(total) = fields[1].parse::<u64>() {
                    raminfo.total = total;
                }
                if let Ok(used) = fields[2].parse::<u64>() {
                    raminfo.used = used;
                }
            }
            break;
        }
    }
    raminfo
}

pub fn ram() -> RamInfo {
    if runtimeconfig::memory_include_cache() {
        let Some(v) = read_virtual_memory() else {
            return RamInfo::default();
        };
        return RamInfo {
            total: v.total,
            used: v.total.saturating_sub(v.free),
            mode: "includeCache".to_string(),
        };
    }

    if flags::global().memory_report_raw_used {
        return get_mem_htop_like();
    }

    if cfg!(target_os = "linux") {
        let h = get_mem_htop_like();
        if h.total > 0 {
            return h;
        }
    }

    get_mem_gopsutil()
}

pub fn parse_macos_swapusage(output: &str) -> (u64, u64) {
    // Example: "total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)"
    let parse_size = |tok: &str| -> u64 {
        let s = tok.trim().trim_end_matches(',');
        if s.is_empty() {
            return 0;
        }
        let (num_str, mult) = match s.as_bytes().last().copied() {
            Some(b'K' | b'k') => (&s[..s.len() - 1], 1024.0_f64),
            Some(b'M' | b'm') => (&s[..s.len() - 1], 1024.0_f64 * 1024.0),
            Some(b'G' | b'g') => (&s[..s.len() - 1], 1024.0_f64 * 1024.0 * 1024.0),
            Some(b'T' | b't') => (&s[..s.len() - 1], 1024.0_f64 * 1024.0 * 1024.0 * 1024.0),
            Some(b'B' | b'b') => (&s[..s.len() - 1], 1.0_f64),
            _ => (s, 1.0_f64),
        };
        let Ok(v) = num_str.trim().parse::<f64>() else {
            return 0;
        };
        if !v.is_finite() || v <= 0.0 {
            return 0;
        }
        (v * mult) as u64
    };

    let tokens: Vec<&str> = output.split_whitespace().collect();
    let mut total = 0u64;
    let mut used = 0u64;
    let mut i = 0usize;
    while i + 2 < tokens.len() {
        if tokens[i] == "total" && tokens[i + 1] == "=" {
            total = parse_size(tokens[i + 2]);
            i += 3;
        } else if tokens[i] == "used" && tokens[i + 1] == "=" {
            used = parse_size(tokens[i + 2]);
            i += 3;
        } else {
            i += 1;
        }
    }
    (total, used)
}

pub fn parse_freebsd_swapinfo(output: &str) -> (u64, u64) {
    // Example:
    // Device          1K-blocks     Used    Avail Capacity
    // /dev/ada0p3       2097152   524288  1572864    25%
    let mut total = 0u64;
    let mut used = 0u64;
    for line in output.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[0].eq_ignore_ascii_case("Total") {
            continue;
        }
        let Ok(blocks_k) = fields[1].parse::<u64>() else {
            continue;
        };
        let Ok(used_k) = fields[2].parse::<u64>() else {
            continue;
        };
        total = total.saturating_add(blocks_k.saturating_mul(1024));
        used = used.saturating_add(used_k.saturating_mul(1024));
    }
    (total, used)
}

pub fn swap() -> SwapInfo {
    let mut swapinfo = SwapInfo::default();
    #[cfg(target_os = "linux")]
    {
        if let Ok(info) = read_proc_meminfo() {
            swapinfo.total = info.swap_total;
            let deductions = info.swap_free.saturating_add(info.swap_cached);
            if info.swap_total >= deductions {
                swapinfo.used = info.swap_total - deductions;
            } else {
                swapinfo.used = info.swap_total.saturating_sub(info.swap_free);
            }
            return swapinfo;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("sysctl").args(["-n", "vm.swapusage"]).output() {
            if out.status.success() {
                let (total, used) = parse_macos_swapusage(&String::from_utf8_lossy(&out.stdout));
                swapinfo.total = total;
                swapinfo.used = used;
            }
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        if let Ok(out) = Command::new("swapinfo").arg("-k").output() {
            if out.status.success() {
                let (total, used) = parse_freebsd_swapinfo(&String::from_utf8_lossy(&out.stdout));
                swapinfo.total = total;
                swapinfo.used = used;
            }
        }
    }

    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
            swapinfo.total = st.ull_total_page_file.saturating_sub(st.ull_total_phys);
            let page_used = st.ull_total_page_file.saturating_sub(st.ull_avail_page_file);
            let phys_used = st.ull_total_phys.saturating_sub(st.ull_avail_phys);
            swapinfo.used = page_used.saturating_sub(phys_used);
        }
    }

    swapinfo
}
