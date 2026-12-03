use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

#[cfg(target_os = "linux")]
use crate::monitoring::unit::proc_root;
use crate::monitoring::unit::TtlCache;
use crate::utils::go_arch;

#[derive(Debug, Clone, Default)]
pub struct CpuInfo {
    pub cpu_name: String,
    pub cpu_architecture: String,
    pub cpu_cores: i32,
    pub cpu_physical_cores: i32,
    pub cpu_usage: f64,
}

static CPU_STATIC_CACHE: TtlCache<CpuInfo> = TtlCache::new();

#[derive(Debug, Clone, Copy, Default)]
struct CpuTimesSample {
    busy: u64,
    total: u64,
}

static LAST_CPU_SAMPLE: Mutex<Option<CpuTimesSample>> = Mutex::new(None);

pub fn cpu() -> CpuInfo {
    let mut info = cpu_static_info();
    if let Some(pct) = read_cpu_percent() {
        info.cpu_usage = pct;
    }
    info
}

pub fn cpu_static_info() -> CpuInfo {
    CPU_STATIC_CACHE.get(Duration::ZERO, read_cpu_static_info)
}

pub fn reset_cpu_cache_for_test() {
    CPU_STATIC_CACHE.reset();
}

fn read_cpu_static_info() -> CpuInfo {
    let logical = std::thread::available_parallelism()
        .map(|n| n.get() as i32)
        .unwrap_or(1)
        .max(1);

    let mut info = CpuInfo {
        cpu_name: "Unknown".to_string(),
        cpu_architecture: go_arch().to_string(),
        cpu_cores: logical,
        cpu_physical_cores: 0, // 0 means unknown/not reported, matching Go baseline
        cpu_usage: 0.0,
    };

    #[cfg(target_os = "linux")]
    {
        let root = proc_root();
        let path = Path::new(&root).join("cpuinfo");
        if let Ok(content) = fs::read_to_string(path) {
            let parsed = parse_linux_cpuinfo(&content);
            if !parsed.name.is_empty() {
                info.cpu_name = parsed.name;
            }
            if parsed.logical_cores > 0 {
                info.cpu_cores = parsed.logical_cores;
            }
            if parsed.physical_cores > 0 {
                info.cpu_physical_cores = parsed.physical_cores;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                info.cpu_name = s;
            }
        }
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.physicalcpu"])
            .output()
        {
            if let Ok(n) = String::from_utf8_lossy(&out.stdout).trim().parse::<i32>() {
                if n > 0 {
                    info.cpu_physical_cores = n;
                }
            }
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.model"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                info.cpu_name = s;
            }
        }
        if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "kern.smp.cores"])
            .output()
        {
            if let Ok(n) = String::from_utf8_lossy(&out.stdout).trim().parse::<i32>() {
                if n > 0 {
                    info.cpu_physical_cores = n;
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Ok(out) = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                "/v",
                "ProcessorNameString",
            ])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some((_, rest)) = line.split_once("REG_SZ") {
                    let s = rest.trim();
                    if !s.is_empty() {
                        info.cpu_name = s.to_string();
                        break;
                    }
                }
            }
        }
        if let Some(phys) = read_windows_physical_cores() {
            if phys > 0 {
                info.cpu_physical_cores = phys;
            }
        }
    }

    info
}

#[derive(Default)]
pub struct ParsedCpuInfo {
    pub name: String,
    pub logical_cores: i32,
    pub physical_cores: i32,
}

pub fn parse_linux_cpuinfo(content: &str) -> ParsedCpuInfo {
    let mut out = ParsedCpuInfo::default();
    let mut vendor = String::new();
    let mut family = String::new();
    let mut fallback_name = String::new();
    let mut processors = 0i32;

    let mut cur_phys: Option<String> = None;
    let mut cur_core: Option<String> = None;
    let mut cur_cpu_cores: Option<i32> = None;
    let mut phys_core_pairs: HashSet<(String, String)> = HashSet::new();
    let mut phys_ids: HashSet<String> = HashSet::new();
    let mut cores_per_socket = 0i32;

    let flush_block = |cur_phys: &mut Option<String>,
                       cur_core: &mut Option<String>,
                       cur_cpu_cores: &mut Option<i32>,
                       phys_core_pairs: &mut HashSet<(String, String)>,
                       phys_ids: &mut HashSet<String>,
                       cores_per_socket: &mut i32| {
        if let (Some(p), Some(c)) = (cur_phys.as_ref(), cur_core.as_ref()) {
            phys_core_pairs.insert((p.clone(), c.clone()));
        }
        if let Some(p) = cur_phys.as_ref() {
            phys_ids.insert(p.clone());
        }
        if let Some(n) = *cur_cpu_cores {
            if n > *cores_per_socket {
                *cores_per_socket = n;
            }
        }
        *cur_phys = None;
        *cur_core = None;
        *cur_cpu_cores = None;
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush_block(
                &mut cur_phys,
                &mut cur_core,
                &mut cur_cpu_cores,
                &mut phys_core_pairs,
                &mut phys_ids,
                &mut cores_per_socket,
            );
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match key {
            "processor" => processors += 1,
            "model name" => {
                if out.name.is_empty() && !val.is_empty() {
                    out.name = val.to_string();
                }
            }
            "Model" | "Hardware" | "Processor" => {
                if fallback_name.is_empty() && !val.is_empty() {
                    fallback_name = val.to_string();
                }
            }
            "vendor_id" => {
                if vendor.is_empty() {
                    vendor = val.to_string();
                }
            }
            "cpu family" => {
                if family.is_empty() {
                    family = val.to_string();
                }
            }
            "physical id" => cur_phys = Some(val.to_string()),
            "core id" => cur_core = Some(val.to_string()),
            "cpu cores" => cur_cpu_cores = val.parse::<i32>().ok(),
            _ => {}
        }
    }
    flush_block(
        &mut cur_phys,
        &mut cur_core,
        &mut cur_cpu_cores,
        &mut phys_core_pairs,
        &mut phys_ids,
        &mut cores_per_socket,
    );

    if out.name.is_empty() {
        if !vendor.is_empty() || !family.is_empty() {
            out.name = format!("{vendor} {family}").trim().to_string();
        } else if !fallback_name.is_empty() {
            out.name = fallback_name;
        }
    }
    out.logical_cores = processors;
    if !phys_core_pairs.is_empty() {
        out.physical_cores = phys_core_pairs.len() as i32;
    } else if cores_per_socket > 0 {
        let sockets = (phys_ids.len() as i32).max(1);
        out.physical_cores = sockets.saturating_mul(cores_per_socket);
    }
    out
}

pub fn parse_proc_stat_cpu_line(content: &str) -> Option<(u64, u64)> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut nums = line
        .split_whitespace()
        .skip(1)
        .map(|s| s.parse::<u64>().unwrap_or(0));
    let user = nums.next()?;
    let nice = nums.next()?;
    let system = nums.next()?;
    let idle = nums.next()?;
    let iowait = nums.next().unwrap_or(0);
    let irq = nums.next().unwrap_or(0);
    let softirq = nums.next().unwrap_or(0);
    let steal = nums.next().unwrap_or(0);
    // Linux kernel already includes guest/guest_nice inside user/nice.
    let busy = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    let idle_all = idle.saturating_add(iowait);
    let total = busy.saturating_add(idle_all);
    Some((busy, total))
}

pub fn parse_freebsd_cp_time(raw: &str) -> Option<(u64, u64)> {
    let mut nums = raw.split_whitespace().map(|s| s.parse::<u64>().ok());
    let user = nums.next()??;
    let nice = nums.next()??;
    let sys = nums.next()??;
    let intr = nums.next()??;
    let idle = nums.next()??;
    let busy = user
        .saturating_add(nice)
        .saturating_add(sys)
        .saturating_add(intr);
    let total = busy.saturating_add(idle);
    Some((busy, total))
}

pub fn calc_windows_cpu_sample(idle: u64, kernel: u64, user: u64) -> (u64, u64) {
    // Windows GetSystemTimes `kernel` time includes `idle` time.
    let total = kernel.saturating_add(user);
    let busy = total.saturating_sub(idle);
    (busy, total)
}

#[cfg(windows)]
fn read_windows_physical_cores() -> Option<i32> {
    #[repr(C)]
    struct SystemLogicalProcessorInformation {
        processor_mask: usize,
        relationship: u32,
        reserved: [u64; 2],
    }
    extern "system" {
        fn GetLogicalProcessorInformation(
            buffer: *mut SystemLogicalProcessorInformation,
            returned_length: *mut u32,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const RELATION_PROCESSOR_CORE: u32 = 0;

    let mut len: u32 = 0;
    let ok = unsafe { GetLogicalProcessorInformation(std::ptr::null_mut(), &mut len) };
    if ok != 0 || len == 0 {
        return None;
    }
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let elem_size = std::mem::size_of::<SystemLogicalProcessorInformation>();
    let count = (len as usize).div_ceil(elem_size);
    let mut buf: Vec<SystemLogicalProcessorInformation> = (0..count)
        .map(|_| SystemLogicalProcessorInformation {
            processor_mask: 0,
            relationship: 0,
            reserved: [0; 2],
        })
        .collect();
    let mut actual_len = (buf.len() * elem_size) as u32;
    if unsafe { GetLogicalProcessorInformation(buf.as_mut_ptr(), &mut actual_len) } == 0 {
        return None;
    }
    let valid = (actual_len as usize) / elem_size;
    let cores = buf[..valid]
        .iter()
        .filter(|item| item.relationship == RELATION_PROCESSOR_CORE)
        .count();
    (cores > 0).then_some(cores as i32)
}

fn read_cpu_times_sample() -> Option<CpuTimesSample> {
    #[cfg(target_os = "linux")]
    {
        let root = proc_root();
        let content = fs::read_to_string(Path::new(&root).join("stat")).ok()?;
        let (busy, total) = parse_proc_stat_cpu_line(&content)?;
        Some(CpuTimesSample { busy, total })
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        extern "system" {
            fn GetSystemTimes(
                idle_time: *mut FileTime,
                kernel_time: *mut FileTime,
                user_time: *mut FileTime,
            ) -> i32;
        }
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let to_u64 = |ft: FileTime| ((ft.high as u64) << 32) | (ft.low as u64);
        let (busy, total) = calc_windows_cpu_sample(to_u64(idle), to_u64(kernel), to_u64(user));
        Some(CpuTimesSample { busy, total })
    }
    #[cfg(target_os = "macos")]
    {
        static HOST_PORT: std::sync::OnceLock<libc::mach_port_t> = std::sync::OnceLock::new();
        let host = *HOST_PORT.get_or_init(|| unsafe { libc::mach_host_self() });
        let mut info: libc::host_cpu_load_info_data_t = unsafe { std::mem::zeroed() };
        let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
        let rc = unsafe {
            libc::host_statistics(
                host,
                libc::HOST_CPU_LOAD_INFO,
                (&mut info as *mut libc::host_cpu_load_info_data_t) as libc::host_info_t,
                &mut count,
            )
        };
        if rc != libc::KERN_SUCCESS {
            return None;
        }
        let user = info.cpu_ticks[libc::CPU_STATE_USER as usize] as u64;
        let system = info.cpu_ticks[libc::CPU_STATE_SYSTEM as usize] as u64;
        let idle = info.cpu_ticks[libc::CPU_STATE_IDLE as usize] as u64;
        let nice = info.cpu_ticks[libc::CPU_STATE_NICE as usize] as u64;
        let busy = user.saturating_add(system).saturating_add(nice);
        let total = busy.saturating_add(idle);
        Some(CpuTimesSample { busy, total })
    }
    #[cfg(target_os = "freebsd")]
    {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "kern.cp_time"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let (busy, total) = parse_freebsd_cp_time(&String::from_utf8_lossy(&out.stdout))?;
        Some(CpuTimesSample { busy, total })
    }
    #[cfg(not(any(
        target_os = "linux",
        windows,
        target_os = "macos",
        target_os = "freebsd"
    )))]
    {
        None
    }
}

fn read_cpu_percent() -> Option<f64> {
    let cur = read_cpu_times_sample()?;
    let mut guard = LAST_CPU_SAMPLE.lock().unwrap();
    let prev = guard.replace(cur);
    let (busy_delta, total_delta) = match prev {
        Some(p) => (
            cur.busy.saturating_sub(p.busy),
            cur.total.saturating_sub(p.total),
        ),
        None => (cur.busy, cur.total),
    };
    if total_delta == 0 {
        return Some(0.0);
    }
    let pct = (busy_delta as f64 / total_delta as f64) * 100.0;
    Some(pct.clamp(0.0, 100.0))
}
