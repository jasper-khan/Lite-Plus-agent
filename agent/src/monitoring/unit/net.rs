use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;

use crate::monitoring::netstatic;
#[cfg(target_os = "linux")]
use crate::monitoring::unit::proc_root;
use crate::runtimeconfig;
use crate::utils;

#[derive(Debug, Clone)]
pub struct NicIoCounter {
    pub name: String,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

const LOOPBACK_PREFIXES: &[&str] = &[
    "br", "cni", "docker", "podman", "flannel", "lo", "veth", "virbr", "vmbr", "tap", "fwbr",
    "fwpr",
];

#[derive(Default)]
struct NetworkSpeedState {
    total_up: u64,
    total_down: u64,
    sampled_at: Option<Instant>,
}

static NETWORK_SPEED_SAMPLE: Mutex<NetworkSpeedState> = Mutex::new(NetworkSpeedState {
    total_up: 0,
    total_down: 0,
    sampled_at: None,
});

pub fn connections_count() -> Result<(i32, i32), String> {
    #[cfg(target_os = "linux")]
    {
        let root = proc_root();
        connections_count_with_proc_fallback(&root, || {
            Err("no non-proc fallback available on linux".to_string())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        platform_connections_count()
    }
}

pub fn connections_count_with_proc_fallback<F>(root: &str, fallback: F) -> Result<(i32, i32), String>
where
    F: FnOnce() -> Result<(i32, i32), String>,
{
    match proc_net_connections_count(root) {
        Ok(counts) => Ok(counts),
        Err(proc_err) => match fallback() {
            Ok(counts) => Ok(counts),
            Err(fb_err) => Err(format!(
                "proc net fast path failed: {proc_err}; gopsutil fallback failed: {fb_err}"
            )),
        },
    }
}

fn proc_net_connections_count(root: &str) -> Result<(i32, i32), String> {
    let tcp = count_proc_net_files(root, &["tcp", "tcp6"])?;
    let udp = count_proc_net_files(root, &["udp", "udp6"])?;
    Ok((tcp, udp))
}

fn count_proc_net_files(root: &str, names: &[&str]) -> Result<i32, String> {
    let mut total = 0i32;
    let mut read_any = false;
    let net_dir = Path::new(root).join("net");
    for name in names {
        let path = net_dir.join(name);
        match fs::read_to_string(&path) {
            Ok(content) => {
                let n = content
                    .lines()
                    .skip(1)
                    .filter(|l| !l.trim().is_empty())
                    .count() as i32;
                total = total.saturating_add(n);
                read_any = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    if !read_any {
        return Err(format!(
            "no proc net files found under {}",
            net_dir.display()
        ));
    }
    Ok(total)
}

#[cfg(not(target_os = "linux"))]
fn platform_connections_count() -> Result<(i32, i32), String> {
    #[cfg(windows)]
    {
        // Query IPHelper tables via iphlpapi.dll (matches net_windows.go).
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetTcp6Table, GetTcpTable, GetUdp6Table, GetUdpTable,
        };
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

        unsafe fn count_table<F>(mut call: F) -> Result<i32, String>
        where
            F: FnMut(*mut std::ffi::c_void, *mut u32) -> u32,
        {
            let mut size: u32 = 0;
            let rc = call(std::ptr::null_mut(), &mut size);
            if rc == 0 {
                return Ok(0);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return Err(format!("iphlpapi table size query failed: {rc}"));
            }
            if size < 4 {
                return Ok(0);
            }
            let mut buf = vec![0u8; size as usize];
            let rc = call(buf.as_mut_ptr() as *mut std::ffi::c_void, &mut size);
            if rc != 0 {
                return Err(format!("iphlpapi table read failed: {rc}"));
            }
            if size < 4 {
                return Ok(0);
            }
            Ok(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as i32)
        }

        unsafe {
            let tcp4 = count_table(|p, s| GetTcpTable(p.cast(), s, 0))?;
            let udp4 = count_table(|p, s| GetUdpTable(p.cast(), s, 0))?;
            let tcp6 = count_table(|p, s| GetTcp6Table(p.cast(), s, 0)).unwrap_or(0);
            let udp6 = count_table(|p, s| GetUdp6Table(p.cast(), s, 0)).unwrap_or(0);
            return Ok((tcp4 + tcp6, udp4 + udp6));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let out = std::process::Command::new("netstat")
            .args(["-an"])
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut tcp = 0i32;
        let mut udp = 0i32;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("tcp") {
                tcp += 1;
            } else if trimmed.starts_with("udp") {
                udp += 1;
            }
        }
        return Ok((tcp, udp));
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    {
        Ok((0, 0))
    }
}

pub fn io_counters() -> Result<Vec<NicIoCounter>, String> {
    #[cfg(target_os = "linux")]
    {
        let root = proc_root();
        let path = Path::new(&root).join("net").join("dev");
        let content = fs::read_to_string(&path).map_err(|e| format!("read /proc/net/dev: {e}"))?;
        Ok(parse_proc_net_dev(&content))
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let out = std::process::Command::new("netstat")
            .args(["-ibn"])
            .output()
            .map_err(|e| e.to_string())?;
        Ok(parse_bsd_netstat_ibn(&String::from_utf8_lossy(&out.stdout)))
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
        };
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
        const FILTER_INTERFACE_BIT: u8 = 0x02;

        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut table_ptr) };
        if rc != 0 || table_ptr.is_null() {
            return Err(format!("GetIfTable2 failed: {rc}"));
        }
        let mut out = Vec::new();
        unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                if (row.InterfaceAndOperStatusFlags._bitfield & FILTER_INTERFACE_BIT) != 0
                    || row.Type == IF_TYPE_SOFTWARE_LOOPBACK
                {
                    continue;
                }
                let alias = &row.Alias;
                let end = alias.iter().position(|&c| c == 0).unwrap_or(alias.len());
                let name = String::from_utf16_lossy(&alias[..end]);
                if name.is_empty() {
                    continue;
                }
                out.push(NicIoCounter {
                    name,
                    bytes_sent: row.OutOctets,
                    bytes_recv: row.InOctets,
                });
            }
            FreeMibTable(table_ptr as *const std::ffi::c_void);
        }
        Ok(out)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        Ok(Vec::new())
    }
}

pub fn parse_bsd_netstat_ibn(text: &str) -> Vec<NicIoCounter> {
    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        return Vec::new();
    };
    let headers: Vec<&str> = header_line.split_whitespace().collect();
    // Tail-relative offsets remain stable even when <Link#N> rows omit the Address column (e.g. lo0).
    let ibytes_from_end = headers
        .iter()
        .position(|&h| h == "Ibytes")
        .map(|idx| headers.len() - idx)
        .unwrap_or(5);
    let obytes_from_end = headers
        .iter()
        .position(|&h| h == "Obytes")
        .map(|idx| headers.len() - idx)
        .unwrap_or(2);
    let min_cols = ibytes_from_end.max(obytes_from_end) + 3;

    let mut by_name: std::collections::HashMap<String, (u64, u64)> =
        std::collections::HashMap::new();
    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < min_cols || !fields[2].starts_with("<Link#") {
            continue;
        }
        let name = fields[0].trim_end_matches('*').to_string();
        let n = fields.len();
        let rx = fields[n - ibytes_from_end].parse::<u64>().unwrap_or(0);
        let tx = fields[n - obytes_from_end].parse::<u64>().unwrap_or(0);
        let entry = by_name.entry(name).or_default();
        entry.0 = entry.0.max(rx);
        entry.1 = entry.1.max(tx);
    }
    let mut out: Vec<NicIoCounter> = by_name
        .into_iter()
        .map(|(name, (bytes_recv, bytes_sent))| NicIoCounter {
            name,
            bytes_sent,
            bytes_recv,
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn parse_proc_net_dev(content: &str) -> Vec<NicIoCounter> {
    let mut out = Vec::new();
    for line in content.lines().skip(2) {
        let Some((name_part, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        if name.is_empty() {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let Ok(rx) = fields[0].parse::<u64>() else {
            continue;
        };
        let Ok(tx) = fields[8].parse::<u64>() else {
            continue;
        };
        out.push(NicIoCounter {
            name: name.to_string(),
            bytes_sent: tx,
            bytes_recv: rx,
        });
    }
    out
}

pub fn network_speed() -> Result<(u64, u64, u64, u64), String> {
    let include_nics = parse_nics(&runtimeconfig::include_nics());
    let exclude_nics = parse_nics(&runtimeconfig::exclude_nics());

    let reset_day = runtimeconfig::month_rotate_day();
    if reset_day != 0 {
        let reset_clock = runtimeconfig::month_rotate_time();
        let reset_tz = runtimeconfig::month_rotate_timezone();
        netstatic::set_reset_clock(reset_day, &reset_clock, &reset_tz);
        let _ = netstatic::start_or_continue();

        let now_dt = Utc::now();
        let now = now_dt.timestamp().max(0) as u64;
        let reset_ts = utils::get_last_reset_instant(reset_day, &reset_clock, &reset_tz, now_dt)
            .timestamp()
            .max(0) as u64;

        let nic_statics = match netstatic::get_total_traffic_between(reset_ts, now) {
            Ok(v) => v,
            Err(err) => {
                return match get_network_speed_fallback(&include_nics, &exclude_nics) {
                    Ok(_) => Err(format!("failed to call GetTotalTrafficBetween: {err}")),
                    Err(fb_err) => Err(format!(
                        "failed to call GetTotalTrafficBetween: {err}; fallback error: {fb_err}"
                    )),
                };
            }
        };

        let mut total_up = 0u64;
        let mut total_down = 0u64;
        for (iface, stats) in nic_statics {
            if should_include(&iface, &include_nics, &exclude_nics) {
                total_up = total_up.saturating_add(stats.tx);
                total_down = total_down.saturating_add(stats.rx);
            }
        }

        let (_, _, up_speed, down_speed) =
            get_network_speed_fallback(&include_nics, &exclude_nics)?;
        return Ok((total_up, total_down, up_speed, down_speed));
    }

    get_network_speed_fallback(&include_nics, &exclude_nics)
}

pub fn get_network_speed_fallback(
    include_nics: &Option<HashSet<String>>,
    exclude_nics: &Option<HashSet<String>>,
) -> Result<(u64, u64, u64, u64), String> {
    let (total_up, total_down) = collect_network_totals(include_nics, exclude_nics)?;
    let (up_speed, down_speed) = update_network_speed_sample(total_up, total_down, Instant::now());
    Ok((total_up, total_down, up_speed, down_speed))
}

fn collect_network_totals(
    include_nics: &Option<HashSet<String>>,
    exclude_nics: &Option<HashSet<String>>,
) -> Result<(u64, u64), String> {
    let counters = io_counters().map_err(|e| format!("failed to get network IO counters: {e}"))?;
    if counters.is_empty() {
        return Err("no network interfaces found".to_string());
    }
    let mut total_up = 0u64;
    let mut total_down = 0u64;
    for stats in counters {
        if should_include(&stats.name, include_nics, exclude_nics) {
            total_up = total_up.saturating_add(stats.bytes_sent);
            total_down = total_down.saturating_add(stats.bytes_recv);
        }
    }
    Ok((total_up, total_down))
}

fn update_network_speed_sample(total_up: u64, total_down: u64, now: Instant) -> (u64, u64) {
    let mut st = NETWORK_SPEED_SAMPLE.lock().unwrap();
    let Some(prev_at) = st.sampled_at else {
        st.total_up = total_up;
        st.total_down = total_down;
        st.sampled_at = Some(now);
        return (0, 0);
    };
    let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
    if elapsed <= 0.0 {
        return (0, 0);
    }
    let up_delta = safe_counter_delta(total_up, st.total_up);
    let down_delta = safe_counter_delta(total_down, st.total_down);
    st.total_up = total_up;
    st.total_down = total_down;
    st.sampled_at = Some(now);
    (
        (up_delta as f64 / elapsed) as u64,
        (down_delta as f64 / elapsed) as u64,
    )
}

pub fn safe_counter_delta(current: u64, previous: u64) -> u64 {
    current.saturating_sub(previous)
}

pub fn parse_nics(nics: &str) -> Option<HashSet<String>> {
    if nics.is_empty() {
        return None;
    }
    let mut set = HashSet::new();
    for nic in nics.split(',') {
        set.insert(nic.trim().to_string());
    }
    Some(set)
}

pub fn should_include(
    nic_name: &str,
    include_nics: &Option<HashSet<String>>,
    exclude_nics: &Option<HashSet<String>>,
) -> bool {
    for prefix in LOOPBACK_PREFIXES {
        if nic_name.starts_with(prefix) {
            return false;
        }
    }
    if let Some(inc) = include_nics {
        for pattern in inc {
            if glob_match(pattern, nic_name) {
                return true;
            }
        }
    }
    if let Some(exc) = exclude_nics {
        for pattern in exc {
            if glob_match(pattern, nic_name) {
                return false;
            }
        }
    }
    include_nics.as_ref().map(|s| s.is_empty()).unwrap_or(true)
}

/// Glob matcher equivalent to Go `filepath.Match` (for single path segment NIC names).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_chars(
        &pattern.chars().collect::<Vec<_>>(),
        &text.chars().collect::<Vec<_>>(),
    )
}

fn glob_match_chars(pat: &[char], txt: &[char]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    while pi < pat.len() {
        match pat[pi] {
            '*' => {
                while pi + 1 < pat.len() && pat[pi + 1] == '*' {
                    pi += 1;
                }
                if pi + 1 == pat.len() {
                    return true;
                }
                for next_ti in ti..=txt.len() {
                    if glob_match_chars(&pat[pi + 1..], &txt[next_ti..]) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if ti >= txt.len() {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            '[' => {
                if ti >= txt.len() {
                    return false;
                }
                let Some((matched, next_pi)) = match_char_class(&pat[pi + 1..], txt[ti]) else {
                    return false;
                };
                if !matched {
                    return false;
                }
                pi = pi + 1 + next_pi;
                ti += 1;
            }
            '\\' if !cfg!(windows) => {
                pi += 1;
                if pi >= pat.len() || ti >= txt.len() || pat[pi] != txt[ti] {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
            c => {
                if ti >= txt.len() || c != txt[ti] {
                    return false;
                }
                pi += 1;
                ti += 1;
            }
        }
    }
    ti == txt.len()
}

fn match_char_class(pat: &[char], ch: char) -> Option<(bool, usize)> {
    let mut i = 0usize;
    let negated = if i < pat.len() && pat[i] == '^' {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let mut nrange = 0usize;
    while i < pat.len() {
        if pat[i] == ']' && nrange > 0 {
            return Some((matched != negated, i + 1));
        }
        let lo = if pat[i] == '\\' && !cfg!(windows) {
            i += 1;
            *pat.get(i)?
        } else {
            pat[i]
        };
        i += 1;
        if i + 1 < pat.len() && pat[i] == '-' && pat[i + 1] != ']' {
            i += 1;
            let hi = if pat[i] == '\\' && !cfg!(windows) {
                i += 1;
                *pat.get(i)?
            } else {
                pat[i]
            };
            i += 1;
            if ch >= lo && ch <= hi {
                matched = true;
            }
        } else if ch == lo {
            matched = true;
        }
        nrange += 1;
    }
    None
}

pub fn interface_list() -> Result<Vec<String>, String> {
    interface_list_for_filters(&runtimeconfig::include_nics(), &runtimeconfig::exclude_nics())
}

pub fn interface_list_for_filters(include: &str, exclude: &str) -> Result<Vec<String>, String> {
    let include_nics = parse_nics(include);
    let exclude_nics = parse_nics(exclude);
    let counters = io_counters()?;
    let mut interfaces = Vec::new();
    for stats in counters {
        if should_include(&stats.name, &include_nics, &exclude_nics) {
            interfaces.push(stats.name);
        }
    }
    Ok(interfaces)
}
