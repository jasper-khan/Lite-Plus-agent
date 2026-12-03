/// Detects effective CPU count respecting Linux cgroup v2 `cpu.max` and `cpuset.cpus` quotas.
/// Matches the CPU-capping half of Go `cmd/memory.go` (`detectEffectiveCPUs`); Go GC tuning
/// (`GOMEMLIMIT` / `setProxyMemoryMode`) applies to the B3 Go `nodemgt-runner` child process.
pub fn detect_effective_cpus() -> usize {
    let mut n = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1)
        .max(1);
    if let Some(cgroup_cpus) = read_cgroup_cpu_count() {
        if cgroup_cpus < n {
            n = cgroup_cpus;
        }
    }
    n.max(1)
}

#[cfg(target_os = "linux")]
fn read_cgroup_cpu_count() -> Option<usize> {
    let mut best: Option<usize> = None;
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        if let Some(n) = parse_cpu_max(&raw) {
            best = Some(n);
        }
    }
    let cpuset_raw = std::fs::read_to_string("/sys/fs/cgroup/cpuset.cpus.effective")
        .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/cpuset.cpus"));
    if let Ok(raw) = cpuset_raw {
        if let Some(n) = parse_cpu_set(&raw) {
            best = Some(match best {
                Some(cur) => cur.min(n),
                None => n,
            });
        }
    }
    best.filter(|&n| n >= 1)
}

#[cfg(not(target_os = "linux"))]
fn read_cgroup_cpu_count() -> Option<usize> {
    None
}

pub fn parse_cpu_max(raw: &str) -> Option<usize> {
    let mut fields = raw.split_whitespace();
    let quota_str = fields.next()?;
    if quota_str.eq_ignore_ascii_case("max") {
        return None;
    }
    let quota: u64 = quota_str.parse().ok()?;
    if quota == 0 {
        return None;
    }
    let period: u64 = fields
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|&p| p > 0)
        .unwrap_or(100_000);
    let n_u64 = quota.div_ceil(period).max(1);
    Some(usize::try_from(n_u64).unwrap_or(usize::MAX))
}

pub fn parse_cpu_set(raw: &str) -> Option<usize> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut count = 0usize;
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((lo_str, hi_str)) = part.split_once('-') {
            let a: u32 = lo_str.trim().parse().ok()?;
            let b: u32 = hi_str.trim().parse().ok()?;
            if b < a {
                return None;
            }
            let span = (b as u64 - a as u64).checked_add(1)?;
            let span_usize = usize::try_from(span).ok()?;
            count = count.checked_add(span_usize)?;
        } else {
            let _: u32 = part.parse().ok()?;
            count = count.checked_add(1)?;
        }
    }
    (count >= 1).then_some(count)
}
