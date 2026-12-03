use std::collections::HashMap;

use crate::monitoring::unit::disk_btrfs::BtrfsProbe;
use crate::runtimeconfig;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskInfo {
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskPartition {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
    pub opts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedDisk {
    pub total: u64,
    pub used: u64,
    pub subvol: String,
    pub quota: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubvolUsage {
    total: u64,
    used: u64,
    quota: bool,
    seq: usize,
}

#[derive(Debug, Default)]
pub struct DiskDevice {
    subvols: HashMap<String, SubvolUsage>,
    seq: usize,
}

impl DiskDevice {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, sample: CountedDisk) {
        self.seq += 1;
        let incoming = SubvolUsage {
            total: sample.total,
            used: sample.used,
            quota: sample.quota,
            seq: self.seq,
        };
        match self.subvols.get(&sample.subvol).copied() {
            None => {
                self.subvols.insert(sample.subvol, incoming);
            }
            Some(current) => {
                self.subvols
                    .insert(sample.subvol, merge_subvol_usage(current, incoming));
            }
        }
    }

    pub fn totals(&self) -> (u64, u64) {
        let unlimited = self.subvols.values().any(|s| !s.quota);
        let mut best: Option<SubvolUsage> = None;
        for &sample in self.subvols.values() {
            if unlimited && sample.quota {
                continue;
            }
            match best {
                None => best = Some(sample),
                Some(cur)
                    if sample.total > cur.total
                        || (sample.total == cur.total && sample.seq < cur.seq) =>
                {
                    best = Some(sample);
                }
                _ => {}
            }
        }
        best.map(|b| (b.total, b.used)).unwrap_or((0, 0))
    }
}

fn merge_subvol_usage(current: SubvolUsage, next: SubvolUsage) -> SubvolUsage {
    match (current.quota, next.quota) {
        (true, false) => current,
        (false, true) => next,
        (true, true) => {
            if next.total < current.total {
                next
            } else {
                current
            }
        }
        (false, false) => {
            if next.total > current.total {
                next
            } else {
                current
            }
        }
    }
}

pub fn disk() -> DiskInfo {
    let mut diskinfo = DiskInfo::default();
    let Ok(partitions) = disk_partitions_all() else {
        return diskinfo;
    };
    let probe = BtrfsProbe::new();
    let include_mountpoints = runtimeconfig::include_mountpoints();
    if !include_mountpoints.is_empty() {
        for raw in include_mountpoints.split(';') {
            let mp = raw.trim();
            if mp.is_empty() {
                continue;
            }
            let Ok((u_total, u_used)) = disk_usage(mp) else {
                continue;
            };
            let (total, used, _, _) = probe.apply(mp, u_total, u_used);
            diskinfo.total = diskinfo.total.saturating_add(total);
            diskinfo.used = diskinfo.used.saturating_add(used);
        }
        return diskinfo;
    }

    let mut device_map: HashMap<String, DiskDevice> = HashMap::new();
    for part in partitions {
        if !is_physical_disk(&part) {
            continue;
        }
        let Ok((u_total, u_used)) = disk_usage(&part.mountpoint) else {
            continue;
        };
        let (total, used, subvol, quota) = probe.apply(&part.mountpoint, u_total, u_used);
        let sample = CountedDisk {
            total,
            used,
            subvol,
            quota,
        };
        let device_id = canonical_device_id(&part);
        device_map.entry(device_id).or_default().add(sample);
    }

    for dev in device_map.values() {
        let (total, used) = dev.totals();
        diskinfo.total = diskinfo.total.saturating_add(total);
        diskinfo.used = diskinfo.used.saturating_add(used);
    }
    diskinfo
}

fn canonical_device_id(part: &DiskPartition) -> String {
    if part.fstype.eq_ignore_ascii_case("zfs") {
        if let Some((pool, _)) = part.device.split_once('/') {
            return pool.to_string();
        }
    }
    part.device.clone()
}

pub fn is_physical_disk(part: &DiskPartition) -> bool {
    if part.mountpoint == "/" {
        return true;
    }
    let mountpoint = part.mountpoint.to_ascii_lowercase();
    const MOUNTPOINTS_TO_EXCLUDE_PREFIX: &[&str] = &[
        "/tmp",
        "/var/tmp",
        "/dev",
        "/run",
        "/var/lib/containers",
        "/var/lib/docker",
        "/proc",
        "/sys",
        "/sys/fs/cgroup",
        "/etc/resolv.conf",
        "/etc/host",
        "/nix/store",
    ];
    for mp in MOUNTPOINTS_TO_EXCLUDE_PREFIX {
        if mountpoint == *mp || mountpoint.starts_with(mp) {
            return false;
        }
    }

    let fstype = part.fstype.to_ascii_lowercase();
    if fstype == "autofs" && !part.device.starts_with("/dev/") {
        return false;
    }
    if fstype == "fuseblk" {
        return true;
    }
    const FSTYPE_TO_EXCLUDE: &[&str] = &[
        "tmpfs",
        "devtmpfs",
        "udev",
        "nfs",
        "cifs",
        "smb",
        "vboxsf",
        "9p",
        "fuse",
        "overlay",
        "proc",
        "devpts",
        "sysfs",
        "cgroup",
        "mqueue",
        "hugetlbfs",
        "debugfs",
        "binfmt_misc",
        "securityfs",
    ];
    for fs in FSTYPE_TO_EXCLUDE {
        if fstype == *fs || fstype.starts_with(fs) {
            return false;
        }
    }

    let opts_str = part.opts.join(",").to_ascii_lowercase();
    if opts_str.contains("remote") || opts_str.contains("network") {
        return false;
    }

    if part.device.starts_with("/dev/loop") {
        return false;
    }

    true
}

pub fn disk_list() -> Result<Vec<String>, String> {
    let include_mountpoints = runtimeconfig::include_mountpoints();
    if !include_mountpoints.is_empty() {
        let list = include_mountpoints
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        return Ok(list);
    }

    let partitions = disk_partitions_all()?;
    let mut device_map: HashMap<String, DiskPartition> = HashMap::new();
    for part in partitions {
        if !is_physical_disk(&part) {
            continue;
        }
        let device_id = canonical_device_id(&part);
        match device_map.get(&device_id) {
            Some(existing) if part.mountpoint.len() >= existing.mountpoint.len() => {}
            _ => {
                device_map.insert(device_id, part);
            }
        }
    }

    let mut list: Vec<String> = device_map
        .into_values()
        .map(|part| format!("{} ({})", part.mountpoint, part.fstype))
        .collect();
    list.sort();
    Ok(list)
}

pub fn disk_partitions_all() -> Result<Vec<DiskPartition>, String> {
    #[cfg(target_os = "linux")]
    {
        use std::fs;
        use std::path::Path;

        use crate::monitoring::unit::disk_btrfs::{split_mountinfo, unescape_mountinfo};
        use crate::monitoring::unit::proc_root;

        let root = proc_root();
        let mut mountinfo_candidates = Vec::new();
        if root != "/proc" {
            mountinfo_candidates.push(Path::new(&root).join("1").join("mountinfo"));
        }
        mountinfo_candidates.push(Path::new("/proc/self/mountinfo").to_path_buf());

        for mountinfo_path in mountinfo_candidates {
            if let Ok(content) = fs::read_to_string(&mountinfo_path) {
                let mut out = Vec::new();
                for line in content.lines() {
                    let Some((pre, post)) = split_mountinfo(line) else {
                        continue;
                    };
                    if post.len() < 2 {
                        continue;
                    }
                    let mountpoint = unescape_mountinfo(pre[4]);
                    let fstype = post[0].to_string();
                    let device = unescape_mountinfo(post[1]);
                    let mut opts: Vec<String> = pre[5].split(',').map(str::to_string).collect();
                    if post.len() >= 3 {
                        opts.extend(post[2].split(',').map(str::to_string));
                    }
                    out.push(DiskPartition {
                        device,
                        mountpoint,
                        fstype,
                        opts,
                    });
                }
                return Ok(out);
            }
        }

        let mounts_path = Path::new(&root).join("mounts");
        let content =
            fs::read_to_string(&mounts_path).map_err(|e| format!("read /proc/mounts: {e}"))?;
        let mut out = Vec::new();
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            out.push(DiskPartition {
                device: unescape_mountinfo(parts[0]),
                mountpoint: unescape_mountinfo(parts[1]),
                fstype: parts[2].to_string(),
                opts: parts[3].split(',').map(str::to_string).collect(),
            });
        }
        Ok(out)
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let out = std::process::Command::new("mount")
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut res = Vec::new();
        for line in text.lines() {
            // format: <device> on <mountpoint> (<fstype>, opt1, opt2)
            let Some((dev, rest)) = line.split_once(" on ") else {
                continue;
            };
            let Some((mp, paren)) = rest.rsplit_once(" (") else {
                continue;
            };
            let inner = paren.trim_end_matches(')');
            let mut items = inner.split(',').map(str::trim);
            let fstype = items.next().unwrap_or("").to_string();
            let opts = items.map(str::to_string).collect();
            res.push(DiskPartition {
                device: dev.trim().to_string(),
                mountpoint: mp.trim().to_string(),
                fstype,
                opts,
            });
        }
        Ok(res)
    }

    #[cfg(windows)]
    {
        extern "system" {
            fn GetLogicalDriveStringsW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
            fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
            fn GetVolumeInformationW(
                lp_root_path_name: *const u16,
                lp_volume_name_buffer: *mut u16,
                n_volume_name_size: u32,
                lp_volume_serial_number: *mut u32,
                lp_maximum_component_length: *mut u32,
                lp_file_system_flags: *mut u32,
                lp_file_system_name_buffer: *mut u16,
                n_file_system_name_size: u32,
            ) -> i32;
        }
        const DRIVE_REMOTE: u32 = 4;
        const DRIVE_CDROM: u32 = 5;
        let mut buf = vec![0u16; 1024];
        let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for slice in buf[..len.min(buf.len())].split(|&c| c == 0) {
            if slice.is_empty() {
                continue;
            }
            let mut root_w = slice.to_vec();
            root_w.push(0);
            let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
            let mut opts = Vec::new();
            if drive_type == DRIVE_REMOTE {
                opts.push("remote".to_string());
            }
            if drive_type == DRIVE_CDROM {
                continue;
            }
            let mut fs_buf = [0u16; 64];
            let ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            };
            if ok == 0 {
                continue;
            }
            let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            let fstype = String::from_utf16_lossy(&fs_buf[..end]);
            let mp = String::from_utf16_lossy(slice)
                .trim_end_matches('\\')
                .to_string();
            out.push(DiskPartition {
                device: mp.clone(),
                mountpoint: mp,
                fstype,
                opts,
            });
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

pub fn disk_usage(mountpoint: &str) -> Result<(u64, u64), String> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let cpath = CString::new(mountpoint).map_err(|e| e.to_string())?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let bsize = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        let total = (st.f_blocks as u64).saturating_mul(bsize);
        let free = (st.f_bfree as u64).saturating_mul(bsize);
        let used = total.saturating_sub(free);
        Ok((total, used))
    }

    #[cfg(windows)]
    {
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lp_directory_name: *const u16,
                lp_free_bytes_available_to_caller: *mut u64,
                lp_total_number_of_bytes: *mut u64,
                lp_total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }
        let mut path_str = mountpoint.to_string();
        if path_str.len() == 2 && path_str.ends_with(':') {
            path_str.push('\\');
        }
        let wide: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok((total, total.saturating_sub(free)))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = mountpoint;
        Err("disk usage unsupported on this platform".to_string())
    }
}
