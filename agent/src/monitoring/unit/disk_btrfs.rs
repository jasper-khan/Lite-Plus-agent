#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const QGROUP_LIMIT_MAX_RFER: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const QGROUP_LIMIT_MAX_EXCL: u64 = 1 << 1;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BtrfsDeviceMatch {
    No,
    Yes,
    Unknown,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct BtrfsMount {
    subvol_id: String,
    source: String,
    dev_name: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct QgroupPair {
    limit: u64,
    used: u64,
}

#[cfg(target_os = "linux")]
pub struct BtrfsProbe {
    by_mount: HashMap<String, BtrfsMount>,
    sysfs_root: PathBuf,
    block_class: PathBuf,
    rdev_lookup: Box<dyn Fn(&str) -> Option<(u64, u64)>>,
}

#[cfg(not(target_os = "linux"))]
pub struct BtrfsProbe;

#[cfg(not(target_os = "linux"))]
impl BtrfsProbe {
    pub fn new() -> Self {
        Self
    }

    pub fn apply(
        &self,
        _mountpoint: &str,
        stat_total: u64,
        stat_used: u64,
    ) -> (u64, u64, String, bool) {
        (stat_total, stat_used, String::new(), false)
    }
}

#[cfg(target_os = "linux")]
impl BtrfsProbe {
    pub fn new() -> Self {
        Self::load_from(
            Path::new("/proc/self/mountinfo"),
            Path::new("/sys/fs/btrfs"),
            Path::new("/sys/class/block"),
            Box::new(read_block_rdev),
        )
    }

    pub fn load_from(
        mountinfo_path: &Path,
        sysfs_root: &Path,
        block_class: &Path,
        rdev_lookup: Box<dyn Fn(&str) -> Option<(u64, u64)>>,
    ) -> Self {
        let mut by_mount = HashMap::new();
        if let Ok(content) = fs::read_to_string(mountinfo_path) {
            for line in content.lines() {
                let Some((mountpoint, fstype)) = parse_mountinfo_mount(line) else {
                    continue;
                };
                let key = clean_posix_path(&mountpoint);
                if fstype != "btrfs" {
                    by_mount.remove(&key);
                    continue;
                }
                match parse_btrfs_mount_line(line) {
                    Some(m) => {
                        by_mount.insert(key, m);
                    }
                    None => {
                        by_mount.remove(&key);
                    }
                }
            }
        }
        Self {
            by_mount,
            sysfs_root: sysfs_root.to_path_buf(),
            block_class: block_class.to_path_buf(),
            rdev_lookup,
        }
    }

    pub fn apply(
        &self,
        mountpoint: &str,
        stat_total: u64,
        stat_used: u64,
    ) -> (u64, u64, String, bool) {
        let key = clean_posix_path(mountpoint);
        let Some(m) = self.by_mount.get(&key) else {
            return (stat_total, stat_used, String::new(), false);
        };
        let subvol = m.subvol_id.clone();
        let Some(dir) = self.qgroup_dir(m) else {
            return (stat_total, stat_used, subvol, false);
        };
        let Some(pairs) = read_qgroup_pairs(&dir) else {
            return (stat_total, stat_used, subvol, false);
        };
        let Some(chosen) = choose_qgroup_pair(&pairs, stat_total) else {
            return (stat_total, stat_used, subvol, false);
        };
        (chosen.limit, chosen.used, subvol, true)
    }

    fn qgroup_dir(&self, m: &BtrfsMount) -> Option<PathBuf> {
        let entries = fs::read_dir(&self.sysfs_root).ok()?;
        let mut fsids = Vec::new();
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if is_btrfs_fsid(name) {
                    fsids.push(name.to_string());
                }
            }
        }
        if fsids.is_empty() {
            return None;
        }

        let qname = format!("0_{}", m.subvol_id);
        let mut matched = Vec::new();
        let mut unverified = 0usize;
        let mut unverified_dir: Option<PathBuf> = None;

        for fsid in &fsids {
            let qdir = self.sysfs_root.join(fsid).join("qgroups").join(&qname);
            let q_exists = qdir.is_dir();
            match self.btrfs_device_match(fsid, m) {
                BtrfsDeviceMatch::Yes => {
                    if !q_exists {
                        return None;
                    }
                    matched.push(qdir);
                }
                BtrfsDeviceMatch::No => {}
                BtrfsDeviceMatch::Unknown => {
                    unverified += 1;
                    if q_exists {
                        unverified_dir = Some(qdir);
                    }
                }
            }
        }

        if matched.len() == 1 {
            return matched.into_iter().next();
        }
        if matched.len() > 1 {
            return None;
        }
        if fsids.len() == 1 && unverified == 1 {
            return unverified_dir;
        }
        None
    }

    fn btrfs_device_match(&self, fsid: &str, m: &BtrfsMount) -> BtrfsDeviceMatch {
        let dev_dir = self.sysfs_root.join(fsid).join("devices");
        let Ok(entries) = fs::read_dir(&dev_dir) else {
            return BtrfsDeviceMatch::Unknown;
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if !name.is_empty()
                    && name != "."
                    && name != ".."
                    && !name.contains('/')
                    && !name.contains('\\')
                {
                    names.push(name.to_string());
                }
            }
        }
        if names.is_empty() {
            return BtrfsDeviceMatch::Unknown;
        }

        if !m.source.is_empty() {
            if let Some((r_major, r_minor)) = (self.rdev_lookup)(&m.source) {
                let mut unreadable = false;
                for name in &names {
                    let Some((major, minor)) = read_block_dev(&self.block_class, name) else {
                        unreadable = true;
                        continue;
                    };
                    if major == r_major && minor == r_minor {
                        return BtrfsDeviceMatch::Yes;
                    }
                }
                return if unreadable {
                    BtrfsDeviceMatch::Unknown
                } else {
                    BtrfsDeviceMatch::No
                };
            }
        }

        if !m.dev_name.is_empty() {
            if names.iter().any(|n| n == &m.dev_name) {
                return BtrfsDeviceMatch::Yes;
            }
            return BtrfsDeviceMatch::No;
        }
        BtrfsDeviceMatch::Unknown
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn split_mountinfo(line: &str) -> Option<(Vec<&str>, Vec<&str>)> {
    let (left, right) = line.split_once(" - ")?;
    let pre: Vec<&str> = left.split_whitespace().collect();
    let post: Vec<&str> = right.split_whitespace().collect();
    if pre.len() < 6 || post.is_empty() {
        return None;
    }
    Some((pre, post))
}

#[cfg(target_os = "linux")]
fn parse_mountinfo_mount(line: &str) -> Option<(String, String)> {
    let (pre, post) = split_mountinfo(line)?;
    Some((unescape_mountinfo(pre[4]), post[0].to_string()))
}

#[cfg(target_os = "linux")]
fn parse_btrfs_mount_line(line: &str) -> Option<BtrfsMount> {
    let (_, post) = split_mountinfo(line)?;
    if post.len() < 3 || post[0] != "btrfs" {
        return None;
    }
    let mut subvol_raw = "";
    for opt in post[2].split(',') {
        if let Some(v) = opt.strip_prefix("subvolid=") {
            if !v.is_empty() {
                subvol_raw = v;
            }
        }
    }
    let subvol_id = canonical_subvol(subvol_raw)?;
    let source = unescape_mountinfo(post[1]);
    let dev_name = btrfs_dev_name(&source);
    Some(BtrfsMount {
        subvol_id,
        source,
        dev_name,
    })
}

#[cfg(target_os = "linux")]
fn choose_qgroup_pair(pairs: &[QgroupPair], stat_total: u64) -> Option<QgroupPair> {
    let mut chosen: Option<QgroupPair> = None;
    for &pair in pairs {
        if pair.limit >= stat_total || pair.used > stat_total {
            continue;
        }
        match chosen {
            None => chosen = Some(pair),
            Some(cur) if qgroup_pair_tighter(pair, cur) => chosen = Some(pair),
            _ => {}
        }
    }
    chosen
}

#[cfg(target_os = "linux")]
fn qgroup_pair_tighter(a: QgroupPair, b: QgroupPair) -> bool {
    let ar = a.limit.saturating_sub(a.used);
    let br = b.limit.saturating_sub(b.used);
    if ar != br {
        return ar < br;
    }
    a.limit < b.limit
}

#[cfg(target_os = "linux")]
fn read_qgroup_pairs(dir: &Path) -> Option<Vec<QgroupPair>> {
    let flags = read_uint_file(&dir.join("limit_flags"))?;
    let specs = [
        (QGROUP_LIMIT_MAX_RFER, "max_referenced", "referenced"),
        (QGROUP_LIMIT_MAX_EXCL, "max_exclusive", "exclusive"),
    ];
    let mut pairs = Vec::with_capacity(2);
    for (bit, limit_name, used_name) in specs {
        if (flags & bit) == 0 {
            continue;
        }
        let limit = read_uint_file(&dir.join(limit_name))?;
        let used = read_uint_file(&dir.join(used_name))?;
        pairs.push(QgroupPair { limit, used });
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs)
    }
}

#[cfg(target_os = "linux")]
fn read_uint_file(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        u64::from_str_radix(oct, 8).ok()
    } else if s.starts_with('0') && s.len() > 1 {
        u64::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

#[cfg(target_os = "linux")]
fn read_block_rdev(source: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    if !source.starts_with("/dev/") {
        return None;
    }
    let meta = fs::metadata(source).ok()?;
    if (meta.mode() & libc::S_IFMT as u32) != libc::S_IFBLK as u32 {
        return None;
    }
    let rdev = meta.rdev();
    Some((linux_dev_major(rdev), linux_dev_minor(rdev)))
}

#[cfg(target_os = "linux")]
fn linux_dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)
}

#[cfg(target_os = "linux")]
fn linux_dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & !0xff)
}

#[cfg(target_os = "linux")]
fn is_btrfs_fsid(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let widths = [8, 4, 4, 4, 12];
    for (part, width) in parts.iter().zip(widths.iter()) {
        if part.len() != *width || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn read_block_dev(block_class: &Path, name: &str) -> Option<(u64, u64)> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return None;
    }
    let raw = fs::read_to_string(block_class.join(name).join("dev")).ok()?;
    parse_dev_num(raw.trim())
}

#[cfg(target_os = "linux")]
pub fn parse_dev_num(s: &str) -> Option<(u64, u64)> {
    let (maj_str, min_str) = s.split_once(':')?;
    if maj_str.is_empty() || min_str.is_empty() || min_str.contains(':') {
        return None;
    }
    let major = maj_str.parse::<u32>().ok()? as u64;
    let minor = min_str.parse::<u32>().ok()? as u64;
    Some((major, minor))
}

#[cfg(target_os = "linux")]
fn canonical_subvol(id: &str) -> Option<String> {
    let n = id.parse::<u64>().ok()?;
    Some(n.to_string())
}

#[cfg(target_os = "linux")]
fn btrfs_dev_name(source: &str) -> String {
    let Some(rest) = source.strip_prefix("/dev/") else {
        return String::new();
    };
    if rest.is_empty() || rest.contains('/') || rest == "." || rest == ".." {
        return String::new();
    }
    rest.to_string()
}

#[cfg(target_os = "linux")]
pub(crate) fn unescape_mountinfo(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(oct_str) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(val) = u8::from_str_radix(oct_str, 8) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn clean_posix_path(p: &str) -> String {
    let rooted = p.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !rooted {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        if rooted {
            "/".to_string()
        } else {
            ".".to_string()
        }
    } else if rooted {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}
