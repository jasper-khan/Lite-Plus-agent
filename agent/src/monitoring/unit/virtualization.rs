use std::fs;
use std::path::Path;
use std::process::Command;

pub fn virtualized() -> String {
    if cfg!(windows) {
        return detect_by_cpuid();
    }

    if let Ok(out) = Command::new("systemd-detect-virt").output() {
        if out.status.success() {
            let virt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !virt.is_empty() {
                return virt;
            }
        }
    }

    let ct = detect_container();
    if !ct.is_empty() {
        return ct;
    }

    detect_by_cpuid()
}

pub fn detect_by_cpuid() -> String {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;

        #[allow(unused_unsafe)]
        let leaf1 = unsafe { __cpuid(1) };
        if (leaf1.ecx & (1 << 31)) == 0 {
            return "none".to_string();
        }
        #[allow(unused_unsafe)]
        let hv = unsafe { __cpuid(0x4000_0000) };
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&hv.ebx.to_le_bytes());
        bytes[4..8].copy_from_slice(&hv.ecx.to_le_bytes());
        bytes[8..12].copy_from_slice(&hv.edx.to_le_bytes());
        let vendor = String::from_utf8_lossy(&bytes)
            .trim_matches(char::from(0))
            .trim()
            .to_ascii_lowercase();
        map_hypervisor_vendor(&vendor)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        "none".to_string()
    }
}

pub(crate) fn map_hypervisor_vendor(vendor: &str) -> String {
    let lower = vendor.to_ascii_lowercase();
    let table: &[(&str, &[&str])] = &[
        ("kvm", &["kvm"]),
        ("microsoft", &["microsoft", "hyper-v", "msvm", "mshyperv"]),
        ("vmware", &["vmware"]),
        ("xen", &["xen"]),
        ("bhyve", &["bhyve"]),
        ("qemu", &["qemu"]),
        ("parallels", &["parallels"]),
        ("oracle", &["oracle", "virtualbox", "vbox"]),
        ("acrn", &["acrn"]),
    ];
    for &(name, keys) in table {
        for &key in keys {
            if lower == key || lower.contains(key) {
                return name.to_string();
            }
        }
    }
    if !lower.is_empty() {
        lower
    } else {
        "virtualized".to_string()
    }
}

pub fn detect_container() -> String {
    if file_exists("/.dockerenv") {
        return "docker".to_string();
    }
    if file_exists("/run/.containerenv") {
        let s = parse_cgroup_for_container_file();
        if !s.is_empty() {
            return s;
        }
        return "container".to_string();
    }
    let s = parse_cgroup_for_container_file();
    if !s.is_empty() {
        return s;
    }
    if file_exists("/dev/.lxc-boot-id") {
        return "lxc".to_string();
    }
    if file_exists("/.lite-agent-container") || file_exists("/.komari-agent-container") {
        return "container".to_string();
    }
    String::new()
}

fn file_exists(p: &str) -> bool {
    fs::metadata(Path::new(p))
        .map(|m| !m.is_dir())
        .unwrap_or(false)
}

fn parse_cgroup_for_container_file() -> String {
    let Ok(data) = fs::read_to_string("/proc/self/cgroup") else {
        return String::new();
    };
    parse_cgroup_for_container(&data)
}

pub fn parse_cgroup_for_container(content: &str) -> String {
    let lower = content.to_ascii_lowercase();
    let mut saw_podman = false;
    let mut saw_crio = false;
    let mut saw_kube = false;
    let mut saw_lxc = false;

    for raw_line in lower.lines() {
        let line = raw_line.trim();
        let path = line.splitn(3, ':').nth(2).unwrap_or(line);

        if matches_docker_cgroup(path) {
            return "docker".to_string();
        }
        if matches_podman_cgroup(path) {
            saw_podman = true;
        }
        if matches_crio_cgroup(path) {
            saw_crio = true;
        }
        if matches_kube_cgroup(path) {
            saw_kube = true;
        }
        if matches_lxc_cgroup(path) {
            saw_lxc = true;
        }
    }

    if saw_podman {
        "podman".to_string()
    } else if saw_crio {
        "container".to_string()
    } else if saw_kube {
        "kubernetes".to_string()
    } else if saw_lxc {
        "lxc".to_string()
    } else {
        String::new()
    }
}

fn is_hex_id(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_uuid_in(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 36 {
        return false;
    }
    for i in 0..=bytes.len() - 36 {
        let w = &bytes[i..i + 36];
        if w[8] == b'-'
            && w[13] == b'-'
            && w[18] == b'-'
            && w[23] == b'-'
            && w.iter()
                .enumerate()
                .all(|(idx, &b)| matches!(idx, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}

fn strip_optional_scope(s: &str) -> &str {
    s.strip_suffix(".scope").unwrap_or(s)
}

fn matches_docker_cgroup(path: &str) -> bool {
    let stripped = strip_optional_scope(path);
    for prefix in ["/docker/", "/docker-", "/cri-containerd/", "/cri-containerd-"] {
        if let Some(idx) = stripped.rfind(prefix) {
            let tail = &stripped[idx + prefix.len()..];
            if is_hex_id(tail, 12, 64) {
                return true;
            }
        }
    }
    false
}

fn matches_podman_cgroup(path: &str) -> bool {
    let stripped = strip_optional_scope(path);
    for prefix in ["/libpod-", "/libpod_", "/podman-", "/podman_"] {
        if let Some(idx) = stripped.rfind(prefix) {
            let tail = &stripped[idx + prefix.len()..];
            if is_hex_id(tail, 12, 64) {
                return true;
            }
        }
    }
    false
}

fn matches_crio_cgroup(path: &str) -> bool {
    let Some(stripped) = path.strip_suffix(".scope") else {
        return false;
    };
    if let Some(idx) = stripped.rfind("/crio-") {
        let tail = &stripped[idx + "/crio-".len()..];
        return is_hex_id(tail, 12, 64);
    }
    false
}

fn matches_kube_cgroup(path: &str) -> bool {
    if let Some(idx) = path.find("/kubepods/") {
        return is_uuid_in(&path[idx + "/kubepods/".len()..]);
    }
    if let Some(idx) = path.find("/kubepods.") {
        return is_uuid_in(&path[idx + "/kubepods.".len()..]);
    }
    false
}

fn matches_lxc_cgroup(path: &str) -> bool {
    if let Some(idx) = path.rfind("/lxc/") {
        let tail = &path[idx + "/lxc/".len()..];
        return !tail.is_empty() && !tail.contains('/');
    }
    false
}
