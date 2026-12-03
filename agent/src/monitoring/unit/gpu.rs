use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(not(windows))]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DetailedGpuInfo {
    pub name: String,
    pub memory_total: u64,
    pub memory_used: u64,
    pub utilization: f64,
    pub temperature: u64,
}

pub fn format_gpu_name_list(names: &[String]) -> String {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let entry = counts.entry(name.to_string()).or_insert(0);
        if *entry == 0 {
            order.push(name.to_string());
        }
        *entry += 1;
    }
    if order.is_empty() {
        return "None".to_string();
    }
    let formatted: Vec<String> = order
        .into_iter()
        .map(|name| {
            let c = counts[&name];
            if c > 1 {
                format!("{name} × {c}")
            } else {
                name
            }
        })
        .collect();
    formatted.join(", ")
}

pub fn gpu_name() -> String {
    #[cfg(target_os = "linux")]
    {
        let name = get_from_lspci();
        if name != "None" {
            return name;
        }
        let name = get_from_sysfs_drm();
        if name != "None" {
            return name;
        }
        "None".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("system_profiler")
            .arg("SPDisplaysDataType")
            .output()
        else {
            return "Unknown".to_string();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut names = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("Chipset Model:") {
                names.push(rest.trim().to_string());
            }
        }
        format_gpu_name_list(&names)
    }
    #[cfg(target_os = "freebsd")]
    {
        let Ok(out) = Command::new("pciconf").arg("-lv").output() else {
            return "Unknown".to_string();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut names = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.contains("VGA") || trimmed.contains("Display") {
                names.push(trimmed.to_string());
            }
        }
        format_gpu_name_list(&names)
    }
    #[cfg(windows)]
    {
        gpu_name_windows()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        "None".to_string()
    }
}

#[cfg(target_os = "linux")]
fn get_from_lspci() -> String {
    let Ok(out) = Command::new("lspci").output() else {
        return "None".to_string();
    };
    if !out.status.success() {
        return "None".to_string();
    }
    parse_lspci_gpu_output(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "linux")]
pub fn parse_lspci_gpu_output(output: &str) -> String {
    const PRIORITY_VENDORS: &[&str] = &[
        "nvidia",
        "amd",
        "radeon",
        "intel",
        "arc",
        "snap",
        "qualcomm",
        "snapdragon",
    ];
    let lines: Vec<&str> = output.lines().collect();

    let extract_name = |line: &str| -> String {
        let Some(idx) = line.rfind(':') else {
            return String::new();
        };
        if idx + 1 >= line.len() {
            return String::new();
        }
        let mut name = line[idx + 1..].trim();
        if let Some(paren_idx) = name.rfind('(') {
            name = name[..paren_idx].trim();
        }
        name.to_string()
    };

    let mut result = Vec::new();
    for &line in &lines {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("vga") && !lower.contains("3d") && !lower.contains("display") {
            continue;
        }
        if PRIORITY_VENDORS.iter().any(|v| lower.contains(v)) {
            let name = extract_name(line);
            if !name.is_empty() && !is_excluded_lspci_gpu_name(&name) {
                result.push(name);
            }
        }
    }
    if !result.is_empty() {
        return format_gpu_name_list(&result);
    }

    for &line in &lines {
        let lower = line.to_ascii_lowercase();
        if lower.contains("vga") || lower.contains("3d") || lower.contains("display") {
            let name = extract_name(line);
            if !name.is_empty() && !is_excluded_lspci_gpu_name(&name) {
                result.push(name);
            }
        }
    }
    if !result.is_empty() {
        return format_gpu_name_list(&result);
    }
    "None".to_string()
}

#[cfg(target_os = "linux")]
fn is_excluded_lspci_gpu_name(name: &str) -> bool {
    if name.starts_with("1111") {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("virtio")
        || lower.contains("vmware")
        || lower.contains("qxl")
        || lower.contains("hyper-v")
    {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("cirrus logic ") {
        let rest = rest
            .strip_prefix("cl-")
            .or_else(|| rest.strip_prefix("cl "))
            .or_else(|| rest.strip_prefix("cl"))
            .unwrap_or(rest);
        if rest.starts_with("gd 5") {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn get_from_sysfs_drm() -> String {
    const EXCLUDED_DRIVERS: &[&str] = &[
        "virtio-pci",
        "virtio_gpu",
        "bochs-drm",
        "qxl",
        "vmwgfx",
        "cirrus",
        "vboxvideo",
        "hyperv_fb",
        "simpledrm",
        "simplefb",
        "cirrus-qemu",
    ];

    let mut result = Vec::new();
    let mut append_name = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !is_excluded_sysfs_gpu_name(trimmed) {
            result.push(trimmed.to_string());
        }
    };

    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if !is_drm_card_path(&path) {
                continue;
            }
            let Ok(driver_link) = fs::read_link(path.join("device").join("driver")) else {
                continue;
            };
            let driver_name = driver_link
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if EXCLUDED_DRIVERS.contains(&driver_name) {
                continue;
            }
            if let Ok(compat) = fs::read(path.join("device").join("of_node").join("compatible")) {
                let exact = parse_soc_model(driver_name, &compat);
                if !exact.is_empty() {
                    append_name(&exact);
                    continue;
                }
            }
            match driver_name {
                "vc4" | "vc4-drm" => append_name("Broadcom VideoCore IV/VI (Raspberry Pi)"),
                "v3d" | "v3d-drm" => append_name("Broadcom V3D (Raspberry Pi 4/5)"),
                "msm" | "msm_drm" => append_name("Qualcomm Adreno (Unknown Model)"),
                "panfrost" => append_name("ARM Mali (Panfrost)"),
                "lima" => append_name("ARM Mali (Lima)"),
                "sun4i-drm" | "sunxi-drm" => append_name("Allwinner Display Engine"),
                "tegra" => append_name("NVIDIA Tegra"),
                "ast" => append_name("ASPEED Technology, Inc. ASPEED Graphics Family"),
                "i915" | "i915-drm" => append_name("Intel Integrated Graphics"),
                "mgag200" => append_name("Matrox G200 Series"),
                other if !other.is_empty() => {
                    append_name(&format!("Direct Render Manager {other}"))
                }
                _ => {}
            }
        }
    }

    if !result.is_empty() {
        return format_gpu_name_list(&result);
    }

    if let Ok(model_bytes) = fs::read("/sys/firmware/devicetree/base/model") {
        let model = String::from_utf8_lossy(&model_bytes);
        if model.contains("Raspberry Pi") {
            return "Broadcom VideoCore (Integrated)".to_string();
        }
    }
    "None".to_string()
}

#[cfg(target_os = "linux")]
pub(crate) fn is_drm_card_path(path: &Path) -> bool {
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(suffix) = base.strip_prefix("card") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(target_os = "linux")]
fn is_excluded_sysfs_gpu_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("virtio")
        || lower.contains("vmware")
        || lower.contains("qxl")
        || lower.contains("hyper-v")
        || lower.contains("cirrus")
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_soc_model(driver: &str, raw_bytes: &[u8]) -> String {
    let replaced: Vec<u8> = raw_bytes
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect();
    let lower = String::from_utf8_lossy(&replaced).to_ascii_lowercase();

    if driver == "msm" || lower.contains("adreno") {
        if let Some(num) = find_after_prefix_digits(&lower, "adreno-", "adreno_") {
            return format!("Qualcomm Adreno {num}");
        }
        return "Qualcomm Adreno".to_string();
    }

    if driver == "panfrost" || driver == "lima" || lower.contains("mali") {
        if let Some(model) = find_mali_model(&lower) {
            return format!("ARM Mali {}", model.to_ascii_uppercase());
        }
        return "ARM Mali".to_string();
    }

    if driver == "vc4" || driver == "vc4-drm" || driver == "v3d" {
        if lower.contains("bcm2712") {
            return "Broadcom VideoCore VII (Pi 5)".to_string();
        }
        if lower.contains("bcm2711") {
            return "Broadcom VideoCore VI (Pi 4)".to_string();
        }
        if lower.contains("bcm2837") || lower.contains("bcm2835") {
            return "Broadcom VideoCore IV".to_string();
        }
    }

    if lower.contains("allwinner") || lower.contains("sun50i") || lower.contains("sun8i") {
        if let Some(model) = find_sunxi_model(&lower) {
            return format!("Allwinner {}", model.to_ascii_uppercase());
        }
        return "Allwinner Display Engine".to_string();
    }

    if driver == "tegra" {
        if lower.contains("tegra194") {
            return "NVIDIA Tegra Xavier".to_string();
        }
        if lower.contains("tegra234") {
            return "NVIDIA Orin".to_string();
        }
        if lower.contains("tegra210") {
            return "NVIDIA Tegra X1".to_string();
        }
    }

    String::new()
}

#[cfg(target_os = "linux")]
fn find_after_prefix_digits<'a>(s: &'a str, p1: &str, p2: &str) -> Option<&'a str> {
    for p in [p1, p2] {
        if let Some(idx) = s.find(p) {
            let tail = &s[idx + p.len()..];
            let end = tail
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if end > 0 {
                return Some(&tail[..end]);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_mali_model(s: &str) -> Option<&str> {
    for p in ["mali-", "mali_"] {
        if let Some(idx) = s.find(p) {
            let tail = &s[idx + p.len()..];
            let bytes = tail.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_digit() {
                let end = 1 + bytes[1..].iter().take_while(|b| b.is_ascii_digit()).count();
                return Some(&tail[..end]);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_sunxi_model(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 5 < bytes.len() {
        if &bytes[i..i + 3] == b"sun" {
            let mut j = i + 3;
            let digits_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > digits_start && j + 2 < bytes.len() && bytes[j] == b'i' && bytes[j + 1] == b'-' {
                let start = j + 2;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                if end > start {
                    return Some(&s[start..end]);
                }
            }
        }
        i += 1;
    }
    None
}

// --- Detailed GPU info (Linux NVIDIA / AMD ROCm / AMD sysfs; non-Linux fallback) ---

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GpuVendor {
    Amd,
    Nvidia,
}

#[cfg(target_os = "linux")]
static VENDOR_TYPE: OnceLock<GpuVendor> = OnceLock::new();

#[cfg(target_os = "linux")]
fn detailed_vendor() -> GpuVendor {
    *VENDOR_TYPE.get_or_init(|| {
        if get_nvidia_detailed_stat().is_ok() {
            GpuVendor::Nvidia
        } else {
            GpuVendor::Amd
        }
    })
}

pub fn get_detailed_gpu_host() -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        match detailed_vendor() {
            GpuVendor::Nvidia => get_nvidia_detailed_host(),
            GpuVendor::Amd => get_amd_detailed_host(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("detailed GPU monitoring not supported on this platform".to_string())
    }
}

pub fn get_detailed_gpu_state() -> Result<Vec<f64>, String> {
    #[cfg(target_os = "linux")]
    {
        match detailed_vendor() {
            GpuVendor::Nvidia => get_nvidia_detailed_stat(),
            GpuVendor::Amd => get_amd_detailed_stat(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("detailed GPU monitoring not supported on this platform".to_string())
    }
}

pub fn get_detailed_gpu_info() -> Result<Vec<DetailedGpuInfo>, String> {
    #[cfg(target_os = "linux")]
    {
        match detailed_vendor() {
            GpuVendor::Nvidia => get_nvidia_detailed_info(),
            GpuVendor::Amd => get_amd_detailed_info(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("detailed GPU monitoring not supported on this platform".to_string())
    }
}

// --- NVIDIA SMI XML parsing ---

#[cfg(target_os = "linux")]
fn poll_nvidia_smi() -> Result<String, String> {
    let bin = if Path::new("/usr/bin/nvidia-smi").exists() {
        "/usr/bin/nvidia-smi"
    } else {
        "nvidia-smi"
    };
    let out = Command::new(bin)
        .args(["-q", "-x"])
        .output()
        .map_err(|_| "nvidia-smi tool not found".to_string())?;
    if !out.status.success() {
        return Err("nvidia-smi exited with non-zero status".to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn get_nvidia_detailed_info() -> Result<Vec<DetailedGpuInfo>, String> {
    let xml = poll_nvidia_smi()?;
    parse_nvidia_smi_xml(&xml)
}

#[cfg(target_os = "linux")]
fn get_nvidia_detailed_host() -> Result<Vec<String>, String> {
    let infos = get_nvidia_detailed_info()?;
    Ok(infos
        .into_iter()
        .filter(|g| !g.name.is_empty())
        .map(|g| g.name)
        .collect())
}

#[cfg(target_os = "linux")]
fn get_nvidia_detailed_stat() -> Result<Vec<f64>, String> {
    let infos = get_nvidia_detailed_info()?;
    Ok(infos.into_iter().map(|g| g.utilization).collect())
}

pub fn parse_nvidia_smi_xml(xml: &str) -> Result<Vec<DetailedGpuInfo>, String> {
    let mut infos = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<gpu") {
        let after_tag = &rest[start + 4..];
        let next_byte = after_tag.as_bytes().first().copied();
        if !matches!(next_byte, Some(b) if b == b'>' || b.is_ascii_whitespace()) {
            rest = after_tag;
            continue;
        }
        let Some(open_end) = after_tag.find('>') else {
            break;
        };
        let body_start = &after_tag[open_end + 1..];
        let Some(end) = body_start.find("</gpu>") else {
            break;
        };
        let block = &body_start[..end];
        rest = &body_start[end + "</gpu>".len()..];

        let name = extract_xml_tag(block, "product_name").unwrap_or_default();
        let util_block = extract_xml_tag(block, "utilization").unwrap_or_default();
        let gpu_util_str = extract_xml_tag(&util_block, "gpu_util").unwrap_or_default();
        let fb_block = extract_xml_tag(block, "fb_memory_usage").unwrap_or_default();
        let mem_total_str = extract_xml_tag(&fb_block, "total").unwrap_or_default();
        let mem_used_str = extract_xml_tag(&fb_block, "used").unwrap_or_default();
        let temp_block = extract_xml_tag(block, "temperature").unwrap_or_default();
        let gpu_temp_str = extract_xml_tag(&temp_block, "gpu_temp").unwrap_or_default();

        infos.push(DetailedGpuInfo {
            name: xml_unescape(name.trim()),
            memory_total: parse_nvidia_memory_mib(&mem_total_str).unwrap_or(0),
            memory_used: parse_nvidia_memory_mib(&mem_used_str).unwrap_or(0),
            utilization: parse_percentage(&gpu_util_str).unwrap_or(0.0),
            temperature: parse_temperature(&gpu_temp_str).unwrap_or(0),
        });
    }
    if infos.is_empty() {
        return Err("no <gpu> entries found in nvidia-smi XML".to_string());
    }
    Ok(infos)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_percentage(value: &str) -> Result<f64, String> {
    let cleaned = value.trim().trim_end_matches('%').trim();
    if cleaned.is_empty() {
        return Ok(0.0);
    }
    cleaned.parse::<f64>().map_err(|e| e.to_string())
}

fn parse_nvidia_memory_mib(value: &str) -> Result<u64, String> {
    let cleaned = value.trim().trim_end_matches("MiB").trim();
    if cleaned.is_empty() {
        return Ok(0);
    }
    let mib = cleaned.parse::<u64>().map_err(|e| e.to_string())?;
    Ok(mib.saturating_mul(1024 * 1024))
}

fn parse_temperature(value: &str) -> Result<u64, String> {
    let cleaned = value.trim().trim_end_matches('C').trim();
    if cleaned.is_empty() {
        return Ok(0);
    }
    cleaned
        .parse::<u64>()
        .or_else(|_| cleaned.parse::<f64>().map(|v| v.max(0.0) as u64))
        .map_err(|e| e.to_string())
}

// --- AMD ROCm SMI JSON + amdgpu sysfs ---

#[cfg(target_os = "linux")]
fn poll_rocm_smi() -> Result<String, String> {
    let bin = if Path::new("/opt/rocm/bin/rocm-smi").exists() {
        "/opt/rocm/bin/rocm-smi"
    } else {
        "rocm-smi"
    };
    let out = Command::new(bin)
        .args(["--showallinfo", "--json"])
        .output()
        .map_err(|_| "rocm-smi tool not found".to_string())?;
    if !out.status.success() {
        return Err("rocm-smi exited with non-zero status".to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn parse_rocm_smi_json(raw: &str) -> Result<Vec<DetailedGpuInfo>, String> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "rocm-smi JSON root is not object".to_string())?;
    let mut keys: Vec<&String> = obj.keys().filter(|k| k.starts_with("card")).collect();
    keys.sort();
    let mut infos = Vec::new();
    for key in keys {
        let Some(card) = obj.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        let get_str = |field: &str| -> &str {
            card.get(field).and_then(|v| v.as_str()).unwrap_or("")
        };
        let name = get_str("Card series").to_string();
        let utilization = parse_percentage(get_str("GPU use (%)")).unwrap_or(0.0);
        let memory_total = get_str("VRAM Total Memory (B)")
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let memory_used = get_str("VRAM Total Used Memory (B)")
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let temperature =
            parse_temperature(get_str("Temperature (Sensor junction) (C)")).unwrap_or(0);
        infos.push(DetailedGpuInfo {
            name,
            memory_total,
            memory_used,
            utilization,
            temperature,
        });
    }
    Ok(infos)
}

#[cfg(target_os = "linux")]
fn get_amd_detailed_info() -> Result<Vec<DetailedGpuInfo>, String> {
    if let Ok(raw) = poll_rocm_smi() {
        if let Ok(infos) = parse_rocm_smi_json(&raw) {
            if !infos.is_empty() {
                return Ok(infos);
            }
        }
    }
    get_amd_sysfs_detailed_info_from(Path::new("/sys/class/drm"))
}

#[cfg(target_os = "linux")]
fn get_amd_detailed_host() -> Result<Vec<String>, String> {
    let infos = get_amd_detailed_info()?;
    let names: Vec<String> = infos
        .into_iter()
        .filter(|i| !i.name.is_empty())
        .map(|i| i.name)
        .collect();
    if names.is_empty() {
        return Err("no AMD GPU found in sysfs".to_string());
    }
    Ok(names)
}

#[cfg(target_os = "linux")]
fn get_amd_detailed_stat() -> Result<Vec<f64>, String> {
    let infos = get_amd_detailed_info()?;
    Ok(infos.into_iter().map(|i| i.utilization).collect())
}

#[cfg(target_os = "linux")]
pub fn get_amd_sysfs_detailed_info_from(drm_dir: &Path) -> Result<Vec<DetailedGpuInfo>, String> {
    let cards = list_amd_sysfs_cards_from(drm_dir)?;
    let fallback_name = gpu_name();
    let mut infos = Vec::with_capacity(cards.len());
    for mut card in cards {
        if card.name.is_empty() || card.name == "None" {
            card.name = fallback_name.clone();
        }
        if card.name.is_empty() || card.name == "None" {
            card.name = "AMD GPU".to_string();
        }
        infos.push(card);
    }
    Ok(infos)
}

#[cfg(target_os = "linux")]
pub fn list_amd_sysfs_cards_from(drm_dir: &Path) -> Result<Vec<DetailedGpuInfo>, String> {
    let entries = fs::read_dir(drm_dir).map_err(|e| e.to_string())?;
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    let mut cards = Vec::new();
    for path in paths {
        if !is_drm_card_path(&path) {
            continue;
        }
        let device_dir = path.join("device");
        let Ok(driver_link) = fs::read_link(device_dir.join("driver")) else {
            continue;
        };
        if driver_link.file_name().and_then(|s| s.to_str()) != Some("amdgpu") {
            continue;
        }
        let Ok(busy) = read_sysfs_float(&device_dir.join("gpu_busy_percent")) else {
            continue;
        };
        let name = read_amd_sysfs_name(&device_dir);
        let temperature = read_amd_sysfs_temperature(&device_dir);
        let memory_total = read_sysfs_uint(&device_dir.join("mem_info_vram_total")).unwrap_or(0);
        let memory_used = read_sysfs_uint(&device_dir.join("mem_info_vram_used")).unwrap_or(0);
        cards.push(DetailedGpuInfo {
            name,
            memory_total,
            memory_used,
            utilization: busy,
            temperature,
        });
    }
    if cards.is_empty() {
        return Err("no amdgpu sysfs metrics found".to_string());
    }
    Ok(cards)
}

#[cfg(target_os = "linux")]
fn read_amd_sysfs_name(device_dir: &Path) -> String {
    for fname in ["product_name", "product_description"] {
        if let Ok(data) = fs::read_to_string(device_dir.join(fname)) {
            let v = data.trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

#[cfg(target_os = "linux")]
fn read_amd_sysfs_temperature(device_dir: &Path) -> u64 {
    let hwmon_root = device_dir.join("hwmon");
    let Ok(hwmons) = fs::read_dir(&hwmon_root) else {
        return 0;
    };
    let mut dirs: Vec<_> = hwmons
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.starts_with("hwmon"))
                .unwrap_or(false)
        })
        .collect();
    dirs.sort();

    let mut fallback = 0u64;
    for hwmon in dirs {
        let Ok(files) = fs::read_dir(&hwmon) else {
            continue;
        };
        let mut names: Vec<String> = files
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .collect();
        names.sort();

        for name in &names {
            if name.starts_with("temp") && name.ends_with("_label") {
                let Ok(label_raw) = fs::read_to_string(hwmon.join(name)) else {
                    continue;
                };
                let label = label_raw.trim().to_ascii_lowercase();
                let input_name = format!("{}_input", name.trim_end_matches("_label"));
                let Ok(milli) = read_sysfs_uint(&hwmon.join(input_name)) else {
                    continue;
                };
                let celsius = milli / 1000;
                if label.contains("junction") || label.contains("edge") {
                    return celsius;
                }
                if fallback == 0 {
                    fallback = celsius;
                }
            }
        }
        if fallback == 0 {
            for name in &names {
                if name.starts_with("temp") && name.ends_with("_input") {
                    if let Ok(milli) = read_sysfs_uint(&hwmon.join(name)) {
                        fallback = milli / 1000;
                        break;
                    }
                }
            }
        }
    }
    fallback
}

#[cfg(target_os = "linux")]
fn read_sysfs_uint(path: &Path) -> Result<u64, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    raw.trim().parse::<u64>().map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn read_sysfs_float(path: &Path) -> Result<f64, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    raw.trim().parse::<f64>().map_err(|e| e.to_string())
}

// --- Windows DXGI GPU enumeration ---

#[cfg(windows)]
fn gpu_name_windows() -> String {
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    #[repr(C)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }
    #[repr(C)]
    struct DxgiAdapterDesc1 {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid: Luid,
        flags: u32,
    }
    #[repr(C)]
    struct IDxgiFactory1Vtbl {
        query_interface: usize,
        add_ref: usize,
        release: unsafe extern "system" fn(*mut IDxgiFactory1) -> u32,
        set_private_data: usize,
        set_private_data_interface: usize,
        get_private_data: usize,
        get_parent: usize,
        enum_adapters: usize,
        make_window_association: usize,
        get_window_association: usize,
        create_swap_chain: usize,
        create_software_adapter: usize,
        enum_adapters1:
            unsafe extern "system" fn(*mut IDxgiFactory1, u32, *mut *mut IDxgiAdapter1) -> u32,
        is_current: usize,
    }
    #[repr(C)]
    struct IDxgiFactory1 {
        vtbl: *const IDxgiFactory1Vtbl,
    }
    #[repr(C)]
    struct IDxgiAdapter1Vtbl {
        query_interface: usize,
        add_ref: usize,
        release: unsafe extern "system" fn(*mut IDxgiAdapter1) -> u32,
        set_private_data: usize,
        set_private_data_interface: usize,
        get_private_data: usize,
        get_parent: usize,
        enum_outputs: usize,
        get_desc: usize,
        check_interface_support: usize,
        get_desc1: unsafe extern "system" fn(*mut IDxgiAdapter1, *mut DxgiAdapterDesc1) -> u32,
    }
    #[repr(C)]
    struct IDxgiAdapter1 {
        vtbl: *const IDxgiAdapter1Vtbl,
    }

    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut std::ffi::c_void;
        fn FreeLibrary(h_lib_module: *mut std::ffi::c_void) -> i32;
        fn GetProcAddress(
            h_module: *mut std::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *const std::ffi::c_void;
    }

    const S_OK: u32 = 0x0000_0000;
    const DXGI_ERROR_NOT_FOUND: u32 = 0x887A_0002;
    const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 1 << 1;

    const IID_IDXGI_FACTORY1: Guid = Guid {
        data1: 0x770A_AE78,
        data2: 0xF26F,
        data3: 0x4DBA,
        data4: [0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87],
    };

    unsafe {
        let dll = LoadLibraryA(b"dxgi.dll\0".as_ptr());
        if dll.is_null() {
            return "Unknown".to_string();
        }
        let proc_ptr = GetProcAddress(dll, b"CreateDXGIFactory1\0".as_ptr());
        if proc_ptr.is_null() {
            FreeLibrary(dll);
            return "Unknown".to_string();
        }
        let create_factory: unsafe extern "system" fn(*const Guid, *mut *mut IDxgiFactory1) -> u32 =
            std::mem::transmute(proc_ptr);
        let mut factory: *mut IDxgiFactory1 = std::ptr::null_mut();
        let hr = create_factory(&IID_IDXGI_FACTORY1, &mut factory);
        if hr != S_OK || factory.is_null() {
            if !factory.is_null() {
                ((*(*factory).vtbl).release)(factory);
            }
            FreeLibrary(dll);
            return "Unknown".to_string();
        }

        let mut seen = std::collections::HashSet::<(i32, u32)>::new();
        let mut names = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut adapter: *mut IDxgiAdapter1 = std::ptr::null_mut();
            let hr = ((*(*factory).vtbl).enum_adapters1)(factory, idx, &mut adapter);
            if hr == DXGI_ERROR_NOT_FOUND {
                break;
            }
            if hr != S_OK || adapter.is_null() {
                if !adapter.is_null() {
                    ((*(*adapter).vtbl).release)(adapter);
                }
                break;
            }
            let mut desc: DxgiAdapterDesc1 = std::mem::zeroed();
            let hr_desc = ((*(*adapter).vtbl).get_desc1)(adapter, &mut desc);
            ((*(*adapter).vtbl).release)(adapter);
            if hr_desc != S_OK {
                break;
            }
            if (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0 {
                let key = (desc.adapter_luid.high_part, desc.adapter_luid.low_part);
                if seen.insert(key) {
                    let end = desc
                        .description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.description.len());
                    let name = String::from_utf16_lossy(&desc.description[..end]);
                    if !name.is_empty() {
                        names.push(name);
                    }
                }
            }
            idx += 1;
        }
        ((*(*factory).vtbl).release)(factory);
        FreeLibrary(dll);
        format_gpu_name_list(&names)
    }
}
