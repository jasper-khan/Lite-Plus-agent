#[cfg(not(windows))]
use std::process::Command;

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
use std::fs;
#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
use std::path::Path;

pub fn os_name() -> String {
    #[cfg(windows)]
    {
        os_name_windows()
    }
    #[cfg(target_os = "macos")]
    {
        match Command::new("sw_vers").arg("-productName").output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.is_empty() {
                    "macOS".to_string()
                } else {
                    s
                }
            }
            _ => "macOS".to_string(),
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        match Command::new("uname").arg("-sr").output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.is_empty() {
                    "FreeBSD".to_string()
                } else {
                    s
                }
            }
            _ => "FreeBSD".to_string(),
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    {
        os_name_linux()
    }
}

pub fn kernel_version() -> String {
    #[cfg(windows)]
    {
        kernel_version_windows()
    }
    #[cfg(not(windows))]
    {
        match Command::new("uname").arg("-r").output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.is_empty() {
                    "Unknown".to_string()
                } else {
                    s
                }
            }
            _ => "Unknown".to_string(),
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn os_name_linux() -> String {
    if let Some(android) = detect_android() {
        return android;
    }
    if let Some(pve) = detect_proxmox_ve() {
        return pve;
    }
    if let Some(syno) = detect_synology() {
        return syno;
    }
    if let Some(fnos) = detect_fnos() {
        return fnos;
    }
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn detect_fnos() -> Option<String> {
    let ver_path = Path::new("/usr/trim/BUILD_VERSION");
    if ver_path.is_file() {
        if let Ok(data) = fs::read_to_string(ver_path) {
            let v = data.trim();
            if !v.is_empty() {
                return Some(format!("fnOS {v}"));
            }
        }
    }
    if Path::new("/usr/trim").is_dir() {
        return Some("fnOS".to_string());
    }
    None
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn detect_synology() -> Option<String> {
    for file in ["/etc/synoinfo.conf", "/etc.defaults/synoinfo.conf"] {
        if Path::new(file).is_file() {
            if let Some(info) = read_synology_info(file) {
                return Some(info);
            }
        }
    }
    if Path::new("/usr/syno").is_dir() {
        return Some("Synology DSM".to_string());
    }
    None
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn read_synology_info(filename: &str) -> Option<String> {
    let content = fs::read_to_string(filename).ok()?;
    let mut unique = String::new();
    let mut udc = String::new();
    for line in content.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("unique=") {
            unique = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("udc_check_state=") {
            udc = v.trim_matches('"').to_string();
        }
    }
    if !unique.is_empty() && unique.contains("synology_") {
        let parts: Vec<&str> = unique.split('_').collect();
        if parts.len() >= 3 {
            let model = parts[parts.len() - 1].to_ascii_uppercase();
            if !udc.is_empty() {
                return Some(format!("Synology {model} DSM {udc}"));
            }
            return Some(format!("Synology {model} DSM"));
        }
    }
    None
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn detect_proxmox_ve() -> Option<String> {
    let out = Command::new("pveversion").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let output = String::from_utf8_lossy(&out.stdout);
    let mut version = String::new();
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("pve-manager/") {
            let parts: Vec<&str> = line.split('/').collect();
            if parts.len() >= 2 {
                let v = parts[1].split('~').next().unwrap_or(parts[1]);
                version = v.to_string();
            }
        }
    }
    let mut codename = String::new();
    if !version.is_empty() {
        if let Ok(osrel) = fs::read_to_string("/etc/os-release") {
            for line in osrel.lines() {
                if let Some(rest) = line.strip_prefix("VERSION_CODENAME=") {
                    codename = rest.trim().trim_matches('"').to_string();
                    break;
                }
            }
        }
    }
    if !version.is_empty() {
        if !codename.is_empty() {
            return Some(format!("Proxmox VE {version} ({codename})"));
        }
        return Some(format!("Proxmox VE {version}"));
    }
    Some("Proxmox VE".to_string())
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn detect_android() -> Option<String> {
    if let Ok(out) = Command::new("getprop")
        .arg("ro.build.version.release")
        .output()
    {
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !ver.is_empty() {
            let model = Command::new("getprop")
                .arg("ro.product.model")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let brand = Command::new("getprop")
                .arg("ro.product.brand")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            let mut result = format!("Android {ver}");
            if !model.is_empty() {
                if !brand.is_empty() && brand != model {
                    result.push_str(&format!(" ({brand} {model})"));
                } else {
                    result.push_str(&format!(" ({model})"));
                }
            }
            return Some(result);
        }
    }

    if Path::new("/system/build.prop").exists() {
        return Some(read_android_build_prop());
    }

    let dir_count = ["/system/app", "/system/priv-app", "/data/app", "/sdcard"]
        .iter()
        .filter(|d| Path::new(d).is_dir())
        .count();
    if dir_count >= 2 {
        return Some("Android".to_string());
    }
    None
}

#[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
fn read_android_build_prop() -> String {
    let Ok(content) = fs::read_to_string("/system/build.prop") else {
        return "Android".to_string();
    };
    let mut ver = String::new();
    let mut model = String::new();
    let mut brand = String::new();
    for line in content.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("ro.build.version.release=") {
            ver = v.to_string();
        } else if let Some(v) = line.strip_prefix("ro.product.model=") {
            model = v.to_string();
        } else if let Some(v) = line.strip_prefix("ro.product.brand=") {
            brand = v.to_string();
        }
        if !ver.is_empty() && !model.is_empty() && !brand.is_empty() {
            break;
        }
    }
    if !ver.is_empty() {
        let mut result = format!("Android {ver}");
        if !model.is_empty() {
            if !brand.is_empty() && brand != model {
                result.push_str(&format!(" ({brand} {model})"));
            } else {
                result.push_str(&format!(" ({model})"));
            }
        }
        return result;
    }
    "Android".to_string()
}

#[cfg(windows)]
fn query_reg_value(value_name: &str) -> Option<String> {
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            value_name,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some((_, rest)) = line.split_once("REG_SZ") {
            return Some(rest.trim().to_string());
        }
        if let Some((_, rest)) = line.split_once("REG_DWORD") {
            let hex_or_dec = rest.trim();
            if let Some(hex) = hex_or_dec.strip_prefix("0x").or_else(|| hex_or_dec.strip_prefix("0X")) {
                if let Ok(v) = u64::from_str_radix(hex, 16) {
                    return Some(v.to_string());
                }
            }
            return Some(hex_or_dec.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn os_name_windows() -> String {
    let Some(product_name) = query_reg_value("ProductName") else {
        return "Microsoft Windows".to_string();
    };
    if product_name.contains("Server") || product_name.contains("Windows 11") {
        return product_name;
    }
    if let Some(build_str) = query_reg_value("CurrentBuild") {
        if let Ok(build) = build_str.parse::<u32>() {
            if build >= 22000 {
                if let Some(edition) = product_name.strip_prefix("Windows 10 ") {
                    return format!("Windows 11 {edition}");
                }
                if product_name == "Windows 10" {
                    return "Windows 11".to_string();
                }
                return product_name.replacen("Windows 10", "Windows 11", 1);
            }
        }
    }
    product_name
}

#[cfg(windows)]
fn kernel_version_windows() -> String {
    let Some(build) = query_reg_value("CurrentBuild") else {
        return "Unknown".to_string();
    };
    match query_reg_value("UBR") {
        Some(ubr) if !ubr.is_empty() => format!("{build}.{ubr}"),
        _ => build,
    }
}
