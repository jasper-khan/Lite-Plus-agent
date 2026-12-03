use std::path::Path;

use crate::utils::go_os;

pub const KOMARI_SERVICE_NAME: &str = "komari-agent";
pub const LITE_SERVICE_NAME: &str = "lite-agent";
pub const PLUS_SERVICE_NAME: &str = "lite-plus-agent";

pub const NEW_SERVICE_NAME: &str = PLUS_SERVICE_NAME;
pub const LEGACY_SERVICE_NAME: &str = KOMARI_SERVICE_NAME;

pub const KOMARI_PLIST_PREFIX: &str = "com.komari.";
pub const LITE_PLIST_PREFIX: &str = "com.lite.";
pub const PLUS_PLIST_PREFIX: &str = "com.liteplus.";

pub const SIDECAR_NAMES: &[&str] = &[
    "auto-discovery.json",
    "net_static.json",
    "net_static.json.bak",
    "nssm.exe",
    "node.json",
    "remote-control.state",
    "nodemgt-runner",
    "nodemgt-runner.exe",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub dir: String,
    pub binary_name: String,
    pub service: String,
    pub plist_label: String,
    pub user: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub from: Layout,
    pub to: Layout,
}

pub fn leftover_service_names() -> &'static [&'static str] {
    &[LITE_SERVICE_NAME, KOMARI_SERVICE_NAME]
}

fn join_for_os(base: &str, child: &str, goos: &str) -> String {
    if goos == "windows" {
        format!("{}\\{child}", base.trim_end_matches(['\\', '/']))
    } else {
        format!("{}/{child}", base.trim_end_matches('/'))
    }
}

pub fn plus_binary_name(goos: &str) -> &'static str {
    if goos == "windows" {
        "Lite-Plus-agent.exe"
    } else {
        "Lite-Plus-agent"
    }
}

pub fn plus_layouts(goos: &str, home: &str, program_files: &str) -> Vec<Layout> {
    match goos {
        "windows" => {
            let pf = if program_files.is_empty() {
                r"C:\Program Files"
            } else {
                program_files
            };
            vec![Layout {
                dir: join_for_os(pf, "Lite-Plus", goos),
                binary_name: plus_binary_name(goos).to_string(),
                service: PLUS_SERVICE_NAME.to_string(),
                plist_label: String::new(),
                user: false,
            }]
        }
        "darwin" => {
            let mut items = vec![Layout {
                dir: "/usr/local/lite-plus-agent".to_string(),
                binary_name: plus_binary_name(goos).to_string(),
                service: PLUS_SERVICE_NAME.to_string(),
                plist_label: format!("{PLUS_PLIST_PREFIX}{PLUS_SERVICE_NAME}"),
                user: false,
            }];
            if !home.is_empty() {
                items.push(Layout {
                    dir: join_for_os(home, ".lite-plus-agent", goos),
                    binary_name: plus_binary_name(goos).to_string(),
                    service: PLUS_SERVICE_NAME.to_string(),
                    plist_label: format!("{PLUS_PLIST_PREFIX}{PLUS_SERVICE_NAME}"),
                    user: true,
                });
            }
            items
        }
        _ => vec![Layout {
            dir: "/opt/lite-plus-agent".to_string(),
            binary_name: plus_binary_name(goos).to_string(),
            service: PLUS_SERVICE_NAME.to_string(),
            plist_label: String::new(),
            user: false,
        }],
    }
}

pub fn source_layouts(goos: &str, home: &str, program_files: &str) -> Vec<Layout> {
    match goos {
        "windows" => {
            let pf = if program_files.is_empty() {
                r"C:\Program Files"
            } else {
                program_files
            };
            vec![
                Layout {
                    dir: join_for_os(pf, "Komari", goos),
                    binary_name: "komari-agent.exe".to_string(),
                    service: KOMARI_SERVICE_NAME.to_string(),
                    plist_label: String::new(),
                    user: false,
                },
                Layout {
                    dir: join_for_os(pf, "Lite", goos),
                    binary_name: "Lite-agent.exe".to_string(),
                    service: LITE_SERVICE_NAME.to_string(),
                    plist_label: String::new(),
                    user: false,
                },
            ]
        }
        "darwin" => {
            let mut items = vec![
                Layout {
                    dir: "/usr/local/komari".to_string(),
                    binary_name: "agent".to_string(),
                    service: KOMARI_SERVICE_NAME.to_string(),
                    plist_label: format!("{KOMARI_PLIST_PREFIX}{KOMARI_SERVICE_NAME}"),
                    user: false,
                },
                Layout {
                    dir: "/usr/local/lite-agent".to_string(),
                    binary_name: "Lite-agent".to_string(),
                    service: LITE_SERVICE_NAME.to_string(),
                    plist_label: format!("{LITE_PLIST_PREFIX}{LITE_SERVICE_NAME}"),
                    user: false,
                },
            ];
            if !home.is_empty() {
                items.push(Layout {
                    dir: join_for_os(home, ".komari", goos),
                    binary_name: "agent".to_string(),
                    service: KOMARI_SERVICE_NAME.to_string(),
                    plist_label: format!("{KOMARI_PLIST_PREFIX}{KOMARI_SERVICE_NAME}"),
                    user: true,
                });
                items.push(Layout {
                    dir: join_for_os(home, ".lite-agent", goos),
                    binary_name: "Lite-agent".to_string(),
                    service: LITE_SERVICE_NAME.to_string(),
                    plist_label: format!("{LITE_PLIST_PREFIX}{LITE_SERVICE_NAME}"),
                    user: true,
                });
            }
            items
        }
        _ => vec![
            Layout {
                dir: "/opt/komari".to_string(),
                binary_name: "agent".to_string(),
                service: KOMARI_SERVICE_NAME.to_string(),
                plist_label: String::new(),
                user: false,
            },
            Layout {
                dir: "/opt/lite-agent".to_string(),
                binary_name: "Lite-agent".to_string(),
                service: LITE_SERVICE_NAME.to_string(),
                plist_label: String::new(),
                user: false,
            },
        ],
    }
}

/// Strips Windows verbatim prefixes (`\\?\` and `\\?\UNC\`) returned by
/// `std::fs::canonicalize`, matching Go `filepath.EvalSymlinks` regular paths.
pub fn strip_windows_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(r"UNC\") {
            return format!(r"\\{}", &rest[4..]);
        }
        return rest.to_string();
    }
    path.to_string()
}

pub(crate) fn clean_path_str(p: &str, goos: &str) -> String {
    let is_win = goos == "windows";
    let sep = if is_win { '\\' } else { '/' };
    let normalized = if is_win {
        strip_windows_verbatim_prefix(&p.replace('/', "\\"))
    } else {
        p.to_string()
    };

    let bytes = normalized.as_bytes();
    let (prefix, rest, is_unc) = if is_win && normalized.starts_with(r"\\") {
        (r"\\", &normalized[2..], true)
    } else if is_win
        && bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
    {
        (&normalized[..2], &normalized[2..], false)
    } else {
        ("", normalized.as_str(), false)
    };
    let rooted = !is_unc && rest.starts_with(sep);
    let mut stack: Vec<&str> = Vec::new();
    for part in rest.split(sep) {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !rooted && !is_unc {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    let sep_s = sep.to_string();
    let joined = stack.join(&sep_s);
    if is_unc {
        return format!("{prefix}{joined}");
    }
    match (prefix.is_empty(), rooted, joined.is_empty()) {
        (true, true, true) => sep_s,
        (true, true, false) => format!("{sep}{joined}"),
        (true, false, true) => ".".to_string(),
        (true, false, false) => joined,
        (false, true, true) => format!("{prefix}{sep}"),
        (false, true, false) => format!("{prefix}{sep}{joined}"),
        (false, false, true) => format!("{prefix}."),
        (false, false, false) => format!("{prefix}{joined}"),
    }
}

pub fn same_dir(a: &str, b: &str, goos: &str) -> bool {
    let left = clean_path_str(a, goos);
    let right = clean_path_str(b, goos);
    if goos == "windows" {
        left.eq_ignore_ascii_case(&right)
    } else {
        left == right
    }
}

pub fn is_container<F>(stat: F) -> bool
where
    F: Fn(&Path) -> bool,
{
    for marker in [
        "/.lite-plus-agent-container",
        "/.lite-agent-container",
        "/.komari-agent-container",
    ] {
        if stat(Path::new(marker)) {
            return true;
        }
    }
    false
}

pub fn looks_like_container() -> bool {
    is_container(|p| p.exists())
}

pub fn looks_like_existing_install() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    looks_like_existing_install_with(
        go_os(),
        &exe.to_string_lossy(),
        &current_home(),
        &current_program_files(),
        |p| p.exists(),
    )
}

/// Reports a previous host agent that should keep remote control on.
/// Empty Plus install directories and Docker images are not treated as
/// upgrades unless sidecar data from an older agent is present.
pub fn looks_like_prior_host_install() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    looks_like_prior_host_install_with(
        go_os(),
        &exe.to_string_lossy(),
        &current_home(),
        &current_program_files(),
        |p| p.exists(),
    )
}

pub fn looks_like_prior_host_install_with<F>(
    goos: &str,
    executable: &str,
    home: &str,
    program_files: &str,
    stat: F,
) -> bool
where
    F: Fn(&Path) -> bool,
{
    if is_container(&stat) {
        return false;
    }
    let exec_dir = dir_of_for_os(executable, goos);
    if looks_like_layout_dir(&exec_dir, goos, home, program_files, true) {
        return true;
    }
    looks_like_upgrade_sidecar(Path::new(&exec_dir), &stat)
}

pub fn looks_like_existing_install_with<F>(
    goos: &str,
    executable: &str,
    home: &str,
    program_files: &str,
    stat: F,
) -> bool
where
    F: Fn(&Path) -> bool,
{
    if is_container(&stat) {
        return true;
    }
    let exec_dir = dir_of_for_os(executable, goos);
    if looks_like_layout_dir(&exec_dir, goos, home, program_files, false) {
        return true;
    }
    looks_like_upgrade_sidecar(Path::new(&exec_dir), &stat)
}

fn looks_like_layout_dir(
    exec_dir: &str,
    goos: &str,
    home: &str,
    program_files: &str,
    prior_only: bool,
) -> bool {
    let mut layouts = source_layouts(goos, home, program_files);
    if !prior_only {
        layouts.extend(plus_layouts(goos, home, program_files));
    }
    layouts
        .iter()
        .any(|item| same_dir(exec_dir, &item.dir, goos))
}

fn looks_like_upgrade_sidecar<F>(exec_dir: &Path, stat: &F) -> bool
where
    F: Fn(&Path) -> bool,
{
    for name in SIDECAR_NAMES {
        if matches!(
            *name,
            "nssm.exe" | "remote-control.state" | "nodemgt-runner" | "nodemgt-runner.exe"
        ) {
            continue;
        }
        if stat(&exec_dir.join(name)) {
            return true;
        }
    }
    false
}

pub fn dir_of_for_os(path: &str, goos: &str) -> String {
    let cleaned = clean_path_str(path, goos);
    let sep = if goos == "windows" { '\\' } else { '/' };
    match cleaned.rfind(sep) {
        Some(0) => sep.to_string(),
        Some(idx) => {
            if goos == "windows" && idx == 2 && cleaned.as_bytes().get(1) == Some(&b':') {
                cleaned[..=idx].to_string()
            } else {
                cleaned[..idx].to_string()
            }
        }
        None => ".".to_string(),
    }
}

fn matching_plus_layout(from: &Layout, targets: &[Layout]) -> Option<Layout> {
    if targets.is_empty() {
        return None;
    }
    if let Some(to) = targets.iter().find(|to| to.user == from.user) {
        return Some(to.clone());
    }
    Some(targets[0].clone())
}

pub fn detect_plan(goos: &str, executable: &str, home: &str, program_files: &str) -> Option<Plan> {
    let exec_dir = dir_of_for_os(executable, goos);
    let targets = plus_layouts(goos, home, program_files);
    for to in &targets {
        if same_dir(&exec_dir, &to.dir, goos) {
            return None;
        }
    }
    for mut from in source_layouts(goos, home, program_files) {
        if !same_dir(&exec_dir, &from.dir, goos) {
            continue;
        }
        let to = matching_plus_layout(&from, &targets)?;
        from.dir = exec_dir;
        return Some(Plan { from, to });
    }
    None
}

pub fn official_launchd_service_for_executable<F>(
    executable: &str,
    home: &str,
    plist_exists: F,
) -> Option<String>
where
    F: Fn(&str) -> bool,
{
    let exec_dir = dir_of_for_os(executable, "darwin");
    for item in plus_layouts("darwin", home, "") {
        if !same_dir(&exec_dir, &item.dir, "darwin") {
            continue;
        }
        let label = format!("{PLUS_PLIST_PREFIX}{PLUS_SERVICE_NAME}");
        if plist_exists(&label) {
            return Some(PLUS_SERVICE_NAME.to_string());
        }
        return None;
    }
    for item in source_layouts("darwin", home, "") {
        if !same_dir(&exec_dir, &item.dir, "darwin") {
            continue;
        }
        if !item.plist_label.is_empty() && plist_exists(&item.plist_label) {
            return Some(item.service);
        }
        return None;
    }
    None
}

pub fn on_modern_layout(goos: &str, executable: &str, home: &str, program_files: &str) -> bool {
    let exec_dir = dir_of_for_os(executable, goos);
    plus_layouts(goos, home, program_files)
        .iter()
        .any(|to| same_dir(&exec_dir, &to.dir, goos))
}

pub fn in_dir(path: &str, dir: &str, goos: &str) -> bool {
    let p = clean_path_str(path, goos);
    let d = clean_path_str(dir, goos);
    let sep = if goos == "windows" { '\\' } else { '/' };
    let (pl, dl) = if goos == "windows" {
        (p.to_ascii_lowercase(), d.to_ascii_lowercase())
    } else {
        (p, d)
    };
    if pl == dl {
        return true;
    }
    let prefix = if dl.ends_with(sep) {
        dl
    } else {
        format!("{dl}{sep}")
    };
    pl.starts_with(&prefix)
}

pub fn rewrite_path(path: &str, old_dir: &str, new_dir: &str, goos: &str) -> String {
    if path.is_empty() || !in_dir(path, old_dir, goos) {
        return path.to_string();
    }
    let p = clean_path_str(path, goos);
    let d = clean_path_str(old_dir, goos);
    let sep = if goos == "windows" { '\\' } else { '/' };
    if same_dir(&p, &d, goos) {
        return clean_path_str(new_dir, goos);
    }
    let d_trimmed = d.trim_end_matches(sep);
    let rel = p
        .get(d_trimmed.len()..)
        .unwrap_or("")
        .trim_start_matches(sep);
    join_for_os(&clean_path_str(new_dir, goos), rel, goos)
}

pub fn rewrite_launch_args(
    args: &[String],
    old_dir: &str,
    new_dir: &str,
    new_binary: &str,
    goos: &str,
) -> Vec<String> {
    if args.is_empty() {
        return vec![new_binary.to_string()];
    }
    let mut out = args.to_vec();
    out[0] = new_binary.to_string();
    let mut i = 1;
    while i < out.len() {
        let arg = out[i].clone();
        if arg == "--config" || arg == "-config" {
            if i + 1 < out.len() {
                out[i + 1] = rewrite_path(&out[i + 1], old_dir, new_dir, goos);
            }
        } else if let Some(val) = arg.strip_prefix("--config=") {
            out[i] = format!("--config={}", rewrite_path(val, old_dir, new_dir, goos));
        }
        i += 1;
    }
    out
}

pub fn rewrite_env(env: &[String], old_dir: &str, new_dir: &str, goos: &str) -> Vec<String> {
    env.iter()
        .map(|item| match item.split_once('=') {
            Some((k, v)) => format!("{k}={}", rewrite_path(v, old_dir, new_dir, goos)),
            None => item.clone(),
        })
        .collect()
}

pub fn process_agent_env(environ: &[String]) -> Vec<String> {
    environ
        .iter()
        .filter(|item| item.starts_with("AGENT_") || item.starts_with("HOST_PROC="))
        .cloned()
        .collect()
}

pub fn current_home() -> String {
    #[cfg(windows)]
    {
        std::env::var("USERPROFILE").unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").unwrap_or_default()
    }
}

pub fn current_program_files() -> String {
    if go_os() != "windows" {
        return String::new();
    }
    match std::env::var("ProgramFiles") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => r"C:\Program Files".to_string(),
    }
}
