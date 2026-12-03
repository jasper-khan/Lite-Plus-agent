use std::path::{Path, PathBuf};
use std::process::Command;

use super::layout::current_program_files;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub work_dir: String,
    pub environment: Vec<String>,
    pub environment_files: Vec<String>,
    pub plist_label: String,
}

pub trait Controller {
    fn detect_service(&self, executable: &str) -> Option<String>;
    fn legacy_service_exists(&self, name: &str) -> bool;
    fn collect(&self, name: &str) -> Result<Spec, String>;
    fn install(&self, next: &Spec) -> Result<(), String>;
    fn start(&self, name: &str) -> Result<(), String>;
    fn running(&self, name: &str) -> bool;
    fn prevent_restart(&self, name: &str) -> Result<(), String>;
    fn disable_no_stop(&self, name: &str) -> Result<(), String>;
    fn stop_disable_remove(&self, name: &str) -> Result<(), String>;
}

pub fn service_from_cgroup(content: &str) -> String {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some(idx) = line.rfind('/') else {
            continue;
        };
        let name = &line[idx + 1..];
        if let Some(cut) = name.find('.') {
            if cut > 0 && name[cut..].starts_with(".service") {
                return name[..cut].to_string();
            }
        }
    }
    String::new()
}

pub fn with_disable_thp(envs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(envs.len() + 1);
    let mut found = false;
    for env in envs {
        if env.starts_with("GODEBUG=") {
            found = true;
            if !env.contains("disablethp=") {
                out.push(format!("{env},disablethp=1"));
                continue;
            }
        }
        out.push(env.clone());
    }
    if !found {
        out.push("GODEBUG=disablethp=1".to_string());
    }
    out
}

pub fn quote_unit_arg(value: &str) -> String {
    if value.is_empty() || value.chars().any(|c| matches!(c, ' ' | '\t' | '"' | '\'' | '\\')) {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    } else {
        value.to_string()
    }
}

pub fn systemd_unit(next: &Spec) -> String {
    let mut b = String::new();
    b.push_str(
        "[Unit]\nDescription=Lite-Plus Agent Service\nAfter=network.target lite-plus-firewall.service ssh.service sshd.service\n\n[Service]\nType=simple\n",
    );
    b.push_str("ExecStart=");
    b.push_str(&quote_unit_arg(&next.binary));
    for arg in &next.args {
        b.push(' ');
        b.push_str(&quote_unit_arg(arg));
    }
    b.push_str("\nWorkingDirectory=");
    b.push_str(&next.work_dir);
    b.push_str("\nRestart=always\nUser=root\n");
    for env in with_disable_thp(&next.environment) {
        b.push_str("Environment=");
        b.push_str(&quote_unit_arg(&env));
        b.push('\n');
    }
    for file in &next.environment_files {
        b.push_str("EnvironmentFile=");
        b.push_str(file);
        b.push('\n');
    }
    b.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    b
}

pub fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

pub fn launchd_plist(label: &str, next: &Spec, system: bool) -> String {
    let (user, log_dir) = if system {
        ("root".to_string(), "/var/log".to_string())
    } else {
        let user = std::env::var("USER").unwrap_or_default();
        let home = std::env::var("HOME").unwrap_or_default();
        let logs = Path::new(&home)
            .join("Library/Logs")
            .to_string_lossy()
            .into_owned();
        (user, logs)
    };
    let mut body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>{}</string>\n    <key>ProgramArguments</key>\n    <array>\n",
        xml_escape(label)
    );
    body.push_str(&format!(
        "        <string>{}</string>\n",
        xml_escape(&next.binary)
    ));
    for arg in &next.args {
        body.push_str(&format!("        <string>{}</string>\n", xml_escape(arg)));
    }
    body.push_str(&format!(
        "    </array>\n    <key>WorkingDirectory</key>\n    <string>{}</string>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n    <key>UserName</key>\n    <string>{}</string>\n    <key>StandardOutPath</key>\n    <string>{}/{}.log</string>\n    <key>StandardErrorPath</key>\n    <string>{}/{}.log</string>\n</dict>\n</plist>\n",
        xml_escape(&next.work_dir),
        xml_escape(&user),
        xml_escape(&log_dir),
        xml_escape(&next.name),
        xml_escape(&log_dir),
        xml_escape(&next.name),
    ));
    body
}

pub fn decode_nssm_output(raw: &[u8]) -> String {
    if raw.len() >= 4 && raw[1] == 0 {
        let mut padded = raw.to_vec();
        if padded.len() % 2 == 1 {
            padded.push(0);
        }
        let u16s: Vec<u16> = padded
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded = String::from_utf16_lossy(&u16s);
        return decoded.trim_matches('\0').trim().to_string();
    }
    let trimmed = raw
        .iter()
        .rposition(|&b| b != 0)
        .map(|idx| &raw[..=idx])
        .unwrap_or(&[]);
    String::from_utf8_lossy(trimmed).trim().to_string()
}

pub fn look_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let p = Path::new(name);
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            if p.extension().is_none() {
                for ext in [".exe", ".cmd", ".bat"] {
                    let cand_ext = dir.join(format!("{name}{ext}"));
                    if cand_ext.is_file() {
                        return Some(cand_ext);
                    }
                }
            }
        }
    }
    None
}

pub fn command_exists(name: &str) -> bool {
    look_path(name).is_some()
}

pub fn file_exists(path: &str) -> bool {
    Path::new(path).exists()
}

pub fn nssm_path(dir: &str) -> String {
    if let Some(p) = look_path("nssm") {
        return p.to_string_lossy().into_owned();
    }
    let mut candidates = Vec::new();
    if !dir.is_empty() {
        candidates.push(Path::new(dir).join("nssm.exe"));
    }
    let pf = current_program_files();
    if !pf.is_empty() {
        candidates.push(Path::new(&pf).join("Lite").join("nssm.exe"));
        candidates.push(Path::new(&pf).join("Komari").join("nssm.exe"));
    }
    for cand in candidates {
        if cand.file_name().and_then(|s| s.to_str()) == Some("nssm.exe") && cand.exists() {
            return cand.to_string_lossy().into_owned();
        }
    }
    "nssm".to_string()
}

pub fn run_cmd(name: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(name)
        .args(args)
        .output()
        .map_err(|e| format!("{name} {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.stderr.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        return Err(format!(
            "{name} {}: exit {:?}: {}",
            args.join(" "),
            output.status.code(),
            combined.trim()
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub fn default_controller() -> Box<dyn Controller> {
    Box::new(UnixController)
}

#[cfg(target_os = "macos")]
pub fn default_controller() -> Box<dyn Controller> {
    Box::new(DarwinController)
}

#[cfg(target_os = "windows")]
pub fn default_controller() -> Box<dyn Controller> {
    Box::new(WindowsController)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "windows"
)))]
pub fn default_controller() -> Box<dyn Controller> {
    Box::new(NoopController)
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
struct UnixController;

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl Controller for UnixController {
    fn detect_service(&self, _executable: &str) -> Option<String> {
        let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let name = service_from_cgroup(&content);
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }

    fn legacy_service_exists(&self, name: &str) -> bool {
        file_exists(&format!("/etc/systemd/system/{name}.service"))
            || file_exists(&format!("/etc/init.d/{name}"))
            || file_exists(&format!("/etc/init/{name}.conf"))
    }

    fn collect(&self, name: &str) -> Result<Spec, String> {
        let mut next = Spec {
            name: name.to_string(),
            ..Default::default()
        };
        if !command_exists("systemctl") {
            return Ok(next);
        }
        let Ok(output) = Command::new("systemctl")
            .args([
                "show",
                name,
                "--property=Environment",
                "--property=EnvironmentFiles",
                "--property=WorkingDirectory",
                "--no-pager",
            ])
            .output()
        else {
            return Ok(next);
        };
        if !output.status.success() {
            return Ok(next);
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            match key {
                "WorkingDirectory" => next.work_dir = value.to_string(),
                "Environment" => {
                    if !value.is_empty() {
                        next.environment
                            .extend(value.split_whitespace().map(String::from));
                    }
                }
                "EnvironmentFiles" => {
                    let trimmed = value.trim_matches(|c| c == '[' || c == ']');
                    let path = trimmed.split(' ').next().unwrap_or("");
                    if !path.is_empty() && path != "/dev/null" {
                        next.environment_files.push(path.to_string());
                    }
                }
                _ => {}
            }
        }
        Ok(next)
    }

    fn install(&self, next: &Spec) -> Result<(), String> {
        if command_exists("systemctl") {
            let path = format!("/etc/systemd/system/{}.service", next.name);
            std::fs::write(&path, systemd_unit(next)).map_err(|e| format!("write {path}: {e}"))?;
            run_cmd("systemctl", &["daemon-reload"])?;
            let unit = format!("{}.service", next.name);
            return run_cmd("systemctl", &["enable", &unit]);
        }
        if command_exists("rc-service") {
            let body = format!(
                "#!/sbin/openrc-run\n\nname=\"Lite-Plus Agent Service\"\ncommand=\"{}\"\ncommand_args=\"{}\"\ncommand_user=\"root\"\ndirectory=\"{}\"\npidfile=\"/run/{}.pid\"\nretry=\"SIGTERM/30\"\nsupervisor=supervise-daemon\n",
                next.binary,
                next.args.join(" "),
                next.work_dir,
                next.name
            );
            let path = format!("/etc/init.d/{}", next.name);
            write_executable_script(&path, &body)?;
            return run_cmd("rc-update", &["add", &next.name, "default"]);
        }
        if command_exists("uci") {
            let body = format!(
                "#!/bin/sh /etc/rc.common\n\nSTART=99\nSTOP=10\nUSE_PROCD=1\nPROG=\"{}\"\nARGS=\"{}\"\n\nstart_service() {{\n    procd_open_instance\n    procd_set_param command $PROG $ARGS\n    procd_set_param respawn\n    procd_set_param stdout 1\n    procd_set_param stderr 1\n    procd_set_param user root\n    procd_close_instance\n}}\n\nstop_service() {{\n    killall $(basename $PROG)\n}}\n",
                next.binary,
                next.args.join(" ")
            );
            let path = format!("/etc/init.d/{}", next.name);
            write_executable_script(&path, &body)?;
            return run_cmd(&path, &["enable"]);
        }
        if command_exists("initctl") {
            let body = format!(
                "description \"Lite-Plus Agent Service\"\nchdir {}\nstart on filesystem or runlevel [2345]\nstop on runlevel [!2345]\nrespawn\nconsole none\nscript\n    exec {} {}\nend script\n",
                next.work_dir,
                next.binary,
                next.args.join(" ")
            );
            let path = format!("/etc/init/{}.conf", next.name);
            std::fs::write(&path, body).map_err(|e| format!("write {path}: {e}"))?;
            return run_cmd("initctl", &["reload-configuration"]);
        }
        Err("no supported init system found".to_string())
    }

    fn start(&self, name: &str) -> Result<(), String> {
        if command_exists("systemctl") {
            let unit = format!("{name}.service");
            return run_cmd("systemctl", &["start", &unit]);
        }
        if command_exists("rc-service") {
            return run_cmd("rc-service", &[name, "start"]);
        }
        let initd = format!("/etc/init.d/{name}");
        if file_exists(&initd) {
            return run_cmd(&initd, &["start"]);
        }
        if command_exists("initctl") {
            return run_cmd("initctl", &["start", name]);
        }
        Err("no supported init system found".to_string())
    }

    fn running(&self, name: &str) -> bool {
        if command_exists("systemctl") {
            let unit = format!("{name}.service");
            return Command::new("systemctl")
                .args(["is-active", "--quiet", &unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
        if command_exists("rc-service") {
            return Command::new("rc-service")
                .args([name, "status"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
        let initd = format!("/etc/init.d/{name}");
        if file_exists(&initd) {
            return Command::new(&initd)
                .arg("status")
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
        false
    }

    fn prevent_restart(&self, name: &str) -> Result<(), String> {
        let drop_in = format!("/etc/systemd/system/{name}.service.d");
        if command_exists("systemctl") && file_exists(&format!("/etc/systemd/system/{name}.service")) {
            std::fs::create_dir_all(&drop_in).map_err(|e| format!("mkdir {drop_in}: {e}"))?;
            let conf = format!("{drop_in}/restart.conf");
            std::fs::write(&conf, "[Service]\nRestart=no\n")
                .map_err(|e| format!("write {conf}: {e}"))?;
            return run_cmd("systemctl", &["daemon-reload"]);
        }
        Ok(())
    }

    fn disable_no_stop(&self, name: &str) -> Result<(), String> {
        if command_exists("systemctl") {
            let unit = format!("{name}.service");
            let _ = run_cmd("systemctl", &["disable", &unit]);
            return Ok(());
        }
        if command_exists("rc-service") {
            let _ = run_cmd("rc-update", &["del", name, "default"]);
            return Ok(());
        }
        let initd = format!("/etc/init.d/{name}");
        if file_exists(&initd) {
            let _ = run_cmd(&initd, &["disable"]);
        }
        Ok(())
    }

    fn stop_disable_remove(&self, name: &str) -> Result<(), String> {
        if command_exists("systemctl") {
            let unit = format!("{name}.service");
            let _ = run_cmd("systemctl", &["stop", &unit]);
            let _ = run_cmd("systemctl", &["disable", &unit]);
            let _ = std::fs::remove_file(format!("/etc/systemd/system/{name}.service"));
            let _ = std::fs::remove_dir_all(format!("/etc/systemd/system/{name}.service.d"));
            let _ = run_cmd("systemctl", &["daemon-reload"]);
            return Ok(());
        }
        if command_exists("rc-service") {
            let _ = run_cmd("rc-service", &[name, "stop"]);
            let _ = run_cmd("rc-update", &["del", name, "default"]);
            let _ = std::fs::remove_file(format!("/etc/init.d/{name}"));
            return Ok(());
        }
        let initd = format!("/etc/init.d/{name}");
        if file_exists(&initd) {
            let _ = run_cmd(&initd, &["stop"]);
            let _ = run_cmd(&initd, &["disable"]);
            let _ = std::fs::remove_file(&initd);
            return Ok(());
        }
        if command_exists("initctl") {
            let _ = run_cmd("initctl", &["stop", name]);
            let _ = std::fs::remove_file(format!("/etc/init/{name}.conf"));
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn write_executable_script(path: &str, body: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).map_err(|e| format!("write {path}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {path}: {e}"))
}

#[cfg(target_os = "macos")]
struct DarwinController;

#[cfg(target_os = "macos")]
impl DarwinController {
    fn prefixes() -> &'static [&'static str] {
        &[
            super::layout::PLUS_PLIST_PREFIX,
            super::layout::LITE_PLIST_PREFIX,
            super::layout::KOMARI_PLIST_PREFIX,
        ]
    }

    fn plist_exists(label: &str) -> bool {
        let home = std::env::var("HOME").unwrap_or_default();
        file_exists(&format!("/Library/LaunchDaemons/{label}.plist"))
            || Path::new(&home)
                .join("Library/LaunchAgents")
                .join(format!("{label}.plist"))
                .exists()
    }

    fn plist_path_for(work_dir: &str, label: &str) -> (PathBuf, bool) {
        let home = std::env::var("HOME").unwrap_or_default();
        if work_dir.starts_with("/Users/") || unsafe { libc::geteuid() } != 0 {
            return (
                Path::new(&home)
                    .join("Library/LaunchAgents")
                    .join(format!("{label}.plist")),
                false,
            );
        }
        (
            PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist")),
            true,
        )
    }
}

#[cfg(target_os = "macos")]
impl Controller for DarwinController {
    fn detect_service(&self, executable: &str) -> Option<String> {
        let home = std::env::var("HOME").unwrap_or_default();
        super::layout::official_launchd_service_for_executable(
            executable,
            &home,
            Self::plist_exists,
        )
    }

    fn legacy_service_exists(&self, name: &str) -> bool {
        Self::prefixes()
            .iter()
            .any(|p| Self::plist_exists(&format!("{p}{name}")))
    }

    fn collect(&self, _name: &str) -> Result<Spec, String> {
        Ok(Spec::default())
    }

    fn install(&self, next: &Spec) -> Result<(), String> {
        let label = if next.plist_label.is_empty() {
            format!("{}{}", super::layout::PLUS_PLIST_PREFIX, next.name)
        } else {
            next.plist_label.clone()
        };
        let (path, system) = Self::plist_path_for(&next.work_dir, &label);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let body = launchd_plist(&label, next, system);
        std::fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))
    }

    fn start(&self, name: &str) -> Result<(), String> {
        let label = format!("{}{name}", super::layout::PLUS_PLIST_PREFIX);
        let sys = format!("/Library/LaunchDaemons/{label}.plist");
        if file_exists(&sys) {
            return run_cmd("launchctl", &["bootstrap", "system", &sys]);
        }
        let home = std::env::var("HOME").unwrap_or_default();
        let user = Path::new(&home)
            .join("Library/LaunchAgents")
            .join(format!("{label}.plist"));
        if user.exists() {
            let domain = format!("gui/{}", unsafe { libc::getuid() });
            let user_s = user.to_string_lossy().into_owned();
            return run_cmd("launchctl", &["bootstrap", &domain, &user_s]);
        }
        Err("launchd plist not found".to_string())
    }

    fn running(&self, name: &str) -> bool {
        let label = format!("{}{name}", super::layout::PLUS_PLIST_PREFIX);
        let sys_target = format!("system/{label}");
        if Command::new("launchctl")
            .args(["print", &sys_target])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return true;
        }
        let user_target = format!("gui/{}/{label}", unsafe { libc::getuid() });
        Command::new("launchctl")
            .args(["print", &user_target])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn prevent_restart(&self, name: &str) -> Result<(), String> {
        let home = std::env::var("HOME").unwrap_or_default();
        for prefix in Self::prefixes() {
            let label = format!("{prefix}{name}");
            let paths = [
                PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist")),
                Path::new(&home)
                    .join("Library/LaunchAgents")
                    .join(format!("{label}.plist")),
            ];
            for path in paths {
                if let Ok(body) = std::fs::read_to_string(&path) {
                    let patched = body.replacen(
                        "<key>KeepAlive</key>\n    <true/>",
                        "<key>KeepAlive</key>\n    <false/>",
                        1,
                    );
                    if patched != body {
                        let _ = std::fs::write(&path, patched);
                    }
                }
            }
        }
        Ok(())
    }

    fn disable_no_stop(&self, name: &str) -> Result<(), String> {
        self.prevent_restart(name)
    }

    fn stop_disable_remove(&self, name: &str) -> Result<(), String> {
        let home = std::env::var("HOME").unwrap_or_default();
        let domain = format!("gui/{}", unsafe { libc::getuid() });
        for prefix in Self::prefixes() {
            let label = format!("{prefix}{name}");
            let sys = format!("/Library/LaunchDaemons/{label}.plist");
            let user = Path::new(&home)
                .join("Library/LaunchAgents")
                .join(format!("{label}.plist"));
            let user_s = user.to_string_lossy().into_owned();
            let _ = run_cmd("launchctl", &["bootout", "system", &sys]);
            let _ = run_cmd("launchctl", &["bootout", &domain, &user_s]);
            let _ = std::fs::remove_file(&sys);
            let _ = std::fs::remove_file(&user);
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
struct WindowsController;

#[cfg(target_os = "windows")]
impl WindowsController {
    fn windows_nssm() -> String {
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
            .unwrap_or_default();
        nssm_path(&dir)
    }

    fn decode_sc_output(raw: &[u8]) -> String {
        if let Ok(s) = std::str::from_utf8(raw) {
            return s.to_string();
        }
        // `sc.exe` writes in the active console OEM code page on localized Windows hosts.
        extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                dw_flags: u32,
                lp_multi_byte_str: *const u8,
                cb_multi_byte: i32,
                lp_wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
        const CP_OEMCP: u32 = 1;
        const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;
        if let Ok(len) = i32::try_from(raw.len()) {
            let needed = unsafe {
                MultiByteToWideChar(
                    CP_OEMCP,
                    MB_ERR_INVALID_CHARS,
                    raw.as_ptr(),
                    len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = unsafe {
                    MultiByteToWideChar(
                        CP_OEMCP,
                        MB_ERR_INVALID_CHARS,
                        raw.as_ptr(),
                        len,
                        wide.as_mut_ptr(),
                        needed,
                    )
                };
                if written > 0 {
                    if let Ok(s) = String::from_utf16(&wide[..written as usize]) {
                        return s;
                    }
                }
            }
        }
        crate::server::decode_output::decode_command_output(raw)
    }

    fn sc_binary_path(name: &str) -> Option<String> {
        let out = Command::new("sc.exe").args(["qc", name]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let text = Self::decode_sc_output(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("BINARY_PATH_NAME") {
                if let Some((_, val)) = rest.split_once(':') {
                    return Some(val.trim().to_string());
                }
            }
        }
        None
    }
}

#[cfg(target_os = "windows")]
impl Controller for WindowsController {
    fn detect_service(&self, executable: &str) -> Option<String> {
        let nssm = Self::windows_nssm();
        for &name in super::execpath::official_service_names() {
            let Some(bin_path) = Self::sc_binary_path(name) else {
                continue;
            };
            if super::execpath::looks_like_nssm(&bin_path) {
                if let Ok(out) = Command::new(&nssm)
                    .args(["get", name, "Application"])
                    .output()
                {
                    if out.status.success()
                        && super::execpath::paths_refer_to_same_executable(
                            &decode_nssm_output(&out.stdout),
                            executable,
                        )
                    {
                        return Some(name.to_string());
                    }
                }
                continue;
            }
            if super::execpath::binary_path_runs_executable(&bin_path, executable) {
                return Some(name.to_string());
            }
        }
        None
    }

    fn legacy_service_exists(&self, name: &str) -> bool {
        Command::new("sc.exe")
            .args(["qc", name])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn collect(&self, name: &str) -> Result<Spec, String> {
        let mut next = Spec {
            name: name.to_string(),
            ..Default::default()
        };
        let nssm = Self::windows_nssm();
        if let Ok(out) = Command::new(&nssm)
            .args(["get", name, "AppDirectory"])
            .output()
        {
            if out.status.success() {
                next.work_dir = decode_nssm_output(&out.stdout);
            }
        }
        if let Ok(out) = Command::new(&nssm)
            .args(["get", name, "AppParameters"])
            .output()
        {
            if out.status.success() {
                next.args = decode_nssm_output(&out.stdout)
                    .split_whitespace()
                    .map(String::from)
                    .collect();
            }
        }
        if let Ok(out) = Command::new(&nssm)
            .args(["get", name, "AppEnvironmentExtra"])
            .output()
        {
            if out.status.success() {
                for line in decode_nssm_output(&out.stdout).lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        next.environment.push(trimmed.to_string());
                    }
                }
            }
        }
        Ok(next)
    }

    fn install(&self, next: &Spec) -> Result<(), String> {
        let nssm = nssm_path(&next.work_dir);
        let _ = Command::new(&nssm).args(["stop", &next.name]).output();
        let _ = Command::new(&nssm)
            .args(["remove", &next.name, "confirm"])
            .output();
        let mut install_args: Vec<&str> = vec!["install", &next.name, &next.binary];
        for arg in &next.args {
            install_args.push(arg.as_str());
        }
        run_cmd(&nssm, &install_args)?;
        let _ = run_cmd(&nssm, &["set", &next.name, "DisplayName", "Lite-Plus Agent Service"]);
        let _ = run_cmd(&nssm, &["set", &next.name, "Start", "SERVICE_AUTO_START"]);
        let _ = run_cmd(&nssm, &["set", &next.name, "AppExit", "Default", "Restart"]);
        let _ = run_cmd(&nssm, &["set", &next.name, "AppRestartDelay", "5000"]);
        let _ = run_cmd(&nssm, &["set", &next.name, "AppDirectory", &next.work_dir]);
        if !next.environment.is_empty() {
            let mut env_args: Vec<&str> = vec!["set", &next.name, "AppEnvironmentExtra"];
            for env in &next.environment {
                env_args.push(env.as_str());
            }
            let _ = run_cmd(&nssm, &env_args);
        }
        Ok(())
    }

    fn start(&self, name: &str) -> Result<(), String> {
        let lite_dir = Path::new(&current_program_files()).join("Lite");
        let nssm = nssm_path(&lite_dir.to_string_lossy());
        run_cmd(&nssm, &["start", name])
    }

    fn running(&self, name: &str) -> bool {
        let Ok(out) = Command::new("sc.exe").args(["query", name]).output() else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .any(|l| l.contains("STATE") && l.contains("RUNNING"))
    }

    fn prevent_restart(&self, name: &str) -> Result<(), String> {
        run_cmd(&Self::windows_nssm(), &["set", name, "AppExit", "Default", "Exit"])
    }

    fn disable_no_stop(&self, name: &str) -> Result<(), String> {
        let _ = run_cmd(&Self::windows_nssm(), &["set", name, "Start", "SERVICE_DISABLED"]);
        Ok(())
    }

    fn stop_disable_remove(&self, name: &str) -> Result<(), String> {
        let nssm = Self::windows_nssm();
        let _ = Command::new(&nssm).args(["stop", name]).output();
        let _ = Command::new(&nssm).args(["remove", name, "confirm"]).output();
        Ok(())
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "windows"
)))]
struct NoopController;

#[cfg(not(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "macos",
    target_os = "windows"
)))]
impl Controller for NoopController {
    fn detect_service(&self, _executable: &str) -> Option<String> {
        None
    }
    fn legacy_service_exists(&self, _name: &str) -> bool {
        false
    }
    fn collect(&self, _name: &str) -> Result<Spec, String> {
        Ok(Spec::default())
    }
    fn install(&self, _next: &Spec) -> Result<(), String> {
        Ok(())
    }
    fn start(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }
    fn running(&self, _name: &str) -> bool {
        false
    }
    fn prevent_restart(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }
    fn disable_no_stop(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }
    fn stop_disable_remove(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }
}
