use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const CMD_TIMEOUT: Duration = Duration::from_secs(8);
pub const DUMP_TIMEOUT: Duration = Duration::from_secs(20);

pub fn run_cmd(timeout: Duration, name: &str, args: &[&str]) -> Result<String, String> {
    run_cmd_stdin_env(timeout, "", &[], name, args)
}

pub fn run_cmd_env(
    timeout: Duration,
    extra_env: &[&str],
    name: &str,
    args: &[&str],
) -> Result<String, String> {
    run_cmd_stdin_env(timeout, "", extra_env, name, args)
}

pub fn run_cmd_stdin(
    timeout: Duration,
    stdin: &str,
    name: &str,
    args: &[&str],
) -> Result<String, String> {
    run_cmd_stdin_env(timeout, stdin, &[], name, args)
}

pub fn run_cmd_stdin_env(
    timeout: Duration,
    stdin_data: &str,
    extra_env: &[&str],
    name: &str,
    args: &[&str],
) -> Result<String, String> {
    let resolved = resolve_cmd(name);
    let mut cmd = Command::new(&resolved);
    cmd.args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("LANGUAGE", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !stdin_data.is_empty() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    for item in extra_env {
        if let Some((k, v)) = item.split_once('=') {
            cmd.env(k, v);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;

    let stdin_handle = if !stdin_data.is_empty() {
        let data = stdin_data.as_bytes().to_vec();
        child.stdin.take().map(|mut pipe| {
            thread::spawn(move || {
                let _ = pipe.write_all(&data);
                let _ = pipe.flush();
            })
        })
    } else {
        None
    };

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    #[cfg(unix)]
                    {
                        let pid = child.id() as libc::pid_t;
                        if pid > 0 {
                            unsafe {
                                libc::kill(-pid, libc::SIGKILL);
                            }
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("firewall command timed out".to_string());
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => break Err(e.to_string()),
        }
    };

    if timed_out {
        return Err("firewall command timed out".to_string());
    }
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let out = String::from_utf8_lossy(&stdout_bytes).trim().to_string();

    let st = status?;
    if !st.success() {
        if st.code().is_none() {
            return Err("firewall command interrupted".to_string());
        }
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        if !err_msg.is_empty() {
            return Err(format!("exit status {}: {err_msg}", st.code().unwrap_or(1)));
        }
        return Err(format!("exit status {}", st.code().unwrap_or(1)));
    }
    Ok(out)
}

pub fn look_path(name: &str) -> bool {
    let resolved = resolve_cmd(name);
    let p = Path::new(&resolved);
    if resolved != name || p.is_absolute() {
        return p.metadata().map(|m| !m.is_dir()).unwrap_or(false);
    }
    find_in_path(name).is_some()
}

pub fn resolve_cmd(name: &str) -> String {
    if name.is_empty() || Path::new(name).is_absolute() {
        return name.to_string();
    }
    if let Some(found) = find_in_path(name) {
        return found.to_string_lossy().into_owned();
    }
    #[cfg(unix)]
    {
        for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
            let cand = Path::new(dir).join(name);
            if cand.metadata().map(|m| !m.is_dir()).unwrap_or(false) {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    name.to_string()
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 {
        return p.metadata().map(|m| !m.is_dir()).unwrap_or(false).then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.metadata().map(|m| !m.is_dir()).unwrap_or(false) {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            if p.extension().is_none() {
                for ext in [".exe", ".cmd", ".bat"] {
                    let cand_ext = dir.join(format!("{name}{ext}"));
                    if cand_ext.metadata().map(|m| !m.is_dir()).unwrap_or(false) {
                        return Some(cand_ext);
                    }
                }
            }
        }
    }
    None
}
