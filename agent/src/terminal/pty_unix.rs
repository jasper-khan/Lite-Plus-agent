use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::shell_plan::{
    build_motd_shell_command, look_path, select_terminal_shell, shell_from_passwd,
};
use super::Terminal;

static PTSNAME_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

pub fn new_terminal() -> Result<Arc<dyn Terminal>, String> {
    let mut passwd_shell = String::new();
    match user_home_dir() {
        Some(home) => match fs::read_to_string("/etc/passwd") {
            Ok(content) => passwd_shell = shell_from_passwd(&content, &home),
            Err(err) => eprintln!("Error reading /etc/passwd: {err}"),
        },
        None => eprintln!("Error getting user home directory"),
    }

    let lookup = |name: &str| look_path(name).is_some();
    let passwd_available = !passwd_shell.is_empty() && lookup(&passwd_shell);
    if !passwd_shell.is_empty() && !passwd_available {
        eprintln!(
            "Shell '{}' from /etc/passwd not found in PATH, falling back.",
            passwd_shell
        );
    }

    let shell = select_terminal_shell(&passwd_shell, lookup)?;
    if !passwd_available {
        eprintln!("Shell not found or invalid, trying default shells.");
        eprintln!("Using default shell: {shell}");
    } else if shell != passwd_shell {
        eprintln!("Using shell {shell} instead of {passwd_shell}");
    }

    let mut cmd = build_motd_shell_command(&shell);
    prepare_terminal_command(&mut cmd);

    let (tty, child) = match start_pty_command(&mut cmd) {
        Ok(pair) => pair,
        Err(_) => {
            let mut fallback = Command::new(&shell);
            prepare_terminal_command(&mut fallback);
            start_pty_command(&mut fallback).map_err(|err| {
                format!("failed to start pty with argv0 prelude and plain shell: {err}")
            })?
        }
    };

    let _ = set_pty_size(tty.as_raw_fd(), 80, 24);

    Ok(Arc::new(UnixTerminal {
        tty,
        child: Mutex::new(Some(child)),
    }))
}

fn prepare_terminal_command(cmd: &mut Command) {
    cmd.current_dir(terminal_working_directory());
    cmd.env("TERM", "xterm-256color")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
}

pub fn user_home_dir() -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    if home.trim().is_empty() {
        return None;
    }
    Some(home)
}

fn terminal_working_directory() -> String {
    if let Some(home) = user_home_dir() {
        if let Ok(meta) = fs::metadata(&home) {
            if meta.is_dir() {
                return home;
            }
        }
    }
    "/".to_string()
}

fn open_pty_pair() -> io::Result<(File, RawFd)> {
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let master = unsafe { File::from_raw_fd(master_fd) };

    if unsafe { libc::grantpt(master_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master_fd) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_path = {
        let _guard = PTSNAME_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();
        let ptr = unsafe { libc::ptsname(master_fd) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let cstr = unsafe { CStr::from_ptr(ptr) };
        CString::new(cstr.to_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    };

    let slave_fd = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
    if slave_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        libc::fcntl(slave_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    Ok((master, slave_fd))
}

fn start_pty_command(cmd: &mut Command) -> io::Result<(File, Child)> {
    let (master, slave_fd) = open_pty_pair()?;
    let master_fd = master.as_raw_fd();

    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(slave_fd, 0) == -1
                || libc::dup2(slave_fd, 1) == -1
                || libc::dup2(slave_fd, 2) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if slave_fd <= 2 {
                // dup2(fd, fd) is a no-op and preserves FD_CLOEXEC; clear it so stdio survives exec.
                libc::fcntl(slave_fd, libc::F_SETFD, 0);
            } else {
                libc::close(slave_fd);
            }
            if master_fd > 2 {
                libc::close(master_fd);
            }
            Ok(())
        });
    }

    let spawn_res = cmd.spawn();
    // Always close slave in parent so master receives EOF/EIO when the child exits.
    unsafe {
        libc::close(slave_fd);
    }
    let child = spawn_res?;
    Ok((master, child))
}

fn set_pty_size(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct UnixTerminal {
    tty: File,
    child: Mutex<Option<Child>>,
}

impl Terminal for UnixTerminal {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut f = &self.tty;
        f.read(buf)
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let mut f = &self.tty;
        f.write(buf)
    }

    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        set_pty_size(self.tty.as_raw_fd(), cols, rows)
    }

    fn close(&self) -> io::Result<()> {
        let mut child_opt = self.child.lock().unwrap().take();
        let Some(ref mut child) = child_opt else {
            return Ok(());
        };
        let pid = child.id() as libc::pid_t;
        let pgid = unsafe {
            let p = libc::getpgid(pid);
            if p > 0 {
                p
            } else {
                pid
            }
        };
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }

        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
        let _ = child.wait();
        Ok(())
    }
}

impl Drop for UnixTerminal {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

pub fn filesystem_roots() -> Vec<String> {
    vec!["/".to_string()]
}

pub fn path_separator() -> &'static str {
    "/"
}

pub fn is_path_root_extra(_cleaned: &Path) -> bool {
    false
}
