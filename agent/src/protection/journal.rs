use std::io::{self, BufRead, BufReader, Read};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::thread::{self, JoinHandle};

use crate::protocol::v2::{is_protection_journal_path, PROTECTION_JOURNAL_SSHD};

use super::parse::MAX_LINE_BYTES;
use super::tail::{Cursor, ReadStats};

pub fn is_journal_path(path: &str) -> bool {
    is_protection_journal_path(path)
}

pub fn journal_ident_args() -> &'static [&'static str] {
    &["-t", "sshd", "-t", "sshd-session", "-t", "ssh"]
}

pub fn trim_journal_lines(raw: &str, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if limit > 0 && out.len() > limit {
        let start = out.len() - limit;
        out.drain(..start);
    }
    out
}

pub fn read_bounded_stream_lines<R, FLine, FSkip>(
    r: R,
    max_bytes: usize,
    mut on_line: FLine,
    mut on_skip: FSkip,
) -> io::Result<()>
where
    R: Read,
    FLine: FnMut(String),
    FSkip: FnMut(),
{
    let limit = if max_bytes == 0 {
        MAX_LINE_BYTES
    } else {
        max_bytes
    };
    let mut br = BufReader::with_capacity(64 * 1024, r);
    let mut pending: Vec<u8> = Vec::new();
    let mut skipping = false;

    loop {
        let buf = br.fill_buf()?;
        if buf.is_empty() {
            if skipping {
                on_skip();
            } else if !pending.is_empty() {
                let body = trim_crlf(&pending);
                let text = String::from_utf8_lossy(body).trim().to_string();
                if !text.is_empty() {
                    on_line(text);
                }
            }
            return Ok(());
        }

        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let frag = &buf[..pos];
            if skipping {
                skipping = false;
                on_skip();
            } else if pending.len() + frag.len() > limit {
                pending.clear();
                on_skip();
            } else {
                pending.extend_from_slice(frag);
                let body = trim_crlf(&pending);
                let text = String::from_utf8_lossy(body).trim().to_string();
                pending.clear();
                if !text.is_empty() {
                    on_line(text);
                }
            }
            br.consume(pos + 1);
        } else {
            let len = buf.len();
            if !skipping {
                if pending.len() + len > limit {
                    pending.clear();
                    skipping = true;
                } else {
                    pending.extend_from_slice(buf);
                }
            }
            br.consume(len);
        }
    }
}

fn trim_crlf(mut b: &[u8]) -> &[u8] {
    if let Some(rest) = b.strip_suffix(b"\n") {
        b = rest;
    }
    if let Some(rest) = b.strip_suffix(b"\r") {
        b = rest;
    }
    b
}

#[cfg(target_os = "linux")]
struct JournalState {
    buf: Vec<String>,
    skipped: usize,
    err: Option<String>,
    closed: bool,
    started: bool,
    running: bool,
    child: Option<Child>,
    handle: Option<JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
pub struct JournalSession {
    state: Arc<Mutex<JournalState>>,
}

#[cfg(target_os = "linux")]
impl JournalSession {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(JournalState {
                buf: Vec::new(),
                skipped: 0,
                err: None,
                closed: false,
                started: false,
                running: false,
                child: None,
                handle: None,
            })),
        }
    }

    pub fn cursor(&self) -> Cursor {
        Cursor {
            path: PROTECTION_JOURNAL_SSHD.to_string(),
            ..Default::default()
        }
    }

    pub fn close(&self) {
        let (child, handle) = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            (st.child.take(), st.handle.take())
        };
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    pub fn read(&self) -> (Vec<String>, Cursor, ReadStats, Option<String>) {
        let cur = self.cursor();
        if let Err(err) = self.ensure() {
            return (
                Vec::new(),
                cur,
                ReadStats {
                    errors: 1,
                    ..Default::default()
                },
                Some(err),
            );
        }
        let (lines, skipped, err) = {
            let mut st = self.state.lock().unwrap();
            let lines = std::mem::take(&mut st.buf);
            let skipped = st.skipped;
            st.skipped = 0;
            let err = st.err.take();
            (lines, skipped, err)
        };
        let bytes = lines.iter().map(|l| l.len() + 1).sum();
        let mut stats = ReadStats {
            lines: lines.len(),
            bytes,
            skipped,
            errors: 0,
        };
        if let Some(e) = err {
            if lines.is_empty() {
                stats.errors = 1;
                return (Vec::new(), cur, stats, Some(e));
            }
        }
        (lines, cur, stats, None)
    }

    fn ensure(&self) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return Err("journal session closed".to_string());
        }
        if st.running {
            return Ok(());
        }
        let since = if !st.started {
            st.started = true;
            "5 min ago"
        } else {
            "now"
        };
        let mut args = vec!["-o", "short-iso", "--since", since, "--no-pager", "-f"];
        args.extend_from_slice(journal_ident_args());
        let mut child = Command::new("journalctl")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("start journalctl: {e}"))?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("journalctl missing stdout pipe".to_string());
        };
        st.running = true;
        st.err = None;
        st.child = Some(child);
        let state_arc = Arc::clone(&self.state);
        let handle = thread::spawn(move || {
            let read_res = read_bounded_stream_lines(
                stdout,
                MAX_LINE_BYTES,
                |line| {
                    let mut st = state_arc.lock().unwrap();
                    if !st.closed && st.buf.len() < 1024 {
                        st.buf.push(line);
                    }
                },
                || {
                    let mut st = state_arc.lock().unwrap();
                    if !st.closed {
                        st.skipped += 1;
                    }
                },
            );
            let mut child_opt = {
                let mut st = state_arc.lock().unwrap();
                st.child.take()
            };
            let wait_err = child_opt.as_mut().and_then(|c| match c.wait() {
                Ok(status) if status.success() => None,
                Ok(status) => Some(format!("journalctl exited with {status}")),
                Err(e) => Some(e.to_string()),
            });
            let mut st = state_arc.lock().unwrap();
            st.running = false;
            if !st.closed {
                if let Err(e) = read_res {
                    st.err = Some(e.to_string());
                } else if let Some(we) = wait_err {
                    st.err = Some(we);
                }
            }
        });
        st.handle = Some(handle);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for JournalSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
pub const JOURNAL_TAIL_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
pub fn read_journal_tail(limit: usize) -> Result<Vec<String>, String> {
    let limit = if limit == 0 { 50 } else { limit };
    let limit_s = limit.to_string();
    let mut args = vec!["-o", "short-iso", "-n", &limit_s, "--no-pager"];
    args.extend_from_slice(journal_ident_args());
    read_journal_tail_with(JOURNAL_TAIL_TIMEOUT, "journalctl", &args, limit)
}

#[cfg(target_os = "linux")]
pub fn read_journal_tail_with(
    timeout: Duration,
    cmd: &str,
    args: &[&str],
    limit: usize,
) -> Result<Vec<String>, String> {
    let limit = if limit == 0 { 50 } else { limit };
    let out = crate::firewall::exec::run_cmd(timeout, cmd, args)
        .map_err(|e| format!("{cmd}: {e}"))?;
    Ok(trim_journal_lines(&out, limit))
}

#[cfg(not(target_os = "linux"))]
pub struct JournalSession;

#[cfg(not(target_os = "linux"))]
impl JournalSession {
    pub fn new() -> Self {
        Self
    }
    pub fn close(&self) {}
    pub fn cursor(&self) -> Cursor {
        Cursor {
            path: PROTECTION_JOURNAL_SSHD.to_string(),
            ..Default::default()
        }
    }
    pub fn read(&self) -> (Vec<String>, Cursor, ReadStats, Option<String>) {
        (
            Vec::new(),
            self.cursor(),
            ReadStats {
                errors: 1,
                ..Default::default()
            },
            Some("journal sshd logs require Linux".to_string()),
        )
    }
}

#[cfg(not(target_os = "linux"))]
pub fn read_journal_tail(_limit: usize) -> Result<Vec<String>, String> {
    Err("journal sshd logs require Linux".to_string())
}
