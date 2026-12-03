use std::fs::{self, File, Metadata};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::parse::MAX_LINE_BYTES;

const FILE_BUF_SIZE: usize = 64 * 1024;
const BATCH_BYTE_SOFT: usize = 256 * 1024;
const ROTATE_DRAIN_MAX: usize = 1 << 20;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub path: String,
    pub offset: i64,
    pub size: i64,
    pub mod_unix: i64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dev: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadStats {
    pub lines: usize,
    pub bytes: usize,
    pub skipped: usize,
    pub errors: usize,
}

impl ReadStats {
    pub fn merge(self, other: Self) -> Self {
        Self {
            lines: self.lines + other.lines,
            bytes: self.bytes + other.bytes,
            skipped: self.skipped + other.skipped,
            errors: self.errors + other.errors,
        }
    }
}

pub struct Session {
    path: String,
    file: Option<File>,
    cur: Cursor,
}

pub fn identity(path: &str) -> io::Result<Cursor> {
    let st = fs::metadata(path)?;
    Ok(cursor_from_metadata(path, &st))
}

pub fn open_at_end(path: &str) -> io::Result<Cursor> {
    let mut cur = identity(path)?;
    cur.offset = cur.size;
    Ok(cur)
}

pub fn same_file(a: &Cursor, b: &Cursor) -> bool {
    if a.path != b.path {
        return false;
    }
    if a.dev != 0 && b.dev != 0 && a.ino != 0 && b.ino != 0 {
        return a.dev == b.dev && a.ino == b.ino;
    }
    true
}

impl Session {
    pub fn new(path: &str, mut cur: Cursor) -> Self {
        cur.path = path.to_string();
        Self {
            path: path.to_string(),
            file: None,
            cur,
        }
    }

    pub fn close(&mut self) {
        self.file = None;
    }

    pub fn cursor(&self) -> Cursor {
        self.cur.clone()
    }

    pub fn read(&mut self) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
        let live = match identity(&self.path) {
            Ok(c) => c,
            Err(err) => {
                if self.file.is_some() {
                    let (lines, next, stats, drain_err) = self.drain_open(ROTATE_DRAIN_MAX);
                    self.cur = next.clone();
                    return (lines, next, stats, drain_err);
                }
                return (Vec::new(), self.cur.clone(), ReadStats::default(), Some(err));
            }
        };

        if self.file.is_none() {
            let orig = self.cur.clone();
            if orig.dev != 0
                && orig.ino != 0
                && (live.dev != orig.dev || live.ino != orig.ino || live.size < orig.offset)
            {
                let (mut old_lines, old_stats) = finish_rotated(&orig);
                self.cur = live;
                self.cur.offset = 0;
                if let Err(err) = self.open_at(0) {
                    return (old_lines, self.cur.clone(), old_stats, Some(err));
                }
                let (part, next, part_stats, read_err) = self.read_open();
                old_lines.extend(part);
                return (old_lines, next, old_stats.merge(part_stats), read_err);
            }
            if let Err(err) = self.open_at(orig.offset) {
                return (Vec::new(), self.cur.clone(), ReadStats::default(), Some(err));
            }
        }

        if let Ok(fd_cur) = self.fd_cursor() {
            if file_rotated(&fd_cur, &live, self.cur.offset) {
                let (mut old_lines, next, old_stats, drain_err) = self.drain_open(ROTATE_DRAIN_MAX);
                self.cur = next.clone();
                if drain_err.is_some() {
                    return (old_lines, self.cur.clone(), old_stats, drain_err);
                }
                if next.offset < fd_size(self.file.as_ref()) {
                    return (old_lines, self.cur.clone(), old_stats, None);
                }
                self.close();
                self.cur = live;
                self.cur.offset = 0;
                if let Err(err) = self.open_at(0) {
                    return (old_lines, self.cur.clone(), old_stats, Some(err));
                }
                let (part, next_live, part_stats, read_err) = self.read_open();
                old_lines.extend(part);
                return (old_lines, next_live, old_stats.merge(part_stats), read_err);
            }
        }

        if let Some(ref mut f) = self.file {
            if live.size < self.cur.offset {
                self.cur.offset = 0;
                if let Err(err) = f.seek(SeekFrom::Start(0)) {
                    return (Vec::new(), self.cur.clone(), ReadStats::default(), Some(err));
                }
            }
        }

        self.read_open()
    }

    fn open_at(&mut self, mut offset: i64) -> io::Result<()> {
        self.close();
        let mut f = File::open(&self.path)?;
        let st = f.metadata()?;
        let size = st.len() as i64;
        if offset > size || offset < 0 {
            offset = 0;
        }
        f.seek(SeekFrom::Start(offset as u64))?;
        let mut cur = cursor_from_metadata(&self.path, &st);
        cur.offset = offset;
        self.file = Some(f);
        self.cur = cur;
        Ok(())
    }

    fn fd_cursor(&self) -> io::Result<Cursor> {
        let Some(ref f) = self.file else {
            return Err(io::Error::new(io::ErrorKind::Other, "file closed"));
        };
        let st = f.metadata()?;
        let mut cur = cursor_from_metadata(&self.path, &st);
        cur.offset = self.cur.offset;
        Ok(cur)
    }

    fn read_open(&mut self) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
        let Some(ref mut f) = self.file else {
            return (
                Vec::new(),
                self.cur.clone(),
                ReadStats::default(),
                Some(io::Error::new(io::ErrorKind::Other, "file closed")),
            );
        };
        let (lines, next, stats, err) = read_complete_lines_from(f, &self.path, self.cur.clone());
        self.cur = next.clone();
        (lines, next, stats, err)
    }

    fn drain_open(&mut self, max_bytes: usize) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
        let Some(ref mut f) = self.file else {
            return (
                Vec::new(),
                self.cur.clone(),
                ReadStats::default(),
                Some(io::Error::new(io::ErrorKind::Other, "file closed")),
            );
        };
        drain_file(f, &self.path, self.cur.clone(), max_bytes)
    }
}

pub fn read_new_lines(path: &str, cur: Cursor) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
    let mut session = Session::new(path, cur);
    let out = session.read();
    session.close();
    out
}

fn file_rotated(fd: &Cursor, live: &Cursor, _offset: i64) -> bool {
    if !same_file(fd, live) {
        return true;
    }
    if fd.dev == 0 || fd.ino == 0 {
        return live.size < fd.size && live.mod_unix != fd.mod_unix;
    }
    false
}

fn finish_rotated(cur: &Cursor) -> (Vec<String>, ReadStats) {
    let Some(cand) = find_rotated_file(cur) else {
        return (Vec::new(), ReadStats::default());
    };
    let (lines, _, stats, _) = drain_path(&cand, cur.clone(), ROTATE_DRAIN_MAX);
    (lines, stats)
}

fn find_rotated_file(cur: &Cursor) -> Option<PathBuf> {
    if cur.dev == 0 || cur.ino == 0 {
        return None;
    }
    let path = Path::new(&cur.path);
    let dir = path.parent()?;
    let base = path.file_name()?.to_str()?;
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == base || !name_str.starts_with(base) {
            continue;
        }
        let cand = entry.path();
        let Ok(st) = fs::metadata(&cand) else {
            continue;
        };
        if st.is_dir() {
            continue;
        }
        let live = cursor_from_metadata(&cand.to_string_lossy(), &st);
        if live.dev == cur.dev && live.ino == cur.ino {
            return Some(cand);
        }
    }
    None
}

fn drain_path(
    path: &Path,
    cur: Cursor,
    max_bytes: usize,
) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
    let Ok(mut f) = File::open(path) else {
        return (
            Vec::new(),
            cur,
            ReadStats::default(),
            Some(io::Error::new(io::ErrorKind::NotFound, "open rotated file")),
        );
    };
    drain_file(&mut f, &path.to_string_lossy(), cur, max_bytes)
}

fn drain_file(
    f: &mut File,
    path: &str,
    mut cur: Cursor,
    max_bytes: usize,
) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
    let mut lines = Vec::new();
    let mut stats = ReadStats::default();
    let mut read_total = 0usize;
    while read_total < max_bytes {
        let (part, next, part_stats, err) = read_complete_lines_from(f, path, cur.clone());
        lines.extend(part);
        stats = stats.merge(part_stats);
        read_total += part_stats.bytes;
        if err.is_some() {
            return (lines, next, stats, err);
        }
        if next.offset == cur.offset || next.offset >= next.size {
            return (lines, next, stats, None);
        }
        cur = next;
    }
    (lines, cur, stats, None)
}

fn fd_size(f: Option<&File>) -> i64 {
    f.and_then(|file| file.metadata().ok())
        .map(|st| st.len() as i64)
        .unwrap_or(0)
}

fn cursor_from_metadata(path: &str, st: &Metadata) -> Cursor {
    let mod_unix = st
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut cur = Cursor {
        path: path.to_string(),
        offset: 0,
        size: st.len() as i64,
        mod_unix,
        dev: 0,
        ino: 0,
    };
    fill_identity(&mut cur, st);
    cur
}

#[cfg(unix)]
fn fill_identity(cur: &mut Cursor, st: &Metadata) {
    use std::os::unix::fs::MetadataExt;
    cur.dev = st.dev();
    cur.ino = st.ino();
}

#[cfg(not(unix))]
fn fill_identity(_cur: &mut Cursor, _st: &Metadata) {}

fn read_complete_lines_from(
    f: &mut File,
    path: &str,
    mut cur: Cursor,
) -> (Vec<String>, Cursor, ReadStats, Option<io::Error>) {
    let st = match f.metadata() {
        Ok(s) => s,
        Err(err) => return (Vec::new(), cur, ReadStats::default(), Some(err)),
    };
    let size = st.len() as i64;
    if cur.offset > size || cur.offset < 0 {
        cur.offset = 0;
    }
    if let Err(err) = f.seek(SeekFrom::Start(cur.offset as u64)) {
        return (Vec::new(), cur, ReadStats::default(), Some(err));
    }

    let mut reader = BufReader::with_capacity(FILE_BUF_SIZE, f);
    let mut lines = Vec::new();
    let mut stats = ReadStats::default();
    let mut read_total = 0usize;
    let mut pending: Vec<u8> = Vec::new();
    let mut skip = false;
    let mut handled = cur.offset;
    let mut buf = [0u8; 4096];

    while read_total < BATCH_BYTE_SOFT {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut chunk = &buf[..n];
                read_total += n;
                stats.bytes += n;
                while !chunk.is_empty() {
                    if skip {
                        if let Some(i) = chunk.iter().position(|&b| b == b'\n') {
                            handled += (i + 1) as i64;
                            chunk = &chunk[i + 1..];
                            skip = false;
                            stats.skipped += 1;
                        } else {
                            handled += chunk.len() as i64;
                            chunk = &[];
                        }
                        continue;
                    }
                    if let Some(i) = chunk.iter().position(|&b| b == b'\n') {
                        pending.extend_from_slice(&chunk[..i]);
                        handled += (pending.len() + 1) as i64;
                        chunk = &chunk[i + 1..];
                        if pending.len() > MAX_LINE_BYTES {
                            stats.skipped += 1;
                            pending.clear();
                            continue;
                        }
                        if pending.last() == Some(&b'\r') {
                            pending.pop();
                        }
                        if !pending.is_empty() {
                            lines.push(String::from_utf8_lossy(&pending).into_owned());
                            stats.lines += 1;
                        }
                        pending.clear();
                        continue;
                    }
                    if pending.len() + chunk.len() > MAX_LINE_BYTES {
                        handled += (pending.len() + chunk.len()) as i64;
                        pending.clear();
                        skip = true;
                        chunk = &[];
                        continue;
                    }
                    pending.extend_from_slice(chunk);
                    chunk = &[];
                }
            }
            Err(err) => {
                stats.errors += 1;
                cur = cursor_from_metadata(path, &st);
                cur.offset = handled;
                return (lines, cur, stats, Some(err));
            }
        }
    }

    cur = cursor_from_metadata(path, &st);
    cur.offset = handled;
    (lines, cur, stats, None)
}

#[allow(dead_code)]
fn _now() -> SystemTime {
    SystemTime::now()
}
