use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn write_file_atomic(path: &Path, data: &[u8], perm: u32) -> io::Result<()> {
    write_file_atomic_with_rename(path, data, perm, |old_path, new_path| {
        fs::rename(old_path, new_path)
    })
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

pub(crate) fn write_file_atomic_with_rename<F>(
    path: &Path,
    data: &[u8],
    perm: u32,
    mut rename_fn: F,
) -> io::Result<()>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    let dir = parent_dir(path);
    create_dir_all_0700(dir)?;

    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let (mut tmp_file, tmp_path) = create_temp_file(dir, base)?;

    let mut cleanup = true;
    let write_res: io::Result<()> = (|| {
        set_permissions(&tmp_path, perm)?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        if cleanup {
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(err);
    }

    let (dest_ready, replace_res) = replace_file(&tmp_path, path, &mut rename_fn);
    if let Err(err) = replace_res {
        if !dest_ready {
            cleanup = false;
        }
        if cleanup {
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(err);
    }

    set_permissions(path, perm)
}

fn replace_file<F>(tmp_path: &Path, path: &Path, rename_fn: &mut F) -> (bool, io::Result<()>)
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    let first_err = match rename_fn(tmp_path, path) {
        Ok(()) => return (true, Ok(())),
        Err(err) => err,
    };

    let info = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(stat_err) => {
            if stat_err.kind() == io::ErrorKind::NotFound {
                return (false, Err(first_err));
            }
            return (
                false,
                Err(io::Error::new(
                    first_err.kind(),
                    format!("{first_err}; {stat_err}"),
                )),
            );
        }
    };

    if info.is_dir() {
        return (true, Err(first_err));
    }

    let dir = parent_dir(path);
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let backup = dir.join(format!(".{base}-{nanos}.bak"));

    if let Err(err) = rename_fn(path, &backup) {
        return (
            true,
            Err(io::Error::new(first_err.kind(), format!("{first_err}; {err}"))),
        );
    }

    if let Err(err) = rename_fn(tmp_path, path) {
        if let Err(restore_err) = rename_fn(&backup, path) {
            return (
                false,
                Err(io::Error::new(
                    err.kind(),
                    format!("{first_err}; {err}; {restore_err}"),
                )),
            );
        }
        return (
            true,
            Err(io::Error::new(err.kind(), format!("{first_err}; {err}"))),
        );
    }

    let _ = fs::remove_file(&backup);
    (true, Ok(()))
}

fn create_temp_file(dir: &Path, base: &str) -> io::Result<(fs::File, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = dir.join(format!(".{base}-{pid}-{nanos}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create temporary file",
    ))
}

#[cfg(unix)]
fn create_dir_all_0700(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.exists() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn create_dir_all_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn set_permissions(path: &Path, perm: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(perm))
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path, _perm: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn test_write_file_atomic_overwrites_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        fs::write(&path, b"old-config\n").unwrap();
        write_file_atomic(&path, b"new-config\n", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new-config\n");
        assert_eq!(parent_dir(Path::new("agent.json")), Path::new("."));
    }

    #[test]
    fn test_write_file_atomic_keeps_old_file_when_replace_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        fs::write(&path, b"old-config\n").unwrap();

        let res = write_file_atomic_with_rename(&path, b"new-config\n", 0o600, |old, new| {
            let old_name = old.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if new == path && !old_name.contains(".bak") {
                return Err(io::Error::new(io::ErrorKind::Other, "replace blocked"));
            }
            fs::rename(old, new)
        });
        assert!(res.is_err(), "expected replace failure");
        assert_eq!(fs::read(&path).unwrap(), b"old-config\n");
    }

    #[test]
    fn test_write_file_atomic_backup_replace_when_direct_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        fs::write(&path, b"old-config\n").unwrap();

        let direct_fails = Cell::new(true);
        write_file_atomic_with_rename(&path, b"new-config\n", 0o600, |old, new| {
            let old_name = old.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if direct_fails.get() && new == path && !old_name.contains(".bak") {
                direct_fails.set(false);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "direct replace blocked",
                ));
            }
            fs::rename(old, new)
        })
        .unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new-config\n");
        for entry in fs::read_dir(dir.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".bak"), "leftover backup {name}");
        }
    }
}

