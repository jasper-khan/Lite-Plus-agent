use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use super::layout::{in_dir, rewrite_path, SIDECAR_NAMES};

pub fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if src.as_os_str().is_empty() || dst.as_os_str().is_empty() {
        return Err("missing copy path".to_string());
    }
    if src == dst {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let meta = fs::metadata(src).map_err(|e| format!("stat {}: {e}", src.display()))?;
    let mut tmp_os = dst.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = Path::new(&tmp_os);

    let copy_res = (|| -> io::Result<()> {
        let mut input = fs::File::open(src)?;
        let mut output = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            fs::set_permissions(tmp, fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = meta;
        fs::rename(tmp, dst)?;
        Ok(())
    })();

    if let Err(err) = copy_res {
        let _ = fs::remove_file(tmp);
        return Err(err.to_string());
    }
    Ok(())
}

pub fn copy_sidecars(
    old_dir: &str,
    new_dir: &str,
    goos: &str,
    extra: &[String],
) -> Result<(), String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut files: Vec<String> = SIDECAR_NAMES
        .iter()
        .map(|name| Path::new(old_dir).join(name).to_string_lossy().into_owned())
        .collect();
    files.extend(extra.iter().cloned());

    for src in files {
        if src.is_empty() || !seen.insert(src.clone()) {
            continue;
        }
        let src_path = Path::new(&src);
        match fs::metadata(src_path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.to_string()),
        }
        if !in_dir(&src, old_dir, goos) {
            continue;
        }
        let dst = rewrite_path(&src, old_dir, new_dir, goos);
        copy_file(src_path, Path::new(&dst)).map_err(|e| format!("copy {src}: {e}"))?;
    }
    Ok(())
}

pub fn config_paths_from_args(args: &[String]) -> Vec<String> {
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--config" || arg == "-config" {
            if let Some(next) = args.get(i + 1) {
                files.push(next.clone());
            }
        } else if let Some(val) = arg.strip_prefix("--config=") {
            files.push(val.to_string());
        }
        i += 1;
    }
    files
}
