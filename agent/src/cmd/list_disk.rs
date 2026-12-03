use std::io::{self, Write};

use crate::monitoring::unit as monitoring;

pub fn run() {
    let dl = match monitoring::disk_partitions_all() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Failed to get disk partitions: {err}");
            return;
        }
    };
    eprintln!("All Disk Partitions:");
    let mut rows: Vec<(&str, &str)> = Vec::with_capacity(dl.len() + 1);
    rows.push(("Mountpoint", "Fstype"));
    for part in &dl {
        rows.push((part.mountpoint.as_str(), part.fstype.as_str()));
    }
    let width = rows.iter().map(|(m, _)| m.len()).max().unwrap_or(0) + 2;
    let mut out = io::stdout().lock();
    for (mount, fstype) in rows {
        let _ = writeln!(out, "{mount:<width$}{fstype}");
    }
    let _ = out.flush();

    match monitoring::disk_list() {
        Ok(disk_list) => eprintln!("Monitoring Mountpoints: {disk_list:?}"),
        Err(err) => eprintln!("Failed to get disk list: {err}"),
    }
}
