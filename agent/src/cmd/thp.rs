#[cfg(target_os = "linux")]
pub fn disable_transparent_huge_pages() {
    let rc = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("runtime disable transparent huge pages: {err}");
        return;
    }
    eprintln!("runtime transparent huge pages disabled");
}

#[cfg(not(target_os = "linux"))]
pub fn disable_transparent_huge_pages() {}
