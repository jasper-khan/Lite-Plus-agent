/// Decodes raw command output bytes identically to Go `server/decode_output.go`:
/// 1. Strip UTF-8 BOM (`0xEF 0xBB 0xBF`).
/// 2. If valid UTF-8, return as-is.
/// 3. Try GB18030 decoding (Win32 `MultiByteToWideChar(54936)` on Windows, glibc `iconv` on Linux glibc).
/// 4. Try UTF-16LE decoding (ignoring optional `0xFF 0xFE` BOM).
/// 5. Fall back to lossy UTF-8.
pub fn decode_command_output(raw: &[u8]) -> String {
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    if let Some(decoded) = decode_gb18030(raw) {
        return decoded;
    }
    if let Some(decoded) = decode_utf16le(raw) {
        return decoded;
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn decode_utf16le(raw: &[u8]) -> Option<String> {
    let has_bom = raw.starts_with(&[0xFF, 0xFE]);
    // Require either UTF-16LE BOM or a NUL byte so non-UTF8 8-bit encodings (e.g. GB18030
    // on musl/BSD) are not misinterpreted as arbitrary UTF-16LE code units.
    if !has_bom && !raw.contains(&0) {
        return None;
    }
    let body = if has_bom { &raw[2..] } else { raw };
    if body.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = body
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

#[cfg(windows)]
fn decode_gb18030(raw: &[u8]) -> Option<String> {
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
    const CP_GB18030: u32 = 54936;
    const CP_GBK: u32 = 936;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    let len = i32::try_from(raw.len()).ok()?;
    for cp in [CP_GB18030, CP_GBK] {
        let needed = unsafe {
            MultiByteToWideChar(
                cp,
                MB_ERR_INVALID_CHARS,
                raw.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            continue;
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(
                cp,
                MB_ERR_INVALID_CHARS,
                raw.as_ptr(),
                len,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written > 0 {
            if let Ok(s) = String::from_utf16(&wide[..written as usize]) {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn decode_gb18030(raw: &[u8]) -> Option<String> {
    use std::ffi::c_char;

    let cd = unsafe {
        libc::iconv_open(
            b"UTF-8\0".as_ptr() as *const c_char,
            b"GB18030\0".as_ptr() as *const c_char,
        )
    };
    if cd as isize == -1 {
        return None;
    }
    struct IconVGuard(libc::iconv_t);
    impl Drop for IconVGuard {
        fn drop(&mut self) {
            unsafe {
                libc::iconv_close(self.0);
            }
        }
    }
    let _guard = IconVGuard(cd);

    let mut in_ptr = raw.as_ptr() as *mut c_char;
    let mut in_left = raw.len();
    let mut out = vec![0u8; raw.len().saturating_mul(4).max(16)];
    let mut written = 0usize;

    loop {
        if written == out.len() {
            out.resize(out.len().saturating_mul(2), 0);
        }
        let mut out_ptr = unsafe { out.as_mut_ptr().add(written) as *mut c_char };
        let mut out_left = out.len() - written;
        let rc = unsafe {
            libc::iconv(
                cd,
                &mut in_ptr,
                &mut in_left,
                &mut out_ptr,
                &mut out_left,
            )
        };
        written = out.len() - out_left;
        if rc != usize::MAX {
            if in_left == 0 {
                out.truncate(written);
                return String::from_utf8(out).ok();
            }
            return None;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::E2BIG) {
            out.resize(out.len().saturating_mul(2), 0);
            continue;
        }
        return None;
    }
}

#[cfg(not(any(windows, all(target_os = "linux", target_env = "gnu"))))]
fn decode_gb18030(_raw: &[u8]) -> Option<String> {
    // shortcut: musl/BSD lack built-in GB18030 iconv without adding encoding_rs; upgrade to encoding_rs if non-Windows/non-glibc hosts emit GB18030
    None
}
