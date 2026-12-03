use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::shell_plan::{look_path, windows_terminal_command_line};
use super::Terminal;

type Handle = isize;
type Hpc = isize;

const INVALID_HANDLE_VALUE: Handle = -1;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

#[repr(C)]
#[derive(Clone, Copy)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut core::ffi::c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut core::ffi::c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: u32,
    ) -> i32;
    fn CreatePseudoConsole(
        size: Coord,
        h_input: Handle,
        h_output: Handle,
        dw_flags: u32,
        ph_pc: *mut Hpc,
    ) -> i32;
    fn ResizePseudoConsole(h_pc: Hpc, size: Coord) -> i32;
    fn ClosePseudoConsole(h_pc: Hpc);
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut core::ffi::c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut core::ffi::c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *const core::ffi::c_void,
        cb_size: usize,
        lp_previous_value: *mut core::ffi::c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut core::ffi::c_void);
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const core::ffi::c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        h_file: Handle,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
    fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: Handle) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn close_valid(h: &mut Handle) {
    if *h != 0 && *h != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(*h);
        }
        *h = 0;
    }
}

pub fn new_terminal() -> Result<Arc<dyn Terminal>, String> {
    let command_line = windows_terminal_command_line(|name| {
        look_path(name).ok_or_else(|| format!("{name} not found"))
    });
    let working_dir = terminal_working_directory();

    let mut pty_in_read: Handle = 0;
    let mut pty_in_write: Handle = 0;
    let mut pty_out_read: Handle = 0;
    let mut pty_out_write: Handle = 0;

    let ok_in = unsafe { CreatePipe(&mut pty_in_read, &mut pty_in_write, ptr::null(), 0) };
    if ok_in == 0 {
        return Err(format!(
            "failed to start conpty: CreatePipe(in): {}",
            io::Error::last_os_error()
        ));
    }
    let ok_out = unsafe { CreatePipe(&mut pty_out_read, &mut pty_out_write, ptr::null(), 0) };
    if ok_out == 0 {
        close_valid(&mut pty_in_read);
        close_valid(&mut pty_in_write);
        return Err(format!(
            "failed to start conpty: CreatePipe(out): {}",
            io::Error::last_os_error()
        ));
    }

    let mut hpc: Hpc = 0;
    let hr = unsafe {
        CreatePseudoConsole(
            Coord { x: 80, y: 24 },
            pty_in_read,
            pty_out_write,
            0,
            &mut hpc,
        )
    };
    // Close the ConPTY-owned ends in our process once handed off.
    close_valid(&mut pty_in_read);
    close_valid(&mut pty_out_write);
    if hr != 0 || hpc == 0 {
        close_valid(&mut pty_in_write);
        close_valid(&mut pty_out_read);
        return Err(format!("failed to start conpty: HRESULT 0x{:08x}", hr as u32));
    }

    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let word_len = attr_size.div_ceil(std::mem::size_of::<usize>()).max(8);
    let mut attr_buf = vec![0usize; word_len];
    let attr_ptr = attr_buf.as_mut_ptr() as *mut core::ffi::c_void;
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) } == 0 {
        let err = io::Error::last_os_error();
        unsafe { ClosePseudoConsole(hpc) };
        close_valid(&mut pty_in_write);
        close_valid(&mut pty_out_read);
        return Err(format!(
            "failed to start conpty: InitializeProcThreadAttributeList: {err}"
        ));
    }

    let upd = unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpc as *const core::ffi::c_void,
            std::mem::size_of::<Hpc>(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if upd == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            DeleteProcThreadAttributeList(attr_ptr);
            ClosePseudoConsole(hpc);
        }
        close_valid(&mut pty_in_write);
        close_valid(&mut pty_out_read);
        return Err(format!(
            "failed to start conpty: UpdateProcThreadAttribute: {err}"
        ));
    }

    let mut si: StartupInfoExW = unsafe { std::mem::zeroed() };
    si.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
    si.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si.lp_attribute_list = attr_ptr;

    let mut cmd_wide = to_wide_nul(&command_line);
    let cwd_wide = to_wide_nul(&working_dir);
    let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            ptr::null(),
            cwd_wide.as_ptr(),
            &si.startup_info as *const StartupInfoW,
            &mut pi,
        )
    };
    unsafe {
        DeleteProcThreadAttributeList(attr_ptr);
    }
    if created == 0 {
        let err = io::Error::last_os_error();
        unsafe { ClosePseudoConsole(hpc) };
        close_valid(&mut pty_in_write);
        close_valid(&mut pty_out_read);
        return Err(format!("failed to start conpty: CreateProcessW: {err}"));
    }
    close_valid(&mut pi.h_thread);

    let term = Arc::new(WindowsTerminal {
        read_handle: pty_out_read,
        write_handle: pty_in_write,
        closed: AtomicBool::new(false),
        state: Mutex::new(ConPtyState {
            hpc,
            process: pi.h_process,
            closed: false,
        }),
    });
    let _ = term.resize(80, 24);
    Ok(term)
}

pub fn user_home_dir() -> Option<String> {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return Some(profile);
        }
    }
    if let (Ok(drive), Ok(path)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
        let combined = format!("{drive}{path}");
        if !combined.trim().is_empty() {
            return Some(combined);
        }
    }
    None
}

fn terminal_working_directory() -> String {
    if let Some(home) = user_home_dir() {
        if let Ok(meta) = fs::metadata(&home) {
            if meta.is_dir() {
                return home;
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_string_lossy().into_owned();
        }
    }
    ".".to_string()
}

struct ConPtyState {
    hpc: Hpc,
    process: Handle,
    closed: bool,
}

struct WindowsTerminal {
    read_handle: Handle,
    write_handle: Handle,
    closed: AtomicBool,
    state: Mutex<ConPtyState>,
}

impl Terminal for WindowsTerminal {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "conpty closed"));
        }
        let mut read_bytes: u32 = 0;
        let len = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            ReadFile(
                self.read_handle,
                buf.as_mut_ptr(),
                len,
                &mut read_bytes,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if read_bytes == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "conpty EOF"));
        }
        Ok(read_bytes as usize)
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "conpty closed"));
        }
        let mut written: u32 = 0;
        let len = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            WriteFile(
                self.write_handle,
                buf.as_ptr(),
                len,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let st = self.state.lock().unwrap();
        if st.closed || st.hpc == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "conpty closed"));
        }
        let hr = unsafe {
            ResizePseudoConsole(
                st.hpc,
                Coord {
                    x: cols.min(i16::MAX as u16) as i16,
                    y: rows.min(i16::MAX as u16) as i16,
                },
            )
        };
        if hr != 0 {
            return Err(io::Error::other(format!(
                "ResizePseudoConsole failed: HRESULT 0x{:08x}",
                hr as u32
            )));
        }
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return Ok(());
        }
        st.closed = true;
        // ClosePseudoConsole closes ConPTY's own pipe ends, waking any blocked ReadFile with
        // ERROR_BROKEN_PIPE while keeping read_handle/write_handle valid until Drop.
        if st.hpc != 0 {
            let hpc = st.hpc;
            st.hpc = 0;
            unsafe { ClosePseudoConsole(hpc) };
        }
        if st.process != 0 && st.process != INVALID_HANDLE_VALUE {
            unsafe {
                if WaitForSingleObject(st.process, 200) != 0 {
                    TerminateProcess(st.process, 1);
                    WaitForSingleObject(st.process, 1000);
                }
            }
            close_valid(&mut st.process);
        }
        Ok(())
    }
}

impl Drop for WindowsTerminal {
    fn drop(&mut self) {
        let _ = self.close();
        close_valid(&mut self.write_handle);
        close_valid(&mut self.read_handle);
    }
}

pub fn filesystem_roots() -> Vec<String> {
    let mut roots = Vec::with_capacity(4);
    for drive in b'A'..=b'Z' {
        let root = format!("{}:\\", drive as char);
        if fs::metadata(&root).is_ok() {
            roots.push(root);
        }
    }
    if roots.is_empty() {
        roots.push("C:\\".to_string());
    }
    roots
}

pub fn path_separator() -> &'static str {
    "\\"
}

pub fn is_path_root_extra(cleaned: &Path) -> bool {
    let s = cleaned.to_string_lossy();
    let bytes = s.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}
