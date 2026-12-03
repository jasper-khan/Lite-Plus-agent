pub mod idna;
pub mod reset_time;

pub use idna::convert_idn_to_ascii;
pub use reset_time::{
    get_last_reset_date, get_last_reset_instant, load_timezone, parse_reset_clock, reset_location,
    ResetTimeZone, DEFAULT_RESET_TIMEZONE,
};

/// Returns the Go `runtime.GOOS` equivalent for the current target platform.
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Returns the Go `runtime.GOARCH` equivalent for the current target architecture.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        "loongarch64" => "loong64",
        other => other,
    }
}
