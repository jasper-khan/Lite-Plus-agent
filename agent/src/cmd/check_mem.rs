use crate::monitoring::unit::{self as monitoring, RamInfo};

pub fn run() {
    eprintln!("--- Memory Check ---");

    if let Ok(info) = monitoring::read_proc_meminfo() {
        eprintln!("--- /proc/meminfo ---");
        eprintln!("MemTotal:     {} MiB", info.mem_total / 1024 / 1024);
        eprintln!("MemFree:      {} MiB", info.mem_free / 1024 / 1024);
        eprintln!("MemAvailable: {} MiB", info.mem_available / 1024 / 1024);
        eprintln!("Buffers:      {} MiB", info.buffers / 1024 / 1024);
        eprintln!("Cached:       {} MiB", info.cached / 1024 / 1024);
        eprintln!("SwapTotal:    {} MiB", info.swap_total / 1024 / 1024);
        eprintln!("SwapFree:     {} MiB", info.swap_free / 1024 / 1024);
        eprintln!("SwapCached:   {} MiB", info.swap_cached / 1024 / 1024);
        eprintln!("Shmem:        {} MiB", info.shmem / 1024 / 1024);
        eprintln!("SReclaimable: {} MiB", info.sreclaimable / 1024 / 1024);
        eprintln!("Zswap:        {} MiB", info.zswap / 1024 / 1024);
        eprintln!("Zswapped:     {} MiB", info.zswapped / 1024 / 1024);
        eprintln!("---------------------");
    }

    let print_ram_info = |info: RamInfo| {
        eprintln!(
            "[{}] Total: {} bytes ({} MiB), Used: {} bytes ({} MiB)",
            info.mode,
            info.total,
            info.total / (1024 * 1024),
            info.used,
            info.used / (1024 * 1024),
        );
    };

    print_ram_info(monitoring::get_mem_htop_like());
    print_ram_info(monitoring::get_mem_gopsutil());
    print_ram_info(monitoring::call_free());

    eprintln!("--- Current Configured ---");
    print_ram_info(monitoring::ram());
}
