use std::sync::Mutex;
use std::time::{Duration, Instant};

pub mod cpu;
pub mod disk;
pub mod disk_btrfs;
pub mod gpu;
pub mod ip;
pub mod load;
pub mod mem;
pub mod net;
pub mod os;
pub mod process;
pub mod uptime;
pub mod virtualization;

pub use cpu::{cpu, cpu_static_info, CpuInfo};
pub use disk::{disk, disk_list, disk_partitions_all, DiskInfo, DiskPartition};
pub use gpu::{
    format_gpu_name_list, get_detailed_gpu_host, get_detailed_gpu_info, get_detailed_gpu_state,
    gpu_name, DetailedGpuInfo,
};
pub use ip::{get_ip_address, get_ipv4_address, get_ipv6_address};
pub use load::{load, LoadInfo};
pub use mem::{
    call_free, get_mem_gopsutil, get_mem_htop_like, ram, read_proc_meminfo, swap, ProcMeminfo,
    RamInfo, SwapInfo,
};
pub use net::{
    connections_count, interface_list, interface_list_for_filters, network_speed,
};
pub use os::{kernel_version, os_name};
pub use process::process_count;
pub use uptime::uptime;
pub use virtualization::virtualized;

pub const COMPLETE_PUBLIC_IP_TTL: Duration = Duration::from_secs(120);
pub const INCOMPLETE_PUBLIC_IP_TTL: Duration = Duration::from_secs(30);
pub const NIC_IP_CACHE_TTL: Duration = Duration::from_secs(30);

pub struct TtlCache<T> {
    inner: Mutex<TtlCacheInner<T>>,
}

struct TtlCacheInner<T> {
    at: Option<Instant>,
    val: Option<T>,
    err: Option<String>,
    key: String,
}

impl<T: Clone> Default for TtlCache<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> TtlCache<T> {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(TtlCacheInner {
                at: None,
                val: None,
                err: None,
                key: String::new(),
            }),
        }
    }

    pub fn get<F>(&self, ttl: Duration, load: F) -> T
    where
        F: FnOnce() -> T,
    {
        self.get_err(ttl, "", || Ok(load()))
            .expect("infallible loader")
    }

    pub fn get_err<F>(&self, ttl: Duration, key: &str, load: F) -> Result<T, String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        let mut guard = self.inner.lock().unwrap();
        if let Some(at) = guard.at {
            let fresh = ttl.is_zero() || at.elapsed() < ttl;
            if fresh && guard.key == key {
                return match (&guard.val, &guard.err) {
                    (Some(v), None) => Ok(v.clone()),
                    (_, Some(e)) => Err(e.clone()),
                    _ => Err("empty cache entry".to_string()),
                };
            }
        }
        let res = load();
        guard.at = Some(Instant::now());
        guard.key = key.to_string();
        match &res {
            Ok(v) => {
                guard.val = Some(v.clone());
                guard.err = None;
            }
            Err(e) => {
                guard.val = None;
                guard.err = Some(e.clone());
            }
        }
        res
    }

    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.at = None;
        guard.val = None;
        guard.err = None;
        guard.key.clear();
    }
}

static OS_NAME_CACHE: TtlCache<String> = TtlCache::new();
static KERNEL_CACHE: TtlCache<String> = TtlCache::new();
static GPU_NAME_CACHE: TtlCache<String> = TtlCache::new();
static VIRT_CACHE: TtlCache<String> = TtlCache::new();

pub fn cached_os_name() -> String {
    OS_NAME_CACHE.get(Duration::ZERO, os_name)
}

pub fn cached_kernel_version() -> String {
    KERNEL_CACHE.get(Duration::ZERO, kernel_version)
}

pub fn cached_gpu_name() -> String {
    GPU_NAME_CACHE.get(Duration::ZERO, gpu_name)
}

pub fn cached_virtualized() -> String {
    VIRT_CACHE.get(Duration::ZERO, virtualized)
}

pub fn reset_host_caches_for_test() {
    OS_NAME_CACHE.reset();
    KERNEL_CACHE.reset();
    GPU_NAME_CACHE.reset();
    VIRT_CACHE.reset();
    cpu::reset_cpu_cache_for_test();
}

pub(crate) fn proc_root() -> String {
    let hp = crate::cmd::flags::global().host_proc;
    if !hp.trim().is_empty() {
        hp
    } else {
        "/proc".to_string()
    }
}
