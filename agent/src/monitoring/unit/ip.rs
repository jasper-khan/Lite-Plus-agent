use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::cmd::flags;
use crate::dnsresolver;
use crate::monitoring::unit::{
    interface_list, TtlCache, COMPLETE_PUBLIC_IP_TTL, INCOMPLETE_PUBLIC_IP_TTL, NIC_IP_CACHE_TTL,
};

const PUBLIC_IP_USER_AGENT: &str = "curl/8.0.1";

const IPV4_WEB_APIS: &[&str] = &[
    "https://www.visa.cn/cdn-cgi/trace",
    "https://www.qualcomm.cn/cdn-cgi/trace",
    "https://www.toutiao.com/stream/widget/local_weather/data/",
    "https://edge-ip.html.zone/geo",
    "https://vercel-ip.html.zone/geo",
    "http://ipv4.ip.sb",
    "https://api.ipify.org?format=json",
];

const IPV6_WEB_APIS: &[&str] = &[
    "https://v6.ip.zxinc.org/info.php?type=json",
    "https://api6.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
    "http://api-ipv6.ip.sb/geoip",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicIpPair {
    pub v4: String,
    pub v6: String,
}

#[derive(Default)]
struct PublicIpCacheState {
    ok: bool,
    val: PublicIpPair,
    at: Option<Instant>,
}

static PUBLIC_IP_CACHE: Mutex<PublicIpCacheState> = Mutex::new(PublicIpCacheState {
    ok: false,
    val: PublicIpPair {
        v4: String::new(),
        v6: String::new(),
    },
    at: None,
});

static NIC_IP_CACHE: TtlCache<PublicIpPair> = TtlCache::new();

pub fn reset_ip_caches_for_test() {
    let mut guard = PUBLIC_IP_CACHE.lock().unwrap();
    guard.ok = false;
    guard.val = PublicIpPair::default();
    guard.at = None;
    drop(guard);
    NIC_IP_CACHE.reset();
}

pub fn get_ip_address() -> (String, String, Option<String>) {
    let cfg = flags::global();
    if cfg.get_ip_addr_from_nic {
        let pair = NIC_IP_CACHE.get(NIC_IP_CACHE_TTL, lookup_nic_ip);
        if !pair.v4.is_empty() || !pair.v6.is_empty() {
            let (v4, v6) = clip_to_local_stacks(pair.v4, pair.v6);
            return (v4, v6, None);
        }
    }

    let mut ipv4 = cfg.custom_ipv4.clone();
    let mut ipv6 = cfg.custom_ipv6.clone();
    if !ipv4.is_empty() && !ipv6.is_empty() {
        return (ipv4, ipv6, None);
    }

    let cached = lookup_public_ip_cached();
    if ipv4.is_empty() {
        ipv4 = cached.v4;
    }
    if ipv6.is_empty() {
        ipv6 = cached.v6;
    }
    let (ipv4, ipv6) = clip_to_local_stacks(ipv4, ipv6);
    (ipv4, ipv6, None)
}

pub fn public_ip_cache_duration(pair: &PublicIpPair) -> Duration {
    if pair.v4.is_empty() || pair.v6.is_empty() {
        INCOMPLETE_PUBLIC_IP_TTL
    } else {
        COMPLETE_PUBLIC_IP_TTL
    }
}

pub fn public_ip_cache_duration_for_stacks(
    pair: &PublicIpPair,
    have4: bool,
    have6: bool,
) -> Duration {
    if (have4 && pair.v4.is_empty()) || (have6 && pair.v6.is_empty()) {
        INCOMPLETE_PUBLIC_IP_TTL
    } else {
        COMPLETE_PUBLIC_IP_TTL
    }
}

pub fn merge_public_ip(mut prev: PublicIpPair, next: PublicIpPair) -> PublicIpPair {
    if !next.v4.is_empty() {
        prev.v4 = next.v4;
    }
    if !next.v6.is_empty() {
        prev.v6 = next.v6;
    }
    prev
}

fn clip_to_local_stacks(mut ipv4: String, mut ipv6: String) -> (String, String) {
    let Some((have4, have6)) = inspect_local_stacks() else {
        return (ipv4, ipv6);
    };
    let cfg = flags::global();
    if !have4 && cfg.custom_ipv4.is_empty() {
        ipv4.clear();
    }
    if !have6 && cfg.custom_ipv6.is_empty() {
        ipv6.clear();
    }
    (ipv4, ipv6)
}

fn live_public_ip_cache_duration(pair: &PublicIpPair) -> Duration {
    match inspect_local_stacks() {
        Some((have4, have6)) => public_ip_cache_duration_for_stacks(pair, have4, have6),
        None => public_ip_cache_duration(pair),
    }
}

fn lookup_public_ip_cached() -> PublicIpPair {
    let (cached, prev, at) = {
        let guard = PUBLIC_IP_CACHE.lock().unwrap();
        (guard.ok, guard.val.clone(), guard.at)
    };
    if cached && (!prev.v4.is_empty() || !prev.v6.is_empty()) {
        if let Some(at) = at {
            if at.elapsed() < live_public_ip_cache_duration(&prev) {
                return prev;
            }
        }
    }

    let pair = lookup_public_ip();
    let merged = merge_public_ip(prev, pair.clone());
    if pair.v4.is_empty() && pair.v6.is_empty() {
        return merged;
    }
    let mut guard = PUBLIC_IP_CACHE.lock().unwrap();
    guard.val = merged.clone();
    guard.at = Some(Instant::now());
    guard.ok = true;
    merged
}

fn lookup_public_ip() -> PublicIpPair {
    let (have4, have6) = inspect_local_stacks().unwrap_or((true, true));
    let cfg = flags::global();
    let mut pair = PublicIpPair::default();
    if cfg.custom_ipv4.is_empty() && have4 {
        if let Ok(v4) = get_ipv4_address() {
            pair.v4 = v4;
        }
    }
    if cfg.custom_ipv6.is_empty() && have6 {
        if let Ok(v6) = get_ipv6_address() {
            pair.v6 = v6;
        }
    }
    pair
}

fn lookup_nic_ip() -> PublicIpPair {
    let allow_nics = match interface_list() {
        Ok(list) => list,
        Err(err) => {
            eprintln!("Get Interface List Error: {err}");
            return PublicIpPair::default();
        }
    };
    let (v4, v6) = get_ip_from_interfaces(&allow_nics);
    if !v4.is_empty() || !v6.is_empty() {
        eprintln!("Get IP from NIC - IPv4: {v4}, IPv6: {v6}");
    }
    PublicIpPair { v4, v6 }
}

pub fn get_ipv4_address() -> Result<String, String> {
    run_public_ip_probe(true)
}

pub fn get_ipv6_address() -> Result<String, String> {
    run_public_ip_probe(false)
}

struct SingleFamilyResolver {
    want_v4: bool,
}

impl Resolve for SingleFamilyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let want_v4 = self.want_v4;
        Box::pin(async move {
            let ips = dnsresolver::lookup_host(&host, Duration::from_secs(15))
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            let filtered: Vec<SocketAddr> = ips
                .into_iter()
                .filter(|ip| ip.is_ipv4() == want_v4)
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if filtered.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("no requested IP family addresses for {host}"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

fn run_public_ip_probe(want_v4: bool) -> Result<String, String> {
    // Run on a dedicated thread with a single-threaded Tokio runtime so calling from
    // inside an active Tokio worker never panics.
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(fetch_public_ip_async(want_v4))
    })
    .join()
    .map_err(|_| "public IP lookup thread panicked".to_string())?
}

async fn fetch_public_ip_async(want_v4: bool) -> Result<String, String> {
    dnsresolver::ensure_crypto_provider();
    let tls_cfg = dnsresolver::build_tls_client_config(false);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(0)
        .use_preconfigured_tls((*tls_cfg).clone())
        .dns_resolver(Arc::new(SingleFamilyResolver { want_v4 }))
        .build()
        .map_err(|e| e.to_string())?;

    let apis = if want_v4 { IPV4_WEB_APIS } else { IPV6_WEB_APIS };
    for &api in apis {
        let Ok(resp) = client
            .get(api)
            .header(reqwest::header::USER_AGENT, PUBLIC_IP_USER_AGENT)
            .send()
            .await
        else {
            continue;
        };
        let Ok(body) = resp.text().await else {
            continue;
        };
        let found = if want_v4 {
            extract_ipv4(&body)
        } else {
            extract_ipv6(&body)
        };
        if let Some(ip) = found {
            if want_v4 {
                eprintln!("Get IPV4 Success: {ip}");
            } else {
                eprintln!("Get IPV6 Success: {ip}");
            }
            return Ok(ip);
        }
    }
    Ok(String::new())
}

pub fn extract_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = &text[start..i];
            if let Ok(ip) = token.trim_matches('.').parse::<Ipv4Addr>() {
                return Some(ip.to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn extract_ipv6(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
                i += 1;
            }
            let token = &text[start..i];
            if token.matches(':').count() >= 2 {
                // Trim stray single leading/trailing colons (e.g. `ip:2001:db8::1` or `"2001:db8::1":`).
                let candidate = if token.starts_with("::") {
                    token
                } else {
                    token.trim_start_matches(':')
                };
                let candidate = if candidate.ends_with("::") {
                    candidate
                } else {
                    candidate.trim_end_matches(':')
                };
                if let Ok(ip) = candidate.parse::<Ipv6Addr>() {
                    return Some(ip.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn stacks_from_local_addrs(addrs: &[IpAddr]) -> (bool, bool) {
    let mut v4 = false;
    let mut v6 = false;
    for &ip in addrs {
        if is_ignored_stack_ip(ip) {
            continue;
        }
        match ip {
            IpAddr::V4(_) => v4 = true,
            IpAddr::V6(_) => v6 = true,
        }
    }
    (v4, v6)
}

fn is_ignored_stack_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || is_ipv4_link_local_multicast(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || is_ipv6_link_local_unicast(v6)
                || is_ipv6_link_local_multicast(v6)
        }
    }
}

fn is_ipv4_link_local_multicast(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 224 && o[1] == 0 && o[2] == 0
}

fn is_ipv6_link_local_unicast(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_link_local_multicast(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    (seg0 & 0xff00) == 0xff00 && (seg0 & 0x000f) == 0x0002
}

struct InterfaceAddrEntry {
    name: String,
    is_up: bool,
    ip: IpAddr,
}

fn list_interface_addrs() -> Option<Vec<InterfaceAddrEntry>> {
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        unsafe {
            let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut addrs) != 0 {
                return None;
            }
            let mut out = Vec::new();
            let mut cur = addrs;
            while !cur.is_null() {
                let ifa = &*cur;
                let name = if !ifa.ifa_name.is_null() {
                    CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned()
                } else {
                    String::new()
                };
                let is_up = (ifa.ifa_flags as i32 & libc::IFF_UP) != 0;
                if !ifa.ifa_addr.is_null() {
                    let family = (*ifa.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                        out.push(InterfaceAddrEntry { name, is_up, ip });
                    } else if family == libc::AF_INET6 {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                        out.push(InterfaceAddrEntry { name, is_up, ip });
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(addrs);
            Some(out)
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

        const IF_OPER_STATUS_UP: i32 = 1;
        unsafe {
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let mut size: u32 = 32 * 1024;
            let mut buf = vec![0u8; size as usize];
            let mut rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                buf.resize(size as usize, 0);
                rc = GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                );
            }
            if rc != 0 {
                return None;
            }
            let mut out = Vec::new();
            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let adapter = &*cur;
                let is_up = adapter.OperStatus == IF_OPER_STATUS_UP;
                let name = if !adapter.FriendlyName.is_null() {
                    let mut len = 0usize;
                    while *adapter.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(adapter.FriendlyName, len))
                } else {
                    String::new()
                };
                let mut uni = adapter.FirstUnicastAddress;
                while !uni.is_null() {
                    let addr = (*uni).Address.lpSockaddr;
                    if !addr.is_null() {
                        if (*addr).sa_family == AF_INET {
                            let sin = &*(addr as *const SOCKADDR_IN);
                            let ip = IpAddr::V4(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes()));
                            out.push(InterfaceAddrEntry {
                                name: name.clone(),
                                is_up,
                                ip,
                            });
                        } else if (*addr).sa_family == AF_INET6 {
                            let sin6 = &*(addr as *const SOCKADDR_IN6);
                            let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte));
                            out.push(InterfaceAddrEntry {
                                name: name.clone(),
                                is_up,
                                ip,
                            });
                        }
                    }
                    uni = (*uni).Next;
                }
                cur = adapter.Next;
            }
            Some(out)
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

fn inspect_local_stacks() -> Option<(bool, bool)> {
    let entries = list_interface_addrs()?;
    let ips: Vec<IpAddr> = entries.into_iter().map(|e| e.ip).collect();
    Some(stacks_from_local_addrs(&ips))
}

fn get_ip_from_interfaces(nic_names: &[String]) -> (String, String) {
    let Some(entries) = list_interface_addrs() else {
        return (String::new(), String::new());
    };
    let mut ipv4 = String::new();
    let mut ipv6 = String::new();
    for entry in entries {
        if !entry.is_up || !nic_names.iter().any(|n| n == &entry.name) {
            continue;
        }
        if entry.ip.is_loopback() {
            continue;
        }
        match entry.ip {
            IpAddr::V4(v4) if ipv4.is_empty() => {
                ipv4 = v4.to_string();
            }
            IpAddr::V6(v6) if ipv6.is_empty() && !is_ipv6_link_local_unicast(v6) => {
                ipv6 = v6.to_string();
            }
            _ => {}
        }
        if !ipv4.is_empty() && !ipv6.is_empty() {
            return (ipv4, ipv6);
        }
    }
    (ipv4, ipv6)
}
