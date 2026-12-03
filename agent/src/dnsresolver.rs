use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use url::Url;

use crate::cmd::flags;

pub const DNS_SERVERS: &[&str] = &[
    "[2606:4700:4700::1111]:53", // Cloudflare IPv6
    "[2606:4700:4700::1001]:53", // Cloudflare IPv6 fallback
    "[2001:4860:4860::8888]:53", // Google IPv6
    "[2001:4860:4860::8844]:53", // Google IPv6 fallback
    "114.114.114.114:53",        // 114DNS
    "1.1.1.1:53",                // Cloudflare IPv4
    "8.8.8.8:53",                // Google IPv4
    "8.8.4.4:53",                // Google IPv4 fallback
    "223.5.5.5:53",              // AliDNS
    "119.29.29.29:53",           // DNSPod
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HttpClientKey {
    timeout: Duration,
    ignore_unsafe_cert: bool,
    prefer_ip_version: String,
    custom_dns: String,
}

static CUSTOM_DNS_SERVER: OnceLock<RwLock<String>> = OnceLock::new();
static PREFER_V4_ONCE: OnceLock<bool> = OnceLock::new();
static HTTP_CLIENTS: OnceLock<Mutex<HashMap<HttpClientKey, reqwest::Client>>> = OnceLock::new();

fn custom_dns_lock() -> &'static RwLock<String> {
    CUSTOM_DNS_SERVER.get_or_init(|| RwLock::new(String::new()))
}

fn http_clients_lock() -> &'static Mutex<HashMap<HttpClientKey, reqwest::Client>> {
    HTTP_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn set_custom_dns_server(dns_server: &str) {
    if dns_server.is_empty() {
        return;
    }
    let normalized = normalize_dns_server(dns_server);
    *custom_dns_lock().write().unwrap() = normalized;
}

pub fn clear_custom_dns_server() {
    *custom_dns_lock().write().unwrap() = String::new();
}

pub fn get_current_dns_server() -> String {
    custom_dns_lock().read().unwrap().clone()
}

/// Normalizes a DNS server string into `host:port` form:
/// - Bare IPv6 gets wrapped in brackets and `:53`
/// - IPv4/domain without port gets `:53`
pub fn normalize_dns_server(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('[') && s.contains("]:"))
        || (s.matches(':').count() == 1 && !s.contains(']'))
    {
        return s.to_string();
    }
    if s.matches(':').count() >= 2 && !s.contains(']') {
        return format!("[{s}]:53");
    }
    if !s.contains(':') {
        return format!("{s}:53");
    }
    s.to_string()
}

pub fn normalize_ip_version_preference(prefer_ip_version: &str) -> String {
    if prefer_ip_version == "4" || prefer_ip_version == "6" {
        prefer_ip_version.to_string()
    } else {
        String::new()
    }
}

pub fn sort_ips_by_preference(ips: &mut [IpAddr], prefer_ip_version: &str) {
    let mut pref = normalize_ip_version_preference(prefer_ip_version);
    if pref.is_empty() {
        pref = if prefer_ipv4_first() {
            "4".to_string()
        } else {
            "6".to_string()
        };
    }

    let mut preferred = Vec::with_capacity(ips.len());
    let mut others = Vec::with_capacity(ips.len());
    for &ip in ips.iter() {
        let is_v4 = ip.is_ipv4();
        let is_v6 = ip.is_ipv6();
        if (pref == "4" && is_v4) || (pref == "6" && is_v6) {
            preferred.push(ip);
        } else {
            others.push(ip);
        }
    }
    let n = preferred.len();
    ips[..n].copy_from_slice(&preferred);
    ips[n..].copy_from_slice(&others);
}

/// Detects whether the host has an active non-loopback IPv4 interface.
pub fn prefer_ipv4_first() -> bool {
    *PREFER_V4_ONCE.get_or_init(detect_host_has_ipv4)
}

#[cfg(unix)]
fn detect_host_has_ipv4() -> bool {
    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 {
            return false;
        }
        let mut found = false;
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_lo = (flags & libc::IFF_LOOPBACK) != 0;
            if is_up && !is_lo && !ifa.ifa_addr.is_null() {
                if (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() {
                        found = true;
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(addrs);
        found
    }
}

#[cfg(windows)]
fn detect_host_has_ipv4() -> bool {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    // IfOperStatusUp = 1
    const IF_OPER_STATUS_UP: i32 = 1;

    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u8> = vec![0u8; size as usize];
        let mut rc = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            rc = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
        }
        if rc != 0 {
            return false;
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            if adapter.OperStatus == IF_OPER_STATUS_UP
                && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
            {
                let mut unicast = adapter.FirstUnicastAddress;
                while !unicast.is_null() {
                    let addr = (*unicast).Address.lpSockaddr;
                    if !addr.is_null() && (*addr).sa_family == AF_INET {
                        let sin = &*(addr as *const SOCKADDR_IN);
                        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        let ip = Ipv4Addr::from(bytes);
                        if !ip.is_loopback() {
                            return true;
                        }
                    }
                    unicast = (*unicast).Next;
                }
            }
            cur = adapter.Next;
        }
        false
    }
}

#[cfg(not(any(unix, windows)))]
fn detect_host_has_ipv4() -> bool {
    true
}

pub async fn lookup_host(host: &str, timeout: Duration) -> Result<Vec<IpAddr>, String> {
    let bare = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let custom_dns = get_current_dns_server();
    if custom_dns.is_empty() {
        let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((bare, 0)))
            .await
            .map_err(|_| format!("DNS lookup timeout for {bare}"))?
            .map_err(|e| format!("DNS lookup failed for {bare}: {e}"))?;
        let mut ips = Vec::new();
        for sa in lookup {
            if !ips.contains(&sa.ip()) {
                ips.push(sa.ip());
            }
        }
        if ips.is_empty() {
            return Err(format!("no addresses found for {bare}"));
        }
        return Ok(ips);
    }

    lookup_via_custom_dns(bare, &custom_dns, timeout).await
}

async fn lookup_via_custom_dns(
    host: &str,
    custom_dns: &str,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let fallbacks = ordered_fallback_servers(custom_dns, prefer_ipv4_first());
    lookup_via_custom_dns_with_fallbacks(host, custom_dns, &fallbacks, timeout).await
}

fn ordered_fallback_servers(custom_dns: &str, prefer_v4: bool) -> Vec<&'static str> {
    let mut same_family = Vec::with_capacity(DNS_SERVERS.len());
    let mut other_family = Vec::with_capacity(DNS_SERVERS.len());
    for &server in DNS_SERVERS {
        if server == custom_dns {
            continue;
        }
        let is_v6 = server.starts_with('[');
        if (prefer_v4 && !is_v6) || (!prefer_v4 && is_v6) {
            same_family.push(server);
        } else {
            other_family.push(server);
        }
    }
    same_family.extend(other_family);
    same_family
}

async fn lookup_via_custom_dns_with_fallbacks(
    host: &str,
    custom_dns: &str,
    fallbacks: &[&str],
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let total_budget = if timeout.is_zero() {
        Duration::from_secs(10)
    } else {
        timeout
    };
    let now = tokio::time::Instant::now();
    let deadline = now + total_budget;
    let first_try = if fallbacks.is_empty() {
        total_budget
    } else {
        (total_budget / 2)
            .min(Duration::from_secs(3))
            .max(Duration::from_millis(1))
    };
    let primary_deadline = (now + first_try).min(deadline);
    match query_dns_server_until(custom_dns, host, primary_deadline).await {
        Ok(ips) if !ips.is_empty() => return Ok(ips),
        Ok(_) => return Err(format!("no addresses found for {host}")),
        Err(_) => {}
    }

    eprintln!("Custom DNS server {custom_dns} is unreachable, trying fallback servers");
    for &server in fallbacks {
        if server == custom_dns {
            continue;
        }
        let now = tokio::time::Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let per_try = remaining.min(Duration::from_secs(3));
        let try_deadline = now + per_try;
        match query_dns_server_until(server, host, try_deadline).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => return Err(format!("no addresses found for {host}")),
            Err(_) => {}
        }
    }
    Err("no available DNS server".to_string())
}

#[derive(Debug, PartialEq, Eq)]
enum DnsResponse {
    Records(Vec<IpAddr>),
    NxDomain,
}

fn remaining_before(deadline: tokio::time::Instant) -> Result<Duration, String> {
    let now = tokio::time::Instant::now();
    match deadline.checked_duration_since(now) {
        Some(rem) if !rem.is_zero() => Ok(rem),
        _ => Err("DNS lookup timeout".to_string()),
    }
}

async fn resolve_dns_server_addr(server: &str, timeout: Duration) -> Result<SocketAddr, String> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let resolved: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host(server))
        .await
        .map_err(|_| format!("DNS server lookup timeout for {server}"))?
        .map_err(|e| format!("invalid DNS server {server}: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("no addresses found for DNS server {server}"));
    }
    let mut ips: Vec<IpAddr> = resolved.iter().map(|sa| sa.ip()).collect();
    sort_ips_by_preference(&mut ips, "");
    let preferred_ip = ips[0];
    resolved
        .into_iter()
        .find(|sa| sa.ip() == preferred_ip)
        .ok_or_else(|| format!("no addresses found for DNS server {server}"))
}

fn merge_dns_stack_results(
    v4_res: Result<DnsResponse, String>,
    v6_res: Result<DnsResponse, String>,
    server: &str,
) -> Result<Vec<IpAddr>, String> {
    let mut results = Vec::new();
    let mut saw_nxdomain = false;
    let mut ok_count = 0usize;
    for res in [v4_res, v6_res] {
        match res {
            Ok(DnsResponse::Records(addrs)) => {
                ok_count += 1;
                for ip in addrs {
                    if !results.contains(&ip) {
                        results.push(ip);
                    }
                }
            }
            Ok(DnsResponse::NxDomain) => {
                ok_count += 1;
                saw_nxdomain = true;
            }
            Err(_) => {}
        }
    }
    if !results.is_empty() {
        return Ok(results);
    }
    if saw_nxdomain || ok_count == 2 {
        return Ok(Vec::new());
    }
    Err(format!("DNS query failed on {server}"))
}

async fn query_dns_server_until(
    server: &str,
    host: &str,
    try_deadline: tokio::time::Instant,
) -> Result<Vec<IpAddr>, String> {
    let resolve_timeout = remaining_before(try_deadline)?;
    let server_addr = resolve_dns_server_addr(server, resolve_timeout).await?;
    let query_timeout = remaining_before(try_deadline)?;
    let (v4_res, v6_res) = tokio::join!(
        query_dns_record(server_addr, host, 1, query_timeout),  // A
        query_dns_record(server_addr, host, 28, query_timeout), // AAAA
    );
    merge_dns_stack_results(v4_res, v6_res, server)
}

async fn query_dns_record(
    server: SocketAddr,
    host: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsResponse, String> {
    let bind_addr: SocketAddr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;

    let txid: u16 = rand::random();
    let packet = build_dns_query(txid, host, qtype)?;
    sock.send(&packet).await.map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| "DNS UDP recv timeout".to_string())?
        .map_err(|e| e.to_string())?;
    parse_dns_response(txid, &buf[..n])
}

fn build_dns_query(txid: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in {host}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

fn parse_dns_response(expected_txid: u16, pkt: &[u8]) -> Result<DnsResponse, String> {
    if pkt.len() < 12 {
        return Err("short DNS response".to_string());
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Err("DNS transaction ID mismatch".to_string());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Ok(DnsResponse::NxDomain);
    }
    if rcode != 0 {
        return Err(format!("DNS error rcode {rcode}"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated DNS question".to_string());
        }
        pos += 4;
    }

    let mut addrs = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated DNS answer header".to_string());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return Err("truncated DNS rdata".to_string());
        }
        match (rtype, rdlen) {
            (1, 4) => {
                let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                addrs.push(IpAddr::V4(ip));
            }
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[pos..pos + 16]);
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        pos += rdlen;
    }
    Ok(DnsResponse::Records(addrs))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return Err("truncated DNS compression pointer".to_string());
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name loop".to_string());
        }
    }
    Err("unterminated DNS name".to_string())
}

struct CustomReqwestResolver {
    timeout: Duration,
    prefer_ip_version: String,
}

impl Resolve for CustomReqwestResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let timeout = self.timeout;
        let pref = self.prefer_ip_version.clone();
        Box::pin(async move {
            let mut ips = lookup_host(&host, timeout)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            sort_ips_by_preference(&mut ips, &pref);
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub fn get_http_client(timeout: Duration) -> reqwest::Client {
    get_http_client_with_preference(timeout, "")
}

pub fn get_http_client_with_preference(
    timeout: Duration,
    prefer_ip_version: &str,
) -> reqwest::Client {
    let timeout = if timeout.is_zero() {
        Duration::from_secs(30)
    } else {
        timeout
    };
    let pref = normalize_ip_version_preference(prefer_ip_version);
    let ignore_unsafe_cert = flags::global().ignore_unsafe_cert;
    let custom_dns = get_current_dns_server();
    let key = HttpClientKey {
        timeout,
        ignore_unsafe_cert,
        prefer_ip_version: pref.clone(),
        custom_dns,
    };

    {
        let map = http_clients_lock().lock().unwrap();
        if let Some(client) = map.get(&key) {
            return client.clone();
        }
    }

    ensure_crypto_provider();
    let resolver = Arc::new(CustomReqwestResolver {
        timeout,
        prefer_ip_version: pref,
    });
    let client = reqwest::Client::builder()
        .dns_resolver(resolver)
        .timeout(timeout)
        .connect_timeout(timeout)
        .pool_max_idle_per_host(4)
        .pool_idle_timeout(Duration::from_secs(90))
        .danger_accept_invalid_certs(ignore_unsafe_cert)
        .build()
        .expect("build reqwest client");

    let mut map = http_clients_lock().lock().unwrap();
    map.insert(key, client.clone());
    client
}

pub fn build_http_client_no_redirect(timeout: Duration) -> reqwest::Client {
    let timeout = if timeout.is_zero() {
        Duration::from_secs(30)
    } else {
        timeout
    };
    let ignore_unsafe_cert = flags::global().ignore_unsafe_cert;
    ensure_crypto_provider();
    let resolver = Arc::new(CustomReqwestResolver {
        timeout,
        prefer_ip_version: String::new(),
    });
    reqwest::Client::builder()
        .dns_resolver(resolver)
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(ignore_unsafe_cert)
        .build()
        .expect("build no-redirect reqwest client")
}

pub async fn dial_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    dial_tcp_with_preference(host, port, timeout, "").await
}

pub async fn dial_tcp_with_preference(
    host: &str,
    port: u16,
    timeout: Duration,
    prefer_ip_version: &str,
) -> Result<TcpStream, String> {
    let timeout = if timeout.is_zero() {
        Duration::from_secs(15)
    } else {
        timeout
    };
    let mut ips = lookup_host(host, timeout).await?;
    sort_ips_by_preference(&mut ips, prefer_ip_version);

    for ip in ips {
        let addr = SocketAddr::new(ip, port);
        if let Ok(Ok(stream)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30));
            let _ = SockRef::from(&stream).set_tcp_keepalive(&keepalive);
            return Ok(stream);
        }
    }
    Err("failed to dial to any of the resolved IPs".to_string())
}

/// Resolves `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` for a target URL, matching Go's `http.ProxyFromEnvironment`.
pub fn proxy_for_url(target: &Url) -> Option<Url> {
    let host = target.host_str().unwrap_or("");
    let port = target.port_or_known_default();
    if is_no_proxy(host, port) {
        return None;
    }
    let env_keys: &[&str] = match target.scheme() {
        "https" | "wss" => &["HTTPS_PROXY", "https_proxy"],
        _ => &["HTTP_PROXY", "http_proxy"],
    };
    for key in env_keys {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let with_scheme = if trimmed.contains("://") {
                trimmed.to_string()
            } else {
                format!("http://{trimmed}")
            };
            if let Ok(url) = Url::parse(&with_scheme) {
                return Some(url);
            }
        }
    }
    None
}

fn is_no_proxy(host: &str, port: Option<u16>) -> bool {
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    host_port_matches_no_proxy(host, port, &raw)
}

pub fn host_matches_no_proxy(host: &str, no_proxy_raw: &str) -> bool {
    host_port_matches_no_proxy(host, None, no_proxy_raw)
}

pub fn host_port_matches_no_proxy(host: &str, target_port: Option<u16>, no_proxy_raw: &str) -> bool {
    if no_proxy_raw.trim().is_empty() {
        return false;
    }
    let host_bare = strip_brackets(host.trim()).to_ascii_lowercase();
    let host_ip = host_bare.parse::<IpAddr>().ok();
    for entry in no_proxy_raw.split(',') {
        let e = entry.trim().to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return true;
        }
        if e.contains('/') {
            if let Some(ip) = host_ip {
                if ip_matches_cidr(ip, &e) {
                    return true;
                }
            }
            continue;
        }
        let Some((e_host, e_port)) = parse_no_proxy_host_port(&e) else {
            continue;
        };
        if let Some(ep) = e_port {
            if target_port != Some(ep) {
                continue;
            }
        }
        if host_bare == e_host {
            return true;
        }
        if let (Some(h_ip), Ok(e_ip)) = (host_ip, e_host.parse::<IpAddr>()) {
            if h_ip == e_ip {
                return true;
            }
        }
        if host_ip.is_none() {
            let suffix = e_host.trim_start_matches('.');
            if !suffix.is_empty() && host_bare.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

fn strip_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s)
}

fn parse_no_proxy_host_port(entry: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = entry.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    if entry.matches(':').count() == 1 {
        let (host, port_str) = entry.split_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    Some((entry, None))
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = strip_brackets(net_str.trim()).parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub fn build_proxy_connect_request(authority: &str, proxy: &Url) -> String {
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if !proxy.username().is_empty() || proxy.password().is_some() {
        let user = percent_decode(proxy.username());
        let pass = percent_decode(proxy.password().unwrap_or(""));
        let mut creds = user;
        creds.push(b':');
        creds.extend_from_slice(&pass);
        let encoded = base64_encode(&creds);
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");
    req
}

fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Dials a TCP stream to `target_url`, honoring `HTTP_PROXY`/`HTTPS_PROXY` via HTTP CONNECT if set.
pub async fn dial_url_tcp_with_preference(
    target: &Url,
    timeout: Duration,
    prefer_ip_version: &str,
) -> Result<TcpStream, String> {
    let target_host = target
        .host_str()
        .ok_or_else(|| "missing host in URL".to_string())?;
    let target_port = target
        .port_or_known_default()
        .ok_or_else(|| "missing port in URL".to_string())?;

    if let Some(proxy) = proxy_for_url(target) {
        let proxy_host = proxy
            .host_str()
            .ok_or_else(|| "invalid proxy URL: missing host".to_string())?;
        let proxy_port = proxy.port_or_known_default().unwrap_or(80);
        let mut stream =
            dial_tcp_with_preference(proxy_host, proxy_port, timeout, prefer_ip_version).await?;
        let authority = if target_host.contains(':') && !target_host.starts_with('[') {
            format!("[{target_host}]:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        };
        let req = build_proxy_connect_request(&authority, &proxy);
        tokio::time::timeout(timeout, async {
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut buf = Vec::with_capacity(512);
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("proxy closed connection during CONNECT".to_string());
                }
                buf.push(byte[0]);
                if buf.len() > 16 * 1024 {
                    return Err("proxy CONNECT response too large".to_string());
                }
            }
            let header = String::from_utf8_lossy(&buf);
            let status_line = header.lines().next().unwrap_or("");
            if status_line.split_whitespace().nth(1) != Some("200") {
                return Err(format!("proxy CONNECT failed: {status_line}"));
            }
            Ok(())
        })
        .await
        .map_err(|_| "proxy CONNECT timeout".to_string())??;
        return Ok(stream);
    }

    dial_tcp_with_preference(target_host, target_port, timeout, prefer_ip_version).await
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_tls_client_config(ignore_unsafe_cert: bool) -> Arc<rustls::ClientConfig> {
    ensure_crypto_provider();
    let cfg = if ignore_unsafe_cert {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        // shortcut: uses bundled webpki-roots only (zero OS cert-store dep for musl); add rustls-native-certs if private OS CAs are required without -u.
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dns_response_checks_qr_and_rcode() {
        // QR=0 (query, not response) must error.
        let query_pkt = [0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dns_response(0x1234, &query_pkt).is_err());

        // QR=1, RCODE=3 (NXDOMAIN) -> authoritative NxDomain.
        let nxdomain_pkt = [0x12, 0x34, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_dns_response(0x1234, &nxdomain_pkt),
            Ok(DnsResponse::NxDomain)
        ));

        // QR=1, RCODE=2 (SERVFAIL) -> error so fallback triggers.
        let servfail_pkt = [0x12, 0x34, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_dns_response(0x1234, &servfail_pkt).is_err());
    }

    #[test]
    fn test_merge_dns_stack_results_handles_partial_failure() {
        // F-02: one stack error + one empty NOERROR must trigger fallback (Err).
        assert!(merge_dns_stack_results(
            Err("DNS error rcode 2".to_string()),
            Ok(DnsResponse::Records(Vec::new())),
            "1.1.1.1:53",
        )
        .is_err());

        // Both stacks empty NOERROR -> authoritative empty result (Ok([])).
        assert_eq!(
            merge_dns_stack_results(
                Ok(DnsResponse::Records(Vec::new())),
                Ok(DnsResponse::Records(Vec::new())),
                "1.1.1.1:53",
            )
            .unwrap(),
            Vec::<IpAddr>::new()
        );

        // One stack error + one stack has usable IP -> returns that IP.
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            merge_dns_stack_results(
                Err("timeout".to_string()),
                Ok(DnsResponse::Records(vec![v4])),
                "1.1.1.1:53",
            )
            .unwrap(),
            vec![v4]
        );

        // Authoritative NXDOMAIN -> Ok([]) without falling back.
        assert_eq!(
            merge_dns_stack_results(
                Err("timeout".to_string()),
                Ok(DnsResponse::NxDomain),
                "1.1.1.1:53",
            )
            .unwrap(),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn test_ordered_fallback_servers_prefers_host_family() {
        let v4_first = ordered_fallback_servers("8.8.8.8:53", true);
        assert!(!v4_first.contains(&"8.8.8.8:53"));
        assert!(!v4_first[0].starts_with('['), "IPv4 server must come first when prefer_v4=true");

        let v6_first = ordered_fallback_servers("[2606:4700:4700::1111]:53", false);
        assert!(!v6_first.contains(&"[2606:4700:4700::1111]:53"));
        assert!(v6_first[0].starts_with('['), "IPv6 server must come first when prefer_v4=false");
    }

    #[tokio::test]
    async fn test_custom_dns_fallback_completes_within_caller_timeout() {
        // F-01: Blackhole primary UDP socket + responding fallback UDP socket under 2s budget.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = blackhole.local_addr().unwrap().to_string();

        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap().to_string();
        let mock_srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..4 {
                let Ok((n, peer)) = fallback.recv_from(&mut buf).await else {
                    break;
                };
                if n < 16 {
                    continue;
                }
                let qend = match skip_dns_name(&buf[..n], 12) {
                    Ok(p) if p + 4 <= n => p,
                    _ => continue,
                };
                let qtype = u16::from_be_bytes([buf[qend], buf[qend + 1]]);
                let mut resp = Vec::with_capacity(64);
                resp.extend_from_slice(&buf[0..2]); // txid
                resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, NOERROR
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                if qtype == 1 {
                    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                } else {
                    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                }
                resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                resp.extend_from_slice(&buf[12..qend + 4]); // echo question
                if qtype == 1 {
                    resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to question name
                    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
                    resp.extend_from_slice(&[198, 51, 100, 7]); // 198.51.100.7
                }
                let _ = fallback.send_to(&resp, peer).await;
            }
        });

        let started = tokio::time::Instant::now();
        let ips = lookup_via_custom_dns_with_fallbacks(
            "panel.example",
            &primary_addr,
            &[fallback_addr.as_str()],
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]);
        assert!(
            elapsed < Duration::from_secs(2),
            "fallback lookup must finish within caller timeout (2s), elapsed={elapsed:?}"
        );
        mock_srv.abort();
        drop(blackhole);
    }
}
