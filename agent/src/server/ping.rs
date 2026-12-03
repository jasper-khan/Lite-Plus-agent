use std::io::ErrorKind;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Serialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpStream;
use url::Url;

use crate::cmd::flags;
use crate::dnsresolver;
use crate::protocol::v2;
use crate::server::route::{build_icmp_echo_packet, icmp_strip_ipv4_header};
use crate::server::v2_http;
use crate::ws::SafeConn;

pub const HTTP_PING_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn latency_milliseconds(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

pub(crate) fn split_host_port_loose(target: &str) -> (&str, Option<&str>) {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let after = &rest[end + 1..];
            if let Some(port) = after.strip_prefix(':') {
                if !port.is_empty() {
                    return (host, Some(port));
                }
            }
            return (host, None);
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, port)) = trimmed.split_once(':') {
            if !port.is_empty() {
                return (host, Some(port));
            }
        }
    }
    (trimmed, None)
}

async fn resolve_ip(target: &str) -> Result<IpAddr, String> {
    let bare = target.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut ips = dnsresolver::lookup_host(bare, Duration::from_secs(5))
        .await
        .map_err(|_| "failed to resolve target".to_string())?;
    dnsresolver::sort_ips_by_preference(&mut ips, &flags::global().prefer_ip_version);
    ips.into_iter()
        .next()
        .ok_or_else(|| "failed to resolve target".to_string())
}

struct PingDnsResolver {
    timeout: Duration,
}

impl Resolve for PingDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let timeout = self.timeout;
        let pref = flags::global().prefer_ip_version;
        Box::pin(async move {
            let mut ips = dnsresolver::lookup_host(&host, timeout)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            dnsresolver::sort_ips_by_preference(&mut ips, &pref);
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub async fn icmp_ping(target: &str, timeout: Duration) -> Result<f64, String> {
    let (host, _) = split_host_port_loose(target);
    let ip = resolve_ip(host).await?;
    tokio::task::spawn_blocking(move || icmp_ping_blocking(ip, timeout))
        .await
        .map_err(|e| format!("icmp ping task failed: {e}"))?
}

fn icmp_ping_blocking(dest: IpAddr, timeout: Duration) -> Result<f64, String> {
    let (domain, proto, req_type, reply_type) = match dest {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8u8, 0u8),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128u8, 129u8),
    };

    let (sock, is_dgram) = match Socket::new(domain, Type::RAW, Some(proto)) {
        Ok(s) => (s, false),
        Err(raw_err) => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                if raw_err.kind() == ErrorKind::PermissionDenied {
                    match Socket::new(domain, Type::DGRAM, Some(proto)) {
                        Ok(s) => (s, true),
                        Err(_) => return Err(raw_err.to_string()),
                    }
                } else {
                    return Err(raw_err.to_string());
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                return Err(raw_err.to_string());
            }
        }
    };

    let bind_addr: SockAddr = match dest {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into(),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into(),
    };
    sock.bind(&bind_addr).map_err(|e| e.to_string())?;

    let id: u16 = rand::random();
    let seq: u16 = 1;
    let payload = build_icmp_echo_packet(req_type, id, seq, b"lite-ping");

    let dest_sa: SockAddr = SocketAddr::new(dest, 0).into();
    let _ = sock.set_write_timeout(Some(timeout));
    let start = Instant::now();
    let deadline = start + timeout;
    sock.send_to(&payload, &dest_sa)
        .map_err(|e| e.to_string())?;

    let mut buf = [MaybeUninit::<u8>::uninit(); 1500];
    loop {
        let Some(remain) = deadline.checked_duration_since(Instant::now()) else {
            return Err("no packets received".to_string());
        };
        if remain.is_zero() {
            return Err("no packets received".to_string());
        }
        let _ = sock.set_read_timeout(Some(remain));
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                // Strip outer IPv4 header when present (raw sockets and macOS DGRAM ICMP sockets;
                // headerless Linux DGRAM Echo Reply starts with 0x00 and is left untouched).
                let icmp = if dest.is_ipv4() {
                    icmp_strip_ipv4_header(raw)
                } else {
                    raw
                };
                if icmp.len() < 8 || icmp[0] != reply_type {
                    continue;
                }
                let r_id = u16::from_be_bytes([icmp[4], icmp[5]]);
                let r_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                let peer_matches = peer
                    .as_socket()
                    .map(|sa| sa.ip() == dest)
                    .unwrap_or(false);
                if peer_matches && r_seq == seq && (is_dgram || r_id == id) {
                    return Ok(latency_milliseconds(start.elapsed()));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err("no packets received".to_string());
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub async fn tcp_ping(target: &str, timeout: Duration) -> Result<f64, String> {
    let (host, port_opt) = split_host_port_loose(target);
    let port_str = port_opt.unwrap_or("80");
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port {port_str}"))?;
    let ip = resolve_ip(host).await?;
    let addr = SocketAddr::new(ip, port);

    let start = Instant::now();
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| "tcp ping timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(latency_milliseconds(start.elapsed()))
}

pub async fn http_ping(target: &str, timeout: Duration) -> Result<f64, String> {
    let mut url_str = target.trim().to_string();
    if url_str.contains(':') && !url_str.contains('[') && url_str.parse::<Ipv6Addr>().is_ok() {
        url_str = format!("[{url_str}]");
    }
    if !url_str.starts_with("http://") && !url_str.starts_with("https://") {
        url_str = format!("http://{url_str}");
    }
    let parsed = Url::parse(&url_str).map_err(|e| e.to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "missing host in URL".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "missing port in URL".to_string())?;

    // Resolve before timing so DNS latency is excluded while keeping SNI and Host intact.
    let ip = resolve_ip(&host).await?;

    dnsresolver::ensure_crypto_provider();
    let tls_cfg = dnsresolver::build_tls_client_config(false);
    // Bypass environment proxies so HTTP ping measures direct target latency (matching Go http.Transport{}),
    // and attach custom DNS resolver so cross-host redirects still honor --custom-dns.
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .pool_max_idle_per_host(0)
        .use_preconfigured_tls((*tls_cfg).clone())
        .dns_resolver(Arc::new(PingDnsResolver {
            timeout: Duration::from_secs(5),
        }));
    if host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_err() {
        builder = builder.resolve(&host, SocketAddr::new(ip, port));
    }
    let client = builder.build().map_err(|e| e.to_string())?;

    let start = Instant::now();
    let resp = client
        .get(parsed)
        .header(reqwest::header::USER_AGENT, HTTP_PING_USER_AGENT)
        .header(reqwest::header::ACCEPT, "*/*")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let latency = latency_milliseconds(start.elapsed());
    let status = resp.status().as_u16();
    if (200..400).contains(&status) {
        Ok(latency)
    } else {
        Err("http status not ok".to_string())
    }
}

pub async fn new_ping_task(
    conn: Option<SafeConn>,
    task_id: u64,
    ping_type: String,
    ping_target: String,
) {
    if task_id == 0 {
        eprintln!("Invalid task ID: {task_id}");
        return;
    }

    let timeout = Duration::from_secs(3);
    const HIGH_LATENCY_THRESHOLD: f64 = 1000.0;
    const RETRY_DROP_THRESHOLD_TCPING: f64 = 800.0;
    const PING_HIGH_LATENCY_RETRIES: usize = 3;

    let mut measure_result = run_single_ping(&ping_type, &ping_target, timeout).await;
    if let Ok(first_latency) = measure_result {
        if first_latency > HIGH_LATENCY_THRESHOLD && PING_HIGH_LATENCY_RETRIES > 0 {
            for attempt in 0..PING_HIGH_LATENCY_RETRIES {
                match run_single_ping(&ping_type, &ping_target, timeout).await {
                    Ok(second) => {
                        if second <= HIGH_LATENCY_THRESHOLD {
                            if ping_type == "tcp"
                                && first_latency - second > RETRY_DROP_THRESHOLD_TCPING
                            {
                                measure_result = Err(
                                    "suspicious retransmission detected in tcp handshake"
                                        .to_string(),
                                );
                            } else {
                                measure_result = Ok(second);
                            }
                            break;
                        }
                        if attempt + 1 == PING_HIGH_LATENCY_RETRIES {
                            measure_result =
                                Err("latency remains high after retries".to_string());
                        }
                    }
                    Err(err2) => {
                        measure_result = Err(err2);
                        break;
                    }
                }
            }
        }
    }

    let ping_result = match measure_result {
        Ok(latency) => latency,
        Err(err) => {
            eprintln!("Ping task {task_id} failed: {err}");
            -1.0
        }
    };

    let finished_at = Utc::now();
    let payload = v2::build_ping_result_payload(task_id, &ping_type, ping_result, finished_at);
    report_v2_result(conn.as_ref(), &payload, "Failed to upload ping result").await;
}

async fn run_single_ping(
    ping_type: &str,
    ping_target: &str,
    timeout: Duration,
) -> Result<f64, String> {
    match ping_type {
        "icmp" => icmp_ping(ping_target, timeout).await,
        "tcp" => tcp_ping(ping_target, timeout).await,
        "http" => http_ping(ping_target, timeout).await,
        _ => Err("unsupported ping type".to_string()),
    }
}

pub(crate) async fn report_v2_result<T: Serialize>(
    conn: Option<&SafeConn>,
    payload: &T,
    fail_log: &str,
) {
    if let Some(c) = conn {
        if c.write_json(payload).await.is_ok() {
            return;
        }
    }
    if let Err(err) = v2_http::post_v2_rpc(payload).await {
        eprintln!("{fail_log}: {err}");
    }
}
