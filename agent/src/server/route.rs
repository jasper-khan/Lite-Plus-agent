use std::io::ErrorKind;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::Utc;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::dnsresolver;
use crate::protocol::v2;
use crate::server::ping::{report_v2_result, split_host_port_loose};
use crate::ws::SafeConn;

pub const ROUTE_HOP_TIMEOUT: Duration = Duration::from_millis(900);

static ROUTE_PROBE_MU: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn route_probe_mu() -> &'static tokio::sync::Mutex<()> {
    ROUTE_PROBE_MU.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub async fn new_route_task(conn: Option<SafeConn>, mut task: v2::RouteParams) {
    if task.task_id == 0 || task.target.trim().is_empty() {
        return;
    }
    if task.max_hops < 1 || task.max_hops > 64 {
        task.max_hops = 30;
    }
    if task.ip_version != 4 && task.ip_version != 6 {
        task.ip_version = 4;
    }

    let target = task.target.clone();
    let version = task.ip_version;
    let max_hops = task.max_hops;

    let _guard = route_probe_mu().lock().await;
    // Resolve once asynchronously with 5s timeout & --custom-dns support (B2-06).
    let (hops, err_text, resolved_ip, target_reached) =
        match resolve_route_target_async(&target, version).await {
            Err(err) => {
                eprintln!("Return route task {} failed: {err}", task.task_id);
                (Vec::new(), err, String::new(), false)
            }
            Ok(dest) => {
                let probe_res = tokio::task::spawn_blocking(move || {
                    run_route_probe_partial_with(&target, version, max_hops, |_, v, mh| {
                        trace_route_icmp_dest(dest, v, mh)
                    })
                })
                .await;
                match probe_res {
                    Ok((hops, err_opt)) => {
                        let err_text = match err_opt {
                            Some(err) => {
                                eprintln!("Return route task {} failed: {err}", task.task_id);
                                err
                            }
                            None => String::new(),
                        };
                        let reached = route_target_reached_for_ip(&hops, dest);
                        (hops, err_text, dest.to_string(), reached)
                    }
                    Err(join_err) => {
                        let msg = format!("built-in route probe failed unexpectedly: {join_err}");
                        eprintln!("Return route task {} failed: {msg}", task.task_id);
                        (Vec::new(), msg, dest.to_string(), false)
                    }
                }
            }
        };
    drop(_guard);

    let finished_at = Utc::now();
    let payload = v2::build_route_result_payload(
        &task,
        &hops,
        &err_text,
        finished_at,
        &resolved_ip,
        target_reached,
    );
    report_v2_result(
        conn.as_ref(),
        &payload,
        "Failed to upload return route result",
    )
    .await;
}

pub fn run_route_probe_with<F>(
    target: &str,
    version: i32,
    max_hops: i32,
    probe: F,
) -> Result<Vec<v2::RouteHop>, String>
where
    F: FnOnce(&str, i32, i32) -> Result<Vec<v2::RouteHop>, String>,
{
    let (hops, err) = run_route_probe_partial_with(target, version, max_hops, |t, v, mh| {
        match probe(t, v, mh) {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e)),
        }
    });
    match err {
        None => Ok(hops),
        Some(e) => Err(e),
    }
}

pub fn run_route_probe_partial_with<F>(
    target: &str,
    version: i32,
    max_hops: i32,
    probe: F,
) -> (Vec<v2::RouteHop>, Option<String>)
where
    F: FnOnce(&str, i32, i32) -> (Vec<v2::RouteHop>, Option<String>),
{
    match catch_unwind(AssertUnwindSafe(|| probe(target, version, max_hops))) {
        Ok(res) => res,
        Err(payload) => {
            let detail = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            (
                Vec::new(),
                Some(format!("built-in route probe failed unexpectedly: {detail}")),
            )
        }
    }
}

pub async fn resolve_route_target_async(target: &str, version: i32) -> Result<IpAddr, String> {
    let (host, _) = split_host_port_loose(target);
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if (version == 4 && ip.is_ipv4()) || (version == 6 && ip.is_ipv6()) {
            return Ok(ip);
        }
        return Err(format!(
            "target does not have the requested IPv{version} address"
        ));
    }

    let ips = dnsresolver::lookup_host(bare, Duration::from_secs(5))
        .await
        .map_err(|e| format!("resolve target: {e}"))?;
    for ip in ips {
        if (version == 4 && ip.is_ipv4()) || (version == 6 && ip.is_ipv6()) {
            return Ok(ip);
        }
    }
    Err(format!(
        "target does not have the requested IPv{version} address"
    ))
}

pub fn resolve_route_target(target: &str, version: i32) -> Result<IpAddr, String> {
    let (host, _) = split_host_port_loose(target);
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if (version == 4 && ip.is_ipv4()) || (version == 6 && ip.is_ipv6()) {
            return Ok(ip);
        }
        return Err(format!(
            "target does not have the requested IPv{version} address"
        ));
    }

    let addrs = (bare, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("resolve target: {e}"))?;
    for sa in addrs {
        let ip = sa.ip();
        if (version == 4 && ip.is_ipv4()) || (version == 6 && ip.is_ipv6()) {
            return Ok(ip);
        }
    }
    Err(format!(
        "target does not have the requested IPv{version} address"
    ))
}

pub fn route_resolved_target(target: &str, version: i32) -> String {
    resolve_route_target(target, version)
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

pub fn route_target_reached(hops: &[v2::RouteHop], target: &str, version: i32) -> bool {
    let Ok(dest) = resolve_route_target(target, version) else {
        return false;
    };
    route_target_reached_for_ip(hops, dest)
}

pub fn route_target_reached_for_ip(hops: &[v2::RouteHop], dest: IpAddr) -> bool {
    for hop in hops {
        if hop.timeout {
            continue;
        }
        if let Ok(ip) = hop.ip.trim().parse::<IpAddr>() {
            if ip == dest {
                return true;
            }
        }
    }
    false
}

fn trace_route_icmp_dest(
    destination: IpAddr,
    version: i32,
    max_hops: i32,
) -> (Vec<v2::RouteHop>, Option<String>) {
    if version == 6 {
        trace_route_icmp_v6(destination, max_hops)
    } else {
        trace_route_icmp_v4(destination, max_hops)
    }
}

fn trace_route_icmp_v4(destination: IpAddr, max_hops: i32) -> (Vec<v2::RouteHop>, Option<String>) {
    let sock = match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) {
        Ok(s) => s,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!(
                    "open built-in ICMP route probe (root/CAP_NET_RAW may be required): {e}"
                )),
            );
        }
    };
    let bind_addr: SockAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into();
    if let Err(e) = sock.bind(&bind_addr) {
        return (
            Vec::new(),
            Some(format!(
                "open built-in ICMP route probe (root/CAP_NET_RAW may be required): {e}"
            )),
        );
    }

    let mut hops = Vec::with_capacity(max_hops.max(0) as usize);
    let id = (std::process::id() & 0xffff) as u16;
    let dest_sa: SockAddr = SocketAddr::new(destination, 0).into();

    for ttl in 1..=max_hops {
        if let Err(e) = sock.set_ttl_v4(ttl as u32) {
            return (hops, Some(format!("set IPv4 TTL: {e}")));
        }
        let payload = build_icmp_echo_packet(8, id, ttl as u16, b"lite-route");
        let start = Instant::now();
        let deadline = start + ROUTE_HOP_TIMEOUT;
        let _ = sock.set_write_timeout(Some(ROUTE_HOP_TIMEOUT));
        if let Err(e) = sock.send_to(&payload, &dest_sa) {
            return (hops, Some(format!("send IPv4 route probe: {e}")));
        }

        let (peer_ip, reached) =
            match wait_icmp_route_reply(&sock, destination, id, ttl as u16, deadline, true) {
                Ok(v) => v,
                Err(e) => return (hops, Some(format!("read IPv4 route probe: {e}"))),
            };
        match peer_ip {
            None => hops.push(v2::RouteHop {
                ttl,
                ip: String::new(),
                latency_ms: 0.0,
                timeout: true,
            }),
            Some(ip) => {
                hops.push(v2::RouteHop {
                    ttl,
                    ip: ip.to_string(),
                    latency_ms: start.elapsed().as_micros() as f64 / 1000.0,
                    timeout: false,
                });
                if reached {
                    break;
                }
            }
        }
    }
    (hops, None)
}

fn trace_route_icmp_v6(destination: IpAddr, max_hops: i32) -> (Vec<v2::RouteHop>, Option<String>) {
    let sock = match Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)) {
        Ok(s) => s,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!(
                    "open built-in IPv6 ICMP route probe (root/CAP_NET_RAW may be required): {e}"
                )),
            );
        }
    };
    let bind_addr: SockAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into();
    if let Err(e) = sock.bind(&bind_addr) {
        return (
            Vec::new(),
            Some(format!(
                "open built-in IPv6 ICMP route probe (root/CAP_NET_RAW may be required): {e}"
            )),
        );
    }

    let mut hops = Vec::with_capacity(max_hops.max(0) as usize);
    let id = (std::process::id() & 0xffff) as u16;
    let dest_sa: SockAddr = SocketAddr::new(destination, 0).into();

    for ttl in 1..=max_hops {
        if let Err(e) = sock.set_unicast_hops_v6(ttl as u32) {
            return (hops, Some(format!("set IPv6 hop limit: {e}")));
        }
        let payload = build_icmp_echo_packet(128, id, ttl as u16, b"lite-route");
        let start = Instant::now();
        let deadline = start + ROUTE_HOP_TIMEOUT;
        let _ = sock.set_write_timeout(Some(ROUTE_HOP_TIMEOUT));
        if let Err(e) = sock.send_to(&payload, &dest_sa) {
            return (hops, Some(format!("send IPv6 route probe: {e}")));
        }

        let (peer_ip, reached) =
            match wait_icmp_route_reply(&sock, destination, id, ttl as u16, deadline, false) {
                Ok(v) => v,
                Err(e) => return (hops, Some(format!("read IPv6 route probe: {e}"))),
            };
        match peer_ip {
            None => hops.push(v2::RouteHop {
                ttl,
                ip: String::new(),
                latency_ms: 0.0,
                timeout: true,
            }),
            Some(ip) => {
                hops.push(v2::RouteHop {
                    ttl,
                    ip: ip.to_string(),
                    latency_ms: start.elapsed().as_micros() as f64 / 1000.0,
                    timeout: false,
                });
                if reached {
                    break;
                }
            }
        }
    }
    (hops, None)
}

fn wait_icmp_route_reply(
    sock: &Socket,
    dest: IpAddr,
    id: u16,
    seq: u16,
    deadline: Instant,
    is_v4: bool,
) -> Result<(Option<IpAddr>, bool), String> {
    let mut buf = [MaybeUninit::<u8>::uninit(); 1500];
    loop {
        let Some(remain) = deadline.checked_duration_since(Instant::now()) else {
            return Ok((None, false));
        };
        if remain.is_zero() {
            return Ok((None, false));
        }
        let _ = sock.set_read_timeout(Some(remain));
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let Some(peer_ip) = peer.as_socket().map(|sa| sa.ip()) else {
                    continue;
                };
                let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                let icmp = if is_v4 {
                    icmp_strip_ipv4_header(raw)
                } else {
                    raw
                };
                let peer_str = peer_ip.to_string();
                let (matched, reached) = if is_v4 {
                    match_ipv4_route_reply(icmp, &peer_str, dest, id, seq)
                } else {
                    match_ipv6_route_reply(icmp, &peer_str, dest, id, seq)
                };
                if matched {
                    return Ok((Some(peer_ip), reached));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Ok((None, false));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub fn build_icmp_echo_packet(icmp_type: u8, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8 + data.len());
    pkt.push(icmp_type);
    pkt.push(0); // code
    pkt.push(0); // checksum hi
    pkt.push(0); // checksum lo
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(data);
    let csum = icmp_checksum(&pkt);
    pkt[2] = (csum >> 8) as u8;
    pkt[3] = (csum & 0xff) as u8;
    pkt
}

pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn icmp_strip_ipv4_header(raw: &[u8]) -> &[u8] {
    if raw.len() >= 20 && (raw[0] >> 4) == 4 {
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        if ihl >= 20 && raw.len() >= ihl {
            return &raw[ihl..];
        }
    }
    raw
}

pub fn match_ipv4_route_reply(
    payload: &[u8],
    peer: &str,
    dest: IpAddr,
    id: u16,
    seq: u16,
) -> (bool, bool) {
    if payload.len() < 8 {
        return (false, false);
    }
    let peer_ip = peer.trim().parse::<IpAddr>().ok();
    match payload[0] {
        // ICMPv4 Echo Reply
        0 => {
            let r_id = u16::from_be_bytes([payload[4], payload[5]]);
            let r_seq = u16::from_be_bytes([payload[6], payload[7]]);
            if r_id != id || r_seq != seq {
                return (false, false);
            }
            if peer_ip != Some(dest) {
                return (false, false);
            }
            (true, true)
        }
        // ICMPv4 Time Exceeded (11) or Destination Unreachable (3)
        11 | 3 => {
            let Some((inner_dest, echo_id, echo_seq)) = parse_ipv4_embedded_echo(&payload[8..])
            else {
                return (false, false);
            };
            if echo_id != id || echo_seq != seq || inner_dest != dest {
                return (false, false);
            }
            (true, peer_ip == Some(dest))
        }
        _ => (false, false),
    }
}

pub fn match_ipv6_route_reply(
    payload: &[u8],
    peer: &str,
    dest: IpAddr,
    id: u16,
    seq: u16,
) -> (bool, bool) {
    if payload.len() < 8 {
        return (false, false);
    }
    let peer_ip = peer.trim().parse::<IpAddr>().ok();
    match payload[0] {
        // ICMPv6 Echo Reply
        129 => {
            let r_id = u16::from_be_bytes([payload[4], payload[5]]);
            let r_seq = u16::from_be_bytes([payload[6], payload[7]]);
            if r_id != id || r_seq != seq {
                return (false, false);
            }
            if peer_ip != Some(dest) {
                return (false, false);
            }
            (true, true)
        }
        // ICMPv6 Time Exceeded (3) or Destination Unreachable (1)
        3 | 1 => {
            let Some((inner_dest, echo_id, echo_seq)) = parse_ipv6_embedded_echo(&payload[8..])
            else {
                return (false, false);
            };
            if echo_id != id || echo_seq != seq || inner_dest != dest {
                return (false, false);
            }
            (true, peer_ip == Some(dest))
        }
        _ => (false, false),
    }
}

pub fn parse_ipv4_embedded_echo(data: &[u8]) -> Option<(IpAddr, u16, u16)> {
    if data.len() < 20 || (data[0] >> 4) != 4 {
        return None;
    }
    let header_len = ((data[0] & 0x0f) as usize) * 4;
    if header_len < 20 || data.len() < header_len + 8 {
        return None;
    }
    let dest = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    let inner = &data[header_len..];
    if inner[0] != 8 {
        return None;
    }
    let id = u16::from_be_bytes([inner[4], inner[5]]);
    let seq = u16::from_be_bytes([inner[6], inner[7]]);
    Some((dest, id, seq))
}

pub fn parse_ipv6_embedded_echo(data: &[u8]) -> Option<(IpAddr, u16, u16)> {
    if data.len() < 48 || (data[0] >> 4) != 6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&data[24..40]);
    let dest = IpAddr::V6(Ipv6Addr::from(octets));
    let inner = &data[40..];
    if inner[0] != 128 {
        return None;
    }
    let id = u16::from_be_bytes([inner[4], inner[5]]);
    let seq = u16::from_be_bytes([inner[6], inner[7]]);
    Some((dest, id, seq))
}
