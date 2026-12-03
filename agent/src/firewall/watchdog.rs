use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use url::Url;

use crate::cmd::flags;
use crate::dnsresolver;

pub const WATCHDOG_DIAL_TIMEOUT: Duration = Duration::from_secs(2);
pub const WATCHDOG_TOTAL_WAIT: Duration = Duration::from_secs(6);

type PeerProvider = Arc<dyn Fn() -> String + Send + Sync>;

static CONTROL_PEER: OnceLock<Mutex<Option<PeerProvider>>> = OnceLock::new();

fn control_peer_lock() -> &'static Mutex<Option<PeerProvider>> {
    CONTROL_PEER.get_or_init(|| Mutex::new(None))
}

pub fn set_control_plane_peer<F>(provider: F)
where
    F: Fn() -> String + Send + Sync + 'static,
{
    *control_peer_lock().lock().unwrap() = Some(Arc::new(provider));
}

pub fn clear_control_plane_peer() {
    *control_peer_lock().lock().unwrap() = None;
}

pub fn live_control_peer() -> String {
    let provider = control_peer_lock().lock().unwrap().clone();
    provider.map(|f| f().trim().to_string()).unwrap_or_default()
}

pub fn watchdog_ok() -> bool {
    let peer = live_control_peer();
    if !peer.is_empty() && dial_control_host(&peer) {
        return true;
    }
    let host = endpoint_host_port();
    if host.is_empty() {
        return true;
    }
    dial_control_host(&host)
}

pub fn endpoint_host_port() -> String {
    endpoint_host_port_from(&flags::global().endpoint)
}

pub fn endpoint_host_port_from(raw_endpoint: &str) -> String {
    let mut endpoint = raw_endpoint.trim().to_string();
    if endpoint.is_empty() {
        return String::new();
    }
    if !endpoint.contains("://") {
        endpoint = format!("https://{endpoint}");
    }
    let Ok(parsed) = Url::parse(&endpoint) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let host = host.trim();
    if host.is_empty() {
        return String::new();
    }
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "http" { 80 } else { 443 });
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

pub fn split_host_port(hostport: &str) -> Option<(String, u16)> {
    let s = hostport.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_str) = s.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

pub fn ip_literal(host: &str) -> bool {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    let without_zone = bare.split('%').next().unwrap_or(bare);
    without_zone.parse::<IpAddr>().is_ok()
}

pub fn dial_control_host(hostport: &str) -> bool {
    let hostport = hostport.trim();
    if hostport.is_empty() {
        return false;
    }
    let Some((host, port)) = split_host_port(hostport) else {
        return false;
    };
    if ip_literal(&host) {
        if let Ok(addr) = hostport.parse::<SocketAddr>() {
            return TcpStream::connect_timeout(&addr, WATCHDOG_DIAL_TIMEOUT).is_ok();
        }
        // Handle IPv6 with zone ID via ToSocketAddrs
        if let Ok(mut addrs) = hostport.to_socket_addrs() {
            if let Some(addr) = addrs.next() {
                return TcpStream::connect_timeout(&addr, WATCHDOG_DIAL_TIMEOUT).is_ok();
            }
        }
        return false;
    }

    let prefer = flags::global().prefer_ip_version;
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        // Only safe on a blocking thread (outside core async worker tasks); `spawn_blocking` uses Handle::block_on safely.
        let h_clone = host.clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            handle.block_on(async {
                tokio::time::timeout(
                    WATCHDOG_TOTAL_WAIT,
                    dnsresolver::dial_tcp_with_preference(
                        &h_clone,
                        port,
                        WATCHDOG_DIAL_TIMEOUT,
                        &prefer,
                    ),
                )
                .await
            })
        }));
        if let Ok(inner) = res {
            return matches!(inner, Ok(Ok(_)));
        }
    }

    if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
        for addr in addrs {
            if TcpStream::connect_timeout(&addr, WATCHDOG_DIAL_TIMEOUT).is_ok() {
                return true;
            }
        }
    }
    false
}
