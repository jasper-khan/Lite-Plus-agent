use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::protocol::v2::{
    unify_paired_policy, FirewallHole, FirewallIntent, FirewallResultParams, FirewallRule,
    FIREWALL_ACTION_DENY, FIREWALL_BACKEND_FIREWALLD, FIREWALL_BACKEND_NONE, FIREWALL_BACKEND_UFW,
    FIREWALL_KIND_ADOPT, FIREWALL_KIND_APPLY, FIREWALL_STACK_V6,
    FIREWALL_STATUS_ERROR, FIREWALL_STATUS_OK, FIREWALL_STATUS_ROLLED_BACK,
    FIREWALL_STATUS_UNSUPPORTED,
};

use super::boot::persist_boot_locked;
use super::install::install_nftables;
use super::keep::{hole_safe, keep_port, keep_rules, rule_applies_to_stack, rule_safe, ssh_port_of};
use super::parse::all_ports;
use super::protection::{restore_protection_if_needed, restore_protection_locked};
use super::ssh::{restore_ssh_configs, snapshot_ssh_configs, sync_ssh_listen_port};
use super::watchdog::watchdog_ok;

pub const STATE_FILE_NAME: &str = "firewall-state.json";
pub const ERR_UNSUPPORTED: &str = "firewall backend is not supported";
const STACK_WATCH_EVERY: Duration = Duration::from_secs(1);
const OWNED_WATCH_EVERY: Duration = Duration::from_secs(3);

static OP_MU: OnceLock<Mutex<()>> = OnceLock::new();
static LAST_WINDOWS_POLICY: OnceLock<Mutex<String>> = OnceLock::new();

pub fn op_mu() -> &'static Mutex<()> {
    OP_MU.get_or_init(|| Mutex::new(()))
}

#[allow(dead_code)]
pub fn get_last_windows_policy() -> String {
    LAST_WINDOWS_POLICY
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
        .unwrap()
        .clone()
}

pub fn set_last_windows_policy(policy: String) {
    *LAST_WINDOWS_POLICY
        .get_or_init(|| Mutex::new(String::new()))
        .lock()
        .unwrap() = policy;
}

pub trait Backend: Send + Sync {
    fn name(&self) -> &str;
    fn snapshot(&self) -> FirewallResultParams;
    fn apply(&self, intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String>;
    fn adopt(&self, keys: &[String]) -> Result<(), String>;
    fn dump(&self) -> Result<Vec<u8>, String>;
    fn dump_host(&self) -> Result<Vec<u8>, String>;
    fn restore(&self, raw: &[u8]) -> Result<(), String>;
    fn reset_owned(&self) -> Result<(), String>;
}

#[cfg(target_os = "linux")]
pub fn current_backend() -> Box<dyn Backend> {
    super::linux::current_linux_backend()
}

#[cfg(target_os = "windows")]
pub fn current_backend() -> Box<dyn Backend> {
    super::windows::current_windows_backend()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn current_backend() -> Box<dyn Backend> {
    Box::new(NoneBackend)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
struct NoneBackend;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl Backend for NoneBackend {
    fn name(&self) -> &str {
        FIREWALL_BACKEND_NONE
    }
    fn snapshot(&self) -> FirewallResultParams {
        FirewallResultParams {
            kind: crate::protocol::v2::FIREWALL_KIND_SNAPSHOT.to_string(),
            status: FIREWALL_STATUS_UNSUPPORTED.to_string(),
            backend: FIREWALL_BACKEND_NONE.to_string(),
            supported: false,
            error: "当前系统暂不支持主机防火墙".to_string(),
            ..Default::default()
        }
    }
    fn apply(&self, _intent: &FirewallIntent, _holes: &[FirewallHole]) -> Result<(), String> {
        Err(ERR_UNSUPPORTED.to_string())
    }
    fn adopt(&self, _keys: &[String]) -> Result<(), String> {
        Err(ERR_UNSUPPORTED.to_string())
    }
    fn dump(&self) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
    fn dump_host(&self) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
    fn restore(&self, _raw: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn reset_owned(&self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub fn watch_ready() -> bool {
    super::linux::watch_ready()
}
#[cfg(target_os = "windows")]
pub fn watch_ready() -> bool {
    super::windows::watch_ready()
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn watch_ready() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn probe_owned_watch() -> (bool, bool) {
    super::linux::probe_owned_watch()
}
#[cfg(target_os = "windows")]
fn probe_owned_watch() -> (bool, bool) {
    super::windows::probe_owned_watch()
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn probe_owned_watch() -> (bool, bool) {
    (false, true)
}

#[cfg(target_os = "linux")]
fn capture_aux() -> (bool, bool) {
    super::linux::capture_aux()
}
#[cfg(target_os = "windows")]
fn capture_aux() -> (bool, bool) {
    super::windows::capture_aux()
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn capture_aux() -> (bool, bool) {
    (false, false)
}

#[cfg(target_os = "linux")]
fn restore_aux(v4: bool, v6: bool) {
    super::linux::restore_aux(v4, v6)
}
#[cfg(target_os = "windows")]
fn restore_aux(v4: bool, v6: bool) {
    super::windows::restore_aux(v4, v6)
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn restore_aux(_v4: bool, _v6: bool) {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedFirewall {
    #[serde(default)]
    pub intent: FirewallIntent,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_holes: Vec<FirewallHole>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ufw_incoming: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub windows_policy: String,
    #[serde(default)]
    pub applied_stacks: bool,
    #[serde(default)]
    pub applied_v4: bool,
    #[serde(default)]
    pub applied_v6: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub applied_backend: String,
}

pub fn snapshot() -> FirewallResultParams {
    let _guard = op_mu().lock().unwrap();
    if stacks_changed_since_persist() {
        if let Err(err) = restore_persisted_locked() {
            eprintln!("firewall restore after stack change: {err}");
        }
    }
    with_stacks(current_backend().snapshot())
}

pub fn install_nftables_op() -> FirewallResultParams {
    let _guard = op_mu().lock().unwrap();
    with_stacks(install_nftables())
}

pub fn apply(mut intent: FirewallIntent, holes: Vec<FirewallHole>) -> FirewallResultParams {
    let _guard = op_mu().lock().unwrap();
    apply_with_backend(current_backend().as_ref(), &mut intent, holes, watchdog_ok)
}

pub fn apply_with_backend<FW>(
    eng: &dyn Backend,
    intent: &mut FirewallIntent,
    mut holes: Vec<FirewallHole>,
    watchdog: FW,
) -> FirewallResultParams
where
    FW: FnOnce() -> bool,
{
    unify_paired_policy(intent);
    let mut result = with_stacks(eng.snapshot());
    result.kind = FIREWALL_KIND_APPLY.to_string();
    result.revision = intent.revision;
    if !result.supported || !result.privileged {
        result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
        if result.error.is_empty() {
            result.error = "当前环境无法应用防火墙规则".to_string();
        }
        return result;
    }
    if (intent.default_deny4 || intent.default_deny6) && default_deny_conflict(&result) {
        result.status = FIREWALL_STATUS_ERROR.to_string();
        result.error = "default deny conflicts with ufw or firewalld".to_string();
        result.default_deny_blocked = true;
        result.default_deny_block_reason = result.error.clone();
        return result;
    }
    if holes.is_empty() {
        holes = holes_from_intent(intent);
    }
    let holes = live_holes(intent, &holes);
    let prev = eng.dump().unwrap_or_default();
    let (ping4, ping6) = capture_aux();
    let need_ssh = !keep_port(&intent.ssh_port).is_empty();
    let ssh_snap = if need_ssh {
        snapshot_ssh_configs()
    } else {
        Vec::new()
    };
    if let Err(err) = eng.apply(intent, &holes) {
        rollback_apply(eng, &prev, ping4, ping6);
        result.status = FIREWALL_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    if need_ssh {
        if let Err(err) = sync_ssh_listen_port(&intent.ssh_port) {
            restore_ssh_configs(&ssh_snap);
            rollback_apply(eng, &prev, ping4, ping6);
            result.status = FIREWALL_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
    }
    if !watchdog() {
        if need_ssh {
            restore_ssh_configs(&ssh_snap);
        }
        rollback_apply(eng, &prev, ping4, ping6);
        result.status = FIREWALL_STATUS_ROLLED_BACK.to_string();
        result.error =
            "agent lost the control plane after apply; previous rules restored".to_string();
        return result;
    }
    let port = ssh_port_of(intent);
    if !port.is_empty() {
        intent.ssh_port = port;
    }
    if let Err(err) = persist_applied(intent, &holes, eng.name()) {
        if need_ssh {
            restore_ssh_configs(&ssh_snap);
        }
        rollback_apply(eng, &prev, ping4, ping6);
        result.status = FIREWALL_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    let _ = persist_boot_locked(eng, intent, &holes);
    let _ = restore_protection_locked();
    let mut live = with_stacks(eng.snapshot());
    live.kind = FIREWALL_KIND_APPLY.to_string();
    live.status = FIREWALL_STATUS_OK.to_string();
    live.revision = intent.revision;
    live.applied_rules = enabled_rules(intent);
    live.block_ping4 = intent.block_ping4;
    live.block_ping6 = intent.block_ping6;
    live.default_deny4 = intent.default_deny4;
    live.default_deny6 = intent.default_deny6;
    live.ssh_port = ssh_port_of(intent);
    live.keep_rules = keep_rules(intent);
    live
}

pub fn adopt(keys: Vec<String>) -> FirewallResultParams {
    let _guard = op_mu().lock().unwrap();
    adopt_with_backend(current_backend().as_ref(), &keys, watchdog_ok)
}

pub fn adopt_with_backend<FW>(
    eng: &dyn Backend,
    keys: &[String],
    watchdog: FW,
) -> FirewallResultParams
where
    FW: FnOnce() -> bool,
{
    let mut result = with_stacks(eng.snapshot());
    result.kind = FIREWALL_KIND_ADOPT.to_string();
    if !result.supported || !result.privileged {
        result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
        return result;
    }
    let prev = eng.dump_host().unwrap_or_default();
    if let Err(err) = eng.adopt(keys) {
        rollback_adopt(eng, &prev);
        result.status = FIREWALL_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    if !watchdog() {
        rollback_adopt(eng, &prev);
        result.status = FIREWALL_STATUS_ROLLED_BACK.to_string();
        result.error =
            "agent lost the control plane after adopt; previous rules restored".to_string();
        return result;
    }
    let mut live = with_stacks(eng.snapshot());
    live.kind = FIREWALL_KIND_ADOPT.to_string();
    live.status = FIREWALL_STATUS_OK.to_string();
    live
}

fn rollback_apply(eng: &dyn Backend, prev: &[u8], ping4: bool, ping6: bool) {
    if !prev.is_empty() {
        let _ = eng.restore(prev);
    }
    restore_aux(ping4, ping6);
    if load_persist().is_some() {
        let _ = restore_persisted_locked_with(eng);
        return;
    }
    let _ = eng.reset_owned();
    let _ = persist_boot_locked(eng, &FirewallIntent::default(), &[]);
}

fn rollback_adopt(eng: &dyn Backend, prev: &[u8]) {
    if !prev.is_empty() {
        let _ = eng.restore(prev);
    }
    let _ = restore_persisted_locked_with(eng);
}

pub fn restore_persisted() -> Result<(), String> {
    let _guard = op_mu().lock().unwrap();
    restore_persisted_locked()
}

pub fn restore_persisted_locked() -> Result<(), String> {
    let eng = current_backend();
    restore_persisted_locked_with(eng.as_ref())
}

fn restore_persisted_locked_with(eng: &dyn Backend) -> Result<(), String> {
    let Some(mut state) = load_persist() else {
        return restore_protection_locked();
    };
    unify_paired_policy(&mut state.intent);
    set_last_windows_policy(state.windows_policy.clone());
    if !watch_ready() {
        return Ok(());
    }
    if eng.name() == FIREWALL_BACKEND_NONE {
        return Ok(());
    }
    let port = ssh_port_of(&state.intent);
    if !port.is_empty() {
        state.intent.ssh_port = port;
    }
    let merged = merge_holes(&[&state.listen_holes, &holes_from_intent(&state.intent)]);
    let holes = live_holes(&state.intent, &merged);
    eng.apply(&state.intent, &holes)?;
    let _ = persist_applied(&state.intent, &holes, eng.name());
    persist_boot_locked(eng, &state.intent, &holes)?;
    restore_protection_locked()
}

pub fn default_deny_conflict(snapshot: &FirewallResultParams) -> bool {
    if snapshot.backend == FIREWALL_BACKEND_UFW || snapshot.backend == FIREWALL_BACKEND_FIREWALLD {
        return false;
    }
    snapshot
        .outer_managers
        .iter()
        .any(|name| name == FIREWALL_BACKEND_UFW || name == FIREWALL_BACKEND_FIREWALLD)
}

pub fn with_stacks(mut result: FirewallResultParams) -> FirewallResultParams {
    let (v4, v6) = stack_present();
    result.has_stacks = true;
    result.stack_v4 = v4;
    result.stack_v6 = v6;
    result
}

pub fn usable_firewall_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() && !is_v4_link_local_multicast(v4)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unicast_link_local()
                && !is_v6_link_local_multicast(v6)
                && !v6.is_unspecified()
        }
    }
}

fn is_v4_link_local_multicast(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 224 && o[1] == 0 && o[2] == 0
}

fn is_v6_link_local_multicast(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xff0f) == 0xff02
}

pub fn stacks_from_ips(ips: &[IpAddr]) -> (bool, bool) {
    let (mut v4, mut v6) = (false, false);
    for &ip in ips {
        if !usable_firewall_ip(ip) {
            continue;
        }
        match ip {
            IpAddr::V4(_) => v4 = true,
            IpAddr::V6(addr6) if addr6.to_ipv4_mapped().is_some() => v4 = true,
            IpAddr::V6(_) => v6 = true,
        }
    }
    (v4, v6)
}

#[cfg(unix)]
fn collect_interface_ips() -> Result<Vec<IpAddr>, String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    unsafe {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 {
            return Err("getifaddrs failed".to_string());
        }
        let mut out = Vec::new();
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                let fam = (*ifa.ifa_addr).sa_family as i32;
                if fam == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                } else if fam == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(addrs);
        Ok(out)
    }
}

#[cfg(windows)]
fn collect_interface_ips() -> Result<Vec<IpAddr>, String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0u8; size as usize];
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
            return Err(format!("GetAdaptersAddresses rc={rc}"));
        }
        let mut out = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let addr = (*unicast).Address.lpSockaddr;
                if !addr.is_null() {
                    if (*addr).sa_family == AF_INET {
                        let sin = &*(addr as *const SOCKADDR_IN);
                        out.push(IpAddr::V4(Ipv4Addr::from(
                            sin.sin_addr.S_un.S_addr.to_ne_bytes(),
                        )));
                    } else if (*addr).sa_family == AF_INET6 {
                        let sin6 = &*(addr as *const SOCKADDR_IN6);
                        out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)));
                    }
                }
                unicast = (*unicast).Next;
            }
            cur = adapter.Next;
        }
        Ok(out)
    }
}

#[cfg(not(any(unix, windows)))]
fn collect_interface_ips() -> Result<Vec<IpAddr>, String> {
    Err("unsupported".to_string())
}

pub fn stack_present() -> (bool, bool) {
    match collect_interface_ips() {
        Ok(ips) => stacks_from_ips(&ips),
        Err(_) => last_known_stacks().unwrap_or((false, false)),
    }
}

fn last_known_stacks() -> Option<(bool, bool)> {
    let state = load_persist()?;
    if !state.applied_stacks {
        return None;
    }
    Some((state.applied_v4, state.applied_v6))
}

pub fn stack_allowed(stack: &str) -> bool {
    let (v4, v6) = stack_present();
    if stack == FIREWALL_STACK_V6 {
        v6
    } else {
        v4
    }
}

pub fn enabled_rules(intent: &FirewallIntent) -> Vec<FirewallRule> {
    let mut rules = intent.rules.clone();
    rules.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.id.cmp(&b.id))
    });
    rules
        .into_iter()
        .filter(|r| r.enabled && rule_safe(r))
        .collect()
}

pub fn holes_from_intent(_intent: &FirewallIntent) -> Vec<FirewallHole> {
    Vec::new()
}

pub fn allow_covers_hole(intent: &FirewallIntent, hole: &FirewallHole) -> bool {
    for rule in enabled_rules(intent) {
        if rule.action.trim().eq_ignore_ascii_case(FIREWALL_ACTION_DENY) {
            continue;
        }
        if !rule.source.trim().is_empty() {
            continue;
        }
        if !hole.stack.is_empty() && !rule_applies_to_stack(&rule, &hole.stack) {
            continue;
        }
        if !rule.protocol.eq_ignore_ascii_case(&hole.protocol) {
            continue;
        }
        if !all_ports(&rule.port) && rule.port != hole.port {
            continue;
        }
        return true;
    }
    false
}

pub fn live_holes(intent: &FirewallIntent, holes: &[FirewallHole]) -> Vec<FirewallHole> {
    holes
        .iter()
        .filter(|h| hole_safe(h) && !allow_covers_hole(intent, h))
        .cloned()
        .collect()
}

pub fn merge_holes(groups: &[&[FirewallHole]]) -> Vec<FirewallHole> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for group in groups {
        for hole in *group {
            if !hole_safe(hole) {
                continue;
            }
            let key = format!("{}|{}|{}", hole.stack, hole.protocol, hole.port);
            if seen.insert(key) {
                out.push(hole.clone());
            }
        }
    }
    out
}

pub fn intent_idle(intent: &FirewallIntent) -> bool {
    if intent.block_ping4 || intent.block_ping6 || intent.default_deny4 || intent.default_deny6 {
        return false;
    }
    !intent.rules.iter().any(|r| r.enabled)
}

pub fn stacks_changed_since_persist() -> bool {
    let Some(state) = load_persist() else {
        return false;
    };
    let (v4, v6) = stack_present();
    if !state.applied_stacks {
        return true;
    }
    v4 != state.applied_v4 || v6 != state.applied_v6
}

pub fn persist_applied(
    intent: &FirewallIntent,
    holes: &[FirewallHole],
    backend: &str,
) -> Result<(), String> {
    let mut intent = intent.clone();
    unify_paired_policy(&mut intent);
    let (v4, v6) = stack_present();
    let mut state = PersistedFirewall {
        intent,
        listen_holes: holes.to_vec(),
        ufw_incoming: String::new(),
        windows_policy: get_last_windows_policy(),
        applied_stacks: true,
        applied_v4: v4,
        applied_v6: v6,
        applied_backend: backend.to_string(),
    };
    if let Some(prev) = load_persist() {
        if state.windows_policy.is_empty() {
            state.windows_policy = prev.windows_policy;
        }
        if (state.applied_backend.is_empty() || state.applied_backend == FIREWALL_BACKEND_NONE)
            && !prev.applied_backend.is_empty()
        {
            state.applied_backend = prev.applied_backend;
        }
    }
    let raw = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
    let path = state_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_persist() -> Option<PersistedFirewall> {
    let raw = fs::read(state_path()).ok()?;
    let probe: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&raw).ok()?;
    if probe.contains_key("intent") {
        return serde_json::from_slice::<PersistedFirewall>(&raw).ok();
    }
    let intent: FirewallIntent = serde_json::from_slice(&raw).ok()?;
    Some(PersistedFirewall {
        intent,
        ..Default::default()
    })
}

pub fn state_path() -> PathBuf {
    let dir = std::env::var("AGENT_DATA_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let base = if let Some(d) = dir {
        PathBuf::from(d)
    } else if let Some(cfg) = user_config_dir() {
        cfg.join("lite-plus-agent")
    } else {
        std::env::temp_dir()
    };
    base.join(STATE_FILE_NAME)
}

fn user_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var("APPDATA")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|h| std::path::Path::new(&h).join("Library/Application Support"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Some(PathBuf::from(xdg.trim()));
            }
        }
        std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|h| std::path::Path::new(&h).join(".config"))
    }
}

pub fn match_port(value: &str) -> (&str, &str) {
    match value.split_once('-') {
        Some((from, to)) => (from, to),
        None => (value, value),
    }
}

pub async fn watch_owned() {
    let mut stack_tick = tokio::time::interval(STACK_WATCH_EVERY);
    let mut owned_tick = tokio::time::interval(OWNED_WATCH_EVERY);
    stack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    owned_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    stack_tick.tick().await;
    owned_tick.tick().await;
    loop {
        tokio::select! {
            _ = stack_tick.tick() => {
                if let Ok(Err(err)) = tokio::task::spawn_blocking(ensure_stacks).await {
                    eprintln!("firewall restore after stack change: {err}");
                }
            }
            _ = owned_tick.tick() => {
                if let Ok(Err(err)) = tokio::task::spawn_blocking(ensure_owned).await {
                    eprintln!("firewall restore after host flush: {err}");
                }
            }
        }
    }
}

pub fn ensure_stacks() -> Result<(), String> {
    let _guard = op_mu().lock().unwrap();
    let state = load_persist();
    let static_idle = state.as_ref().map(|s| intent_idle(&s.intent)).unwrap_or(true);
    if static_idle || !stacks_changed_since_persist() {
        return restore_protection_if_needed();
    }
    eprintln!("firewall host stacks changed; restoring plus rules onto the new stack");
    restore_persisted_locked()?;
    restore_protection_locked()
}

pub fn ensure_owned() -> Result<(), String> {
    let _guard = op_mu().lock().unwrap();
    let state = load_persist();
    let static_idle = state.as_ref().map(|s| intent_idle(&s.intent)).unwrap_or(true);
    if !static_idle && watch_ready() {
        let (stale, live) = probe_owned_watch();
        if stale {
            eprintln!("firewall plus table is on the wrong hook; moving allow ports onto the host INPUT");
            restore_persisted_locked()?;
        } else if !live {
            eprintln!("firewall owned rules missing; restoring all plus allow ports");
            restore_persisted_locked()?;
        }
    }
    restore_protection_if_needed()
}
