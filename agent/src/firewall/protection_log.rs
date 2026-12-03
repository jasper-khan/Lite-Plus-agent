use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};

use crate::protection::{
    is_journal_path, is_skip, open_at_end, parse_line, path_matches, Counter, Cursor,
    JournalSession, ReadStats, Session,
};
use crate::protocol::v2::{
    format_protection_ban_expiry, format_rfc3339_nano, is_protection_journal_path,
    normalize_protection_ip, normalize_protection_ban_sec, ProtectionBanReason, ProtectionConfig,
    ProtectionLogSource, ProtectionPolicy, ProtectionReportParams, ProtectionSourceStats,
    FIREWALL_PROTO_TCP, PROTECTION_BAN_ACTIVE, PROTECTION_DEPLOY_PROXY, PROTECTION_KIND_BAN,
    PROTECTION_KIND_REPORT, PROTECTION_LOG_NGINX_COMBINED, PROTECTION_LOG_SSHD,
    PROTECTION_MODE_ENFORCE, PROTECTION_REASON_PATH_SCAN, PROTECTION_REASON_REQUEST_RATE,
    PROTECTION_REASON_SSH_AUTH,
};

use super::engine::op_mu;
use super::protection::{
    find_protection_policy, ip_in_whitelist, is_whitelisted, load_protection, parse_protection_time,
    protection_reset_retention, save_protection, upsert_ban_locked, PersistedProtection,
    PROTECTION_QUEUE_LIMIT,
};
use super::protection_linux::sample_protection_counters;

struct LogRuntimeState {
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
    running: bool,
    report_queue: Vec<ProtectionReportParams>,
    log_stats: HashMap<String, ProtectionSourceStats>,
    live_resets: HashMap<String, DateTime<Utc>>,
    live_reset_policies: Vec<ProtectionPolicy>,
    last_stats_at: Option<DateTime<Utc>>,
    last_nflog_at: Option<DateTime<Utc>>,
    reported_events: HashSet<String>,
}

impl Default for LogRuntimeState {
    fn default() -> Self {
        Self {
            stop: None,
            handle: None,
            running: false,
            report_queue: Vec::new(),
            log_stats: HashMap::new(),
            live_resets: HashMap::new(),
            live_reset_policies: Vec::new(),
            last_stats_at: None,
            last_nflog_at: None,
            reported_events: HashSet::new(),
        }
    }
}

static LOG_STATE: OnceLock<Mutex<LogRuntimeState>> = OnceLock::new();
static RATE_COUNTER: OnceLock<Counter> = OnceLock::new();
static PATH_COUNTER: OnceLock<Counter> = OnceLock::new();

fn log_mu() -> &'static Mutex<LogRuntimeState> {
    LOG_STATE.get_or_init(|| Mutex::new(LogRuntimeState::default()))
}

fn rate_counter() -> &'static Counter {
    RATE_COUNTER.get_or_init(|| Counter::new(50_000))
}

fn path_counter() -> &'static Counter {
    PATH_COUNTER.get_or_init(|| Counter::new(50_000))
}

pub fn report_queue_clone() -> Vec<ProtectionReportParams> {
    log_mu().lock().unwrap().report_queue.clone()
}

pub fn report_queue_ack(n: usize) {
    let mut st = log_mu().lock().unwrap();
    let take = n.min(st.report_queue.len());
    st.report_queue.drain(..take);
}

pub fn report_queue_restore_if_empty(pending: &[ProtectionReportParams]) {
    let mut st = log_mu().lock().unwrap();
    if st.report_queue.is_empty() && !pending.is_empty() {
        st.report_queue = pending.to_vec();
    }
}

pub fn start_protection_log_locked(state: &PersistedProtection, restart: bool) {
    let (prev_handle, cfg, cursors, stop_flag) = {
        let mut st = log_mu().lock().unwrap();
        if st.running && !restart {
            return;
        }
        let prev_handle = st.handle.take();
        if st.running {
            if let Some(ref flag) = st.stop {
                flag.store(true, Ordering::SeqCst);
            }
            st.running = false;
        }
        st.live_reset_policies = state.config.policies.clone();
        if !state.config.enabled
            || (state.config.sources.is_empty()
                && !protection_has_network_policies(&state.config))
        {
            reconcile_log_stats_locked(&mut st, &[]);
            let pols = st.live_reset_policies.clone();
            prune_live_resets_locked(&mut st, &pols, Utc::now());
            st.handle = prev_handle;
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        st.stop = Some(Arc::clone(&stop));
        st.running = true;
        let cfg = state.config.clone();
        let cursors = state.cursors.clone();
        reconcile_log_stats_locked(&mut st, &cfg.sources);
        remember_resets_locked(&mut st, &cfg.counter_reset_at);
        let pols = st.live_reset_policies.clone();
        prune_live_resets_locked(&mut st, &pols, Utc::now());
        (prev_handle, cfg, cursors, stop)
    };

    let handle = thread::spawn(move || {
        if let Some(prev) = prev_handle {
            let _ = prev.join();
        }
        run_protection_log(cfg, cursors, stop_flag);
    });
    let mut st = log_mu().lock().unwrap();
    st.handle = Some(handle);
}

pub fn remember_resets(raw: &HashMap<String, String>) {
    let mut st = log_mu().lock().unwrap();
    remember_resets_locked(&mut st, raw);
    let pols = st.live_reset_policies.clone();
    prune_live_resets_locked(&mut st, &pols, Utc::now());
}

pub fn reconcile_live_resets(
    raw: &HashMap<String, String>,
    policies: &[ProtectionPolicy],
    now: DateTime<Utc>,
) {
    let mut st = log_mu().lock().unwrap();
    st.live_reset_policies = policies.to_vec();
    st.live_resets.clear();
    remember_resets_locked(&mut st, raw);
    prune_live_resets_locked(&mut st, policies, now);
}

pub fn prune_live_resets(policies: &[ProtectionPolicy], now: DateTime<Utc>) {
    let mut st = log_mu().lock().unwrap();
    st.live_reset_policies = policies.to_vec();
    prune_live_resets_locked(&mut st, policies, now);
}

fn prune_live_resets_locked(
    st: &mut LogRuntimeState,
    policies: &[ProtectionPolicy],
    now: DateTime<Utc>,
) {
    let retention = protection_reset_retention(policies);
    st.live_resets.retain(|_, ts| now - *ts <= retention);
}

pub fn reconcile_log_stats(sources: &[ProtectionLogSource]) {
    let mut st = log_mu().lock().unwrap();
    reconcile_log_stats_locked(&mut st, sources);
}

fn reconcile_log_stats_locked(st: &mut LogRuntimeState, sources: &[ProtectionLogSource]) {
    let keep: HashSet<&str> = sources
        .iter()
        .map(|s| s.id.as_str())
        .filter(|id| !id.is_empty())
        .collect();
    st.log_stats.retain(|id, val| {
        if id.is_empty() {
            return !(sources.is_empty() && val.queue_dropped == 0);
        }
        keep.contains(id.as_str())
    });
}

fn remember_resets_locked(st: &mut LogRuntimeState, raw: &HashMap<String, String>) {
    for (ip, value) in raw {
        if let Some(ts) = parse_protection_time(value) {
            st.live_resets.insert(ip.clone(), ts);
        }
    }
}

pub fn reset_time_for(ip: &str) -> Option<DateTime<Utc>> {
    log_mu().lock().unwrap().live_resets.get(ip).copied()
}

pub fn reset_protection_counters(ip: &str) {
    let prefix = format!("{ip}|");
    rate_counter().reset_prefix(&prefix);
    path_counter().reset_prefix(&prefix);
}

pub fn live_protection_sources(sources: &[ProtectionLogSource]) -> Vec<ProtectionLogSource> {
    let mut keep: Option<usize> = None;
    for (i, src) in sources.iter().enumerate() {
        if src.format.trim() != PROTECTION_LOG_SSHD {
            continue;
        }
        if is_protection_journal_path(&src.path) {
            keep = Some(i);
            break;
        }
        if keep.is_none() {
            keep = Some(i);
        }
    }
    let Some(keep_idx) = keep else {
        return sources.to_vec();
    };
    let mut out = Vec::with_capacity(sources.len());
    let mut skipped = 0usize;
    for (i, src) in sources.iter().enumerate() {
        if src.format.trim() == PROTECTION_LOG_SSHD && i != keep_idx {
            skipped += 1;
            continue;
        }
        out.push(src.clone());
    }
    if skipped > 0 {
        eprintln!("protection: ignoring {skipped} extra sshd log source(s); only one SSH log is used");
    }
    out
}

enum ProtectionLogReader {
    File(Session),
    Journal(JournalSession),
}

impl ProtectionLogReader {
    fn new(path: &str, cur: Cursor) -> Self {
        if is_journal_path(path) {
            Self::Journal(JournalSession::new())
        } else {
            Self::File(Session::new(path, cur))
        }
    }

    fn read(&mut self) -> (Vec<String>, Cursor, ReadStats, Option<String>) {
        match self {
            Self::File(s) => {
                let (lines, cur, stats, err) = s.read();
                (lines, cur, stats, err.map(|e| e.to_string()))
            }
            Self::Journal(j) => j.read(),
        }
    }

    fn close(&mut self) {
        match self {
            Self::File(s) => s.close(),
            Self::Journal(j) => j.close(),
        }
    }
}

fn run_protection_log(
    mut cfg: ProtectionConfig,
    mut cursors: HashMap<String, Cursor>,
    stop: Arc<AtomicBool>,
) {
    cfg.sources = live_protection_sources(&cfg.sources);
    reconcile_log_stats(&cfg.sources);

    let mut by_path: HashMap<String, Vec<ProtectionLogSource>> = HashMap::new();
    for src in &cfg.sources {
        if is_journal_path(&src.path) || Path::new(&src.path).is_absolute() {
            by_path.entry(src.path.clone()).or_default().push(src.clone());
        }
    }
    for path in by_path.keys() {
        if is_journal_path(path) {
            continue;
        }
        if !cursors.contains_key(path) {
            if let Ok(cur) = open_at_end(path) {
                cursors.insert(path.clone(), cur);
            }
        }
    }

    let mut sessions: HashMap<String, ProtectionLogReader> = by_path
        .keys()
        .map(|path| {
            let cur = cursors.get(path).cloned().unwrap_or_default();
            (path.clone(), ProtectionLogReader::new(path, cur))
        })
        .collect();

    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_secs(1));
        if stop.load(Ordering::Acquire) {
            break;
        }
        let now = Utc::now();
        prune_live_resets(&cfg.policies, now);
        for (path, sources) in &by_path {
            let session = sessions.entry(path.clone()).or_insert_with(|| {
                let cur = cursors.get(path).cloned().unwrap_or_default();
                ProtectionLogReader::new(path, cur)
            });
            let (lines, next, stats, err) = session.read();
            if err.is_some() {
                for src in sources {
                    bump_log_stats(src, now, 0, 0, 1, 0);
                }
                maybe_report_source_stats(cfg.revision, now);
                continue;
            }
            for src in sources {
                bump_log_stats(src, now, 0, stats.skipped as u64, stats.errors as u64, 0);
            }
            maybe_report_source_stats(cfg.revision, now);
            if !is_journal_path(path) {
                cursors.insert(path.clone(), next.clone());
                persist_log_cursor(path, &next);
            }
            for line in lines {
                let mut applied = HashSet::new();
                for src in sources {
                    handle_log_line(&cfg, src, &line, now, &mut applied);
                }
            }
        }
        maybe_report_network_observe(cfg.revision, now);
    }

    for session in sessions.values_mut() {
        session.close();
    }
}

pub fn protection_has_network_policies(cfg: &ProtectionConfig) -> bool {
    cfg.policies.iter().any(|p| {
        p.enabled
            && p.protocol.trim().eq_ignore_ascii_case("tcp")
            && !matches!(p.port.trim(), "" | "*")
            && (p.syn_rate > 0 || p.conn_limit > 0)
    })
}

fn persist_log_cursor(path: &str, cur: &Cursor) {
    let _guard = op_mu().lock().unwrap();
    let mut state = load_protection();
    if state.cursors.get(path) == Some(cur) {
        return;
    }
    state.cursors.insert(path.to_string(), cur.clone());
    let _ = save_protection(&mut state);
}

pub fn handle_log_line(
    cfg: &ProtectionConfig,
    src: &ProtectionLogSource,
    line: &str,
    now: DateTime<Utc>,
    applied: &mut HashSet<String>,
) {
    let rec = match parse_line(&src.format, line) {
        Ok(r) => r,
        Err(err) => {
            if is_skip(&err) {
                bump_log_stats(src, now, 0, 1, 0, 0);
            } else {
                bump_log_stats(src, now, 0, 0, 1, 0);
            }
            return;
        }
    };
    if rec.time > now + chrono::Duration::minutes(5) {
        bump_log_stats(src, now, 0, 1, 0, 0);
        return;
    }
    let window = max_policy_window(&cfg.policies);
    if window > chrono::Duration::zero() && now - rec.time > window {
        bump_log_stats(src, now, 0, 1, 0, 0);
        return;
    }
    let ip = rec.ip.clone();
    if src.deploy_mode == PROTECTION_DEPLOY_PROXY && rec.peer_addr.is_empty() {
        bump_log_stats(src, now, 0, 1, 0, 0);
        return;
    }
    if !src.host_filter.is_empty() && !host_allowed(&rec.host, &src.host_filter) {
        bump_log_stats(src, now, 0, 1, 0, 0);
        return;
    }
    let lag = if rec.time < now {
        (now - rec.time).num_milliseconds()
    } else {
        0
    };
    bump_log_stats(src, now, 1, 0, 0, lag);
    if let Some(reset_at) = reset_time_for(&ip) {
        if rec.time <= reset_at {
            return;
        }
    }
    for policy in &cfg.policies {
        if !policy.enabled || applied.contains(&policy.id) {
            continue;
        }
        if !policy.source_id.is_empty() && policy.source_id != src.id {
            continue;
        }
        if !source_binds(src, policy, &rec) {
            continue;
        }
        applied.insert(policy.id.clone());
        apply_log_policy(cfg, policy, src, &rec, &ip, now);
    }
}

fn bump_log_stats(
    src: &ProtectionLogSource,
    now: DateTime<Utc>,
    parsed: u64,
    dropped: u64,
    errors: u64,
    lag_ms: i64,
) {
    let mut st = log_mu().lock().unwrap();
    let entry = st.log_stats.entry(src.id.clone()).or_default();
    entry.id = src.id.clone();
    entry.path = src.path.clone();
    entry.last_read_at = format_rfc3339_nano(now);
    entry.parsed += parsed;
    entry.dropped += dropped;
    entry.errors += errors;
    entry.lag_ms = lag_ms;
}

pub fn source_binds(
    src: &ProtectionLogSource,
    policy: &ProtectionPolicy,
    rec: &crate::protection::Record,
) -> bool {
    let proto_raw = policy.protocol.trim().to_ascii_lowercase();
    let proto = if proto_raw.is_empty() {
        FIREWALL_PROTO_TCP
    } else {
        proto_raw.as_str()
    };
    let bind_proto = src.bind_protocol.trim().to_ascii_lowercase();
    if rec.transport.is_empty() && bind_proto.is_empty() {
        return false;
    }
    let transport = if rec.transport.is_empty() {
        bind_proto.as_str()
    } else {
        rec.transport.as_str()
    };
    if !transport.is_empty() && transport != proto {
        return false;
    }
    if !bind_proto.is_empty() && !transport.is_empty() && bind_proto != transport {
        return false;
    }
    let port = policy.port.trim();
    let bind_port = src.bind_port.trim();
    if rec.server_port == 0 && bind_port.is_empty() {
        return false;
    }
    if !port.is_empty() && port != "*" {
        if rec.server_port > 0 && rec.server_port.to_string() != port {
            return false;
        }
        if rec.server_port == 0 && !bind_port.is_empty() && bind_port != port {
            return false;
        }
    }
    if src.format == PROTECTION_LOG_NGINX_COMBINED && src.bind_port.contains(',') {
        return false;
    }
    let bind = policy.bind_addr.trim();
    if !bind.is_empty() {
        let dest = if rec.dest_addr.is_empty() {
            src.bind_addr.as_str()
        } else {
            rec.dest_addr.as_str()
        };
        let (Some(dest_ip), Some(bind_ip)) =
            (normalize_protection_ip(dest), normalize_protection_ip(bind))
        else {
            return false;
        };
        if dest_ip != bind_ip {
            return false;
        }
    }
    true
}

fn host_allowed(host: &str, filter: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    filter
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .any(|item| !item.is_empty() && item == host)
}

pub fn max_policy_window(policies: &[ProtectionPolicy]) -> chrono::Duration {
    let mut max_sec = 0i32;
    for p in policies {
        max_sec = max_sec.max(p.request_window_sec).max(p.path_window_sec);
    }
    if max_sec <= 0 {
        chrono::Duration::minutes(2)
    } else {
        chrono::Duration::seconds(max_sec as i64)
    }
}

fn datetime_to_system_time(dt: DateTime<Utc>) -> SystemTime {
    let secs = dt.timestamp().max(0) as u64;
    let nanos = dt.timestamp_subsec_nanos();
    UNIX_EPOCH + Duration::new(secs, nanos)
}

fn apply_log_policy(
    cfg: &ProtectionConfig,
    policy: &ProtectionPolicy,
    src: &ProtectionLogSource,
    rec: &crate::protection::Record,
    ip: &str,
    now: DateTime<Utc>,
) {
    if ip_in_whitelist(&cfg.whitelist, ip) {
        return;
    }
    if src.deploy_mode == PROTECTION_DEPLOY_PROXY && policy.mode == PROTECTION_MODE_ENFORCE {
        return;
    }
    if policy.request_threshold > 0 && policy.request_window_sec > 0 {
        let win_chrono = chrono::Duration::seconds(policy.request_window_sec as i64);
        if now - rec.time <= win_chrono {
            let key = format!("{ip}|{}|rate", policy.id);
            let n = rate_counter().add(
                &key,
                datetime_to_system_time(rec.time),
                Duration::from_secs(policy.request_window_sec as u64),
            );
            if n >= policy.request_threshold as usize {
                let reason = if src.format == PROTECTION_LOG_SSHD {
                    PROTECTION_REASON_SSH_AUTH
                } else {
                    PROTECTION_REASON_REQUEST_RATE
                };
                maybe_ban_from_log(cfg, policy, ip, reason, rec.time, now);
            }
        }
    }
    if src.format == PROTECTION_LOG_SSHD {
        return;
    }
    if !policy.paths.is_empty() && policy.path_threshold > 0 && policy.path_window_sec > 0 {
        if !policy.path_status.is_empty() && !policy.path_status.contains(&rec.status) {
            return;
        }
        if !path_matches(&rec.path, &policy.paths) {
            return;
        }
        let win_chrono = chrono::Duration::seconds(policy.path_window_sec as i64);
        if now - rec.time <= win_chrono {
            let key = format!("{ip}|{}|path", policy.id);
            let n = path_counter().add(
                &key,
                datetime_to_system_time(rec.time),
                Duration::from_secs(policy.path_window_sec as u64),
            );
            if n >= policy.path_threshold as usize {
                maybe_ban_from_log(cfg, policy, ip, PROTECTION_REASON_PATH_SCAN, rec.time, now);
            }
        }
    }
}

pub fn protection_event_id(
    reason_type: &str,
    policy_id: &str,
    ip: &str,
    log_time: DateTime<Utc>,
    reset_at: Option<DateTime<Utc>>,
    mut window_sec: i32,
) -> String {
    if window_sec <= 0 {
        window_sec = 60;
    }
    let w = window_sec as i64;
    let bucket = (log_time.timestamp() / w) * w;
    let gen = reset_at.map(|t| t.timestamp()).unwrap_or(0);
    format!("{reason_type}|{policy_id}|{ip}|{bucket}|{gen}")
}

fn maybe_ban_from_log(
    cfg: &ProtectionConfig,
    policy: &ProtectionPolicy,
    ip: &str,
    reason_type: &str,
    log_time: DateTime<Utc>,
    now: DateTime<Utc>,
) {
    let mut window = policy.request_window_sec;
    if reason_type == PROTECTION_REASON_PATH_SCAN {
        window = policy.path_window_sec;
    }
    let guard = op_mu().lock().unwrap();
    let mut state = load_protection();
    let event_id = protection_event_id(
        reason_type,
        &policy.id,
        ip,
        log_time,
        reset_time_for(ip),
        window,
    );
    if protection_event_reported(&event_id) {
        return;
    }
    if cfg.revision > 0 && state.config.revision != cfg.revision {
        return;
    }
    if !state.config.enabled {
        return;
    }
    let Some(current) = find_protection_policy(&state.config, &policy.id).cloned() else {
        return;
    };
    if !current.enabled {
        return;
    }
    let reason = ProtectionBanReason {
        ban_id: event_id.clone(),
        event_id: event_id.clone(),
        ip: ip.to_string(),
        source_node: String::new(),
        policy_id: policy.id.clone(),
        reason_type: reason_type.to_string(),
        created_at: format_rfc3339_nano(log_time),
        expires_at: format_protection_ban_expiry(
            Some(now),
            normalize_protection_ban_sec(current.ban_duration_sec),
        ),
        group_id: current.group_id.clone(),
        status: PROTECTION_BAN_ACTIVE.to_string(),
        observed_revision: 0,
    };
    if current.mode != PROTECTION_MODE_ENFORCE {
        let rev = state.config.revision;
        drop(guard);
        if enqueue_protection_report(ProtectionReportParams {
            kind: PROTECTION_KIND_REPORT.to_string(),
            hits: vec![reason],
            source_stats: protection_source_stats(),
            config_rev: rev,
            ..Default::default()
        }) {
            remember_protection_event(&event_id);
        }
        return;
    }
    if !state.runtime_enabled {
        return;
    }
    match upsert_ban_locked(&mut state, reason.clone()) {
        Err(err) => {
            remember_protection_event(&event_id);
            let rev = state.config.revision;
            drop(guard);
            eprintln!("protection local ban: {err}");
            let _ = enqueue_protection_report(ProtectionReportParams {
                kind: PROTECTION_KIND_BAN.to_string(),
                error: err,
                hits: vec![reason],
                config_rev: rev,
                ..Default::default()
            });
        }
        Ok(applied) => {
            if is_whitelisted(&state, ip) || applied.is_empty() {
                return;
            }
            let queued = enqueue_protection_report(ProtectionReportParams {
                kind: PROTECTION_KIND_REPORT.to_string(),
                hits: vec![reason],
                executions: applied,
                source_stats: protection_source_stats(),
                config_rev: state.config.revision,
                group_applied: state.group_applied.clone(),
                ..Default::default()
            });
            if queued {
                remember_protection_event(&event_id);
            }
            let _ = save_protection(&mut state);
        }
    }
}

fn protection_event_reported(event_id: &str) -> bool {
    log_mu().lock().unwrap().reported_events.contains(event_id)
}

fn remember_protection_event(event_id: &str) {
    if event_id.is_empty() {
        return;
    }
    let mut st = log_mu().lock().unwrap();
    if st.reported_events.len() >= 8192 {
        st.reported_events.clear();
    }
    st.reported_events.insert(event_id.to_string());
}

pub fn enqueue_protection_report(report: ProtectionReportParams) -> bool {
    let mut st = log_mu().lock().unwrap();
    if st.report_queue.len() >= PROTECTION_QUEUE_LIMIT {
        let entry = st.log_stats.entry(String::new()).or_default();
        entry.queue_dropped += 1;
        return false;
    }
    st.report_queue.push(report);
    true
}

fn maybe_report_source_stats(rev: u64, now: DateTime<Utc>) {
    {
        let mut st = log_mu().lock().unwrap();
        if let Some(last) = st.last_stats_at {
            if now - last < chrono::Duration::seconds(15) {
                return;
            }
        }
        st.last_stats_at = Some(now);
    }
    let _ = enqueue_protection_report(ProtectionReportParams {
        kind: PROTECTION_KIND_REPORT.to_string(),
        source_stats: protection_source_stats(),
        config_rev: rev,
        ..Default::default()
    });
}

fn maybe_report_network_observe(rev: u64, now: DateTime<Utc>) {
    {
        let st = log_mu().lock().unwrap();
        if let Some(last) = st.last_nflog_at {
            if now - last < chrono::Duration::seconds(15) {
                return;
            }
        }
    }
    let samples = sample_protection_counters();
    if samples.is_empty() {
        return;
    }
    {
        let mut st = log_mu().lock().unwrap();
        st.last_nflog_at = Some(now);
    }
    let _ = enqueue_protection_report(ProtectionReportParams {
        kind: PROTECTION_KIND_REPORT.to_string(),
        nflog: samples,
        config_rev: rev,
        ..Default::default()
    });
}

pub fn protection_source_stats() -> Vec<ProtectionSourceStats> {
    log_mu()
        .lock()
        .unwrap()
        .log_stats
        .values()
        .cloned()
        .collect()
}
