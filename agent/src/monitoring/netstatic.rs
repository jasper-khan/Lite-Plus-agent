use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::monitoring::unit::net;
use crate::remotecontrol::file::write_file_atomic;
use crate::utils;

pub const DEFAULT_DATA_PRESERVE_DAY: f64 = 31.0;
pub const DEFAULT_DETECT_INTERVAL: f64 = 2.0;
pub const DEFAULT_SAVE_INTERVAL: f64 = 60.0 * 10.0;
pub const DEFAULT_SAVE_FILE_PATH: &str = "./net_static.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NetStatic {
    #[serde(default, deserialize_with = "deserialize_interfaces_null_safe")]
    pub interfaces: HashMap<String, Vec<TrafficData>>,
    #[serde(default)]
    pub config: NetStaticConfig,
}

fn deserialize_interfaces_null_safe<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, Vec<TrafficData>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt =
        <Option<HashMap<String, Option<Vec<TrafficData>>>> as Deserialize>::deserialize(deserializer)?;
    Ok(opt
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NetStaticConfig {
    #[serde(default)]
    pub data_preserve_day: f64,
    #[serde(default)]
    pub detect_interval: f64,
    #[serde(default)]
    pub save_interval: f64,
    #[serde(default)]
    pub nics: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficData {
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub tx: u64,
    #[serde(default)]
    pub rx: u64,
}

#[derive(Debug, Clone, Default)]
struct ResetClockState {
    day: i32,
    clock: String,
    timezone: String,
}

struct NetStaticState {
    running: bool,
    generation: u64,
    save_file_path: PathBuf,
    store: NetStatic,
    static_cache: HashMap<String, Vec<TrafficData>>,
    config: NetStaticConfig,
    last_counters: HashMap<String, (u64, u64)>,
}

impl Default for NetStaticState {
    fn default() -> Self {
        Self {
            running: false,
            generation: 0,
            save_file_path: PathBuf::from(DEFAULT_SAVE_FILE_PATH),
            store: NetStatic::default(),
            static_cache: HashMap::new(),
            config: config_or_default(NetStaticConfig::default()),
            last_counters: HashMap::new(),
        }
    }
}

struct SharedState {
    state: Mutex<NetStaticState>,
    wake: Condvar,
    reset_clock: Mutex<ResetClockState>,
}

static SHARED: OnceLock<SharedState> = OnceLock::new();

fn shared() -> &'static SharedState {
    SHARED.get_or_init(|| SharedState {
        state: Mutex::new(NetStaticState::default()),
        wake: Condvar::new(),
        reset_clock: Mutex::new(ResetClockState::default()),
    })
}

pub fn set_reset_clock(day: i32, clock: &str, timezone: &str) {
    let mut guard = shared().reset_clock.lock().unwrap();
    guard.day = day;
    guard.clock = clock.to_string();
    guard.timezone = timezone.to_string();
}

fn current_reset_clock() -> ResetClockState {
    shared().reset_clock.lock().unwrap().clone()
}

pub fn set_save_file_path_for_test(path: PathBuf) {
    let mut st = shared().state.lock().unwrap();
    st.save_file_path = path;
}

fn now_unix() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

fn config_or_default(mut c: NetStaticConfig) -> NetStaticConfig {
    if !c.data_preserve_day.is_finite() || c.data_preserve_day <= 0.0 {
        c.data_preserve_day = DEFAULT_DATA_PRESERVE_DAY;
    }
    if !c.detect_interval.is_finite() || c.detect_interval <= 0.0 {
        c.detect_interval = DEFAULT_DETECT_INTERVAL;
    }
    if !c.save_interval.is_finite() || c.save_interval <= 0.0 {
        c.save_interval = DEFAULT_SAVE_INTERVAL;
    }
    c
}

fn duration_from_secs_clamped(secs: f64, fallback_secs: f64) -> Duration {
    let v = if secs.is_finite() && secs > 0.0 {
        secs
    } else {
        fallback_secs
    };
    Duration::try_from_secs_f64(v.max(0.05))
        .unwrap_or_else(|_| Duration::from_secs_f64(fallback_secs))
}

fn is_nic_allowed(config: &NetStaticConfig, name: &str) -> bool {
    match &config.nics {
        None => true,
        Some(list) if list.is_empty() => true,
        Some(list) => list.iter().any(|n| n == name),
    }
}

fn ensure_init_locked(st: &mut NetStaticState) {
    st.config = config_or_default(st.config.clone());
}

fn load_from_file_locked(st: &mut NetStaticState) -> Result<(), String> {
    let path = st.save_file_path.clone();
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_init_locked(st);
            st.store.config = config_or_default(st.config.clone());
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };
    if data.is_empty() {
        ensure_init_locked(st);
        st.store.config = config_or_default(st.config.clone());
        return Ok(());
    }
    match serde_json::from_slice::<NetStatic>(&data) {
        Ok(ns) => {
            st.config = config_or_default(ns.config.clone());
            st.store = ns;
            ensure_init_locked(st);
            purge_expired_locked(st);
            Ok(())
        }
        Err(_) => {
            let mut bak = path.as_os_str().to_os_string();
            bak.push(".bak");
            let _ = fs::rename(&path, PathBuf::from(bak));
            st.store = NetStatic::default();
            ensure_init_locked(st);
            st.store.config = config_or_default(st.config.clone());
            Ok(())
        }
    }
}

fn save_to_file_locked(st: &mut NetStaticState) -> Result<(), String> {
    let path = st.save_file_path.clone();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new(".") {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    st.store.config = config_or_default(st.config.clone());
    let bytes = serde_json::to_vec(&st.store).map_err(|e| e.to_string())?;
    write_file_atomic(&path, &bytes, 0o644).map_err(|e| e.to_string())
}

fn purge_expired_locked(st: &mut NetStaticState) {
    let days = if st.config.data_preserve_day.is_finite() && st.config.data_preserve_day > 0.0 {
        st.config.data_preserve_day
    } else {
        DEFAULT_DATA_PRESERVE_DAY
    };
    let ttl_secs = (days * 24.0 * 3600.0).min(i64::MAX as f64) as u64;
    let cutoff = now_unix().saturating_sub(ttl_secs);
    st.store.interfaces.retain(|_, arr| {
        arr.retain(|td| td.timestamp >= cutoff);
        !arr.is_empty()
    });
}

fn sample_once_locked(st: &mut NetStaticState) {
    let Ok(ios) = net::io_counters() else {
        return;
    };
    let ts = now_unix();
    for io in ios {
        if !is_nic_allowed(&st.config, &io.name) {
            continue;
        }
        let cur_tx = io.bytes_sent;
        let cur_rx = io.bytes_recv;
        if let Some(&(prev_tx, prev_rx)) = st.last_counters.get(&io.name) {
            let dtx = cur_tx.saturating_sub(prev_tx);
            let drx = cur_rx.saturating_sub(prev_rx);
            if dtx > 0 || drx > 0 {
                st.static_cache
                    .entry(io.name.clone())
                    .or_default()
                    .push(TrafficData {
                        timestamp: ts,
                        tx: dtx,
                        rx: drx,
                    });
            }
        }
        st.last_counters.insert(io.name, (cur_tx, cur_rx));
    }
}

pub fn reset_boundary_unix(flush_ts: u64) -> u64 {
    let clock = current_reset_clock();
    if clock.day < 1 || clock.day > 31 || flush_ts == 0 {
        return 0;
    }
    let Some(dt) = Utc.timestamp_opt(flush_ts as i64, 0).single() else {
        return 0;
    };
    let instant = utils::get_last_reset_instant(clock.day, &clock.clock, &clock.timezone, dt);
    let unix = instant.timestamp();
    if unix <= 0 {
        0
    } else {
        unix as u64
    }
}

pub fn aggregate_by_reset(arr: &[TrafficData], flush_ts: u64, boundary: u64) -> Vec<TrafficData> {
    if arr.is_empty() {
        return Vec::new();
    }
    if boundary == 0 {
        return sum_traffic(arr, flush_ts);
    }
    let mut before = TrafficData::default();
    let mut after = TrafficData::default();
    for td in arr {
        if td.timestamp < boundary {
            before.tx = before.tx.saturating_add(td.tx);
            before.rx = before.rx.saturating_add(td.rx);
        } else {
            after.tx = after.tx.saturating_add(td.tx);
            after.rx = after.rx.saturating_add(td.rx);
        }
    }
    let mut out = Vec::new();
    if before.tx > 0 || before.rx > 0 {
        let ts = if flush_ts >= boundary {
            boundary.saturating_sub(1)
        } else {
            flush_ts
        };
        before.timestamp = ts;
        out.push(before);
    }
    if after.tx > 0 || after.rx > 0 {
        let ts = if flush_ts < boundary {
            boundary
        } else {
            flush_ts
        };
        after.timestamp = ts;
        out.push(after);
    }
    out
}

fn sum_traffic(arr: &[TrafficData], ts: u64) -> Vec<TrafficData> {
    let mut sum_tx = 0u64;
    let mut sum_rx = 0u64;
    for td in arr {
        sum_tx = sum_tx.saturating_add(td.tx);
        sum_rx = sum_rx.saturating_add(td.rx);
    }
    if sum_tx == 0 && sum_rx == 0 {
        return Vec::new();
    }
    vec![TrafficData {
        timestamp: ts,
        tx: sum_tx,
        rx: sum_rx,
    }]
}

fn flush_cache_locked(st: &mut NetStaticState, ts: u64) {
    if st.static_cache.is_empty() {
        return;
    }
    let boundary = reset_boundary_unix(ts);
    let cache = std::mem::take(&mut st.static_cache);
    for (name, arr) in cache {
        for rec in aggregate_by_reset(&arr, ts, boundary) {
            st.store.interfaces.entry(name.clone()).or_default().push(rec);
        }
    }
}

fn spawn_worker(worker_gen: u64, detect_dur: Duration, save_dur: Duration) {
    let _ = std::thread::Builder::new()
        .name("netstatic-worker".to_string())
        .spawn(move || {
            let mut next_detect = Instant::now() + detect_dur;
            let mut next_save = Instant::now() + save_dur;
            let sh = shared();
            let mut guard = sh.state.lock().unwrap();
            loop {
                if !guard.running || guard.generation != worker_gen {
                    return;
                }
                let now = Instant::now();
                let next_wake = next_detect.min(next_save);
                if next_wake > now {
                    let (g, _) = sh
                        .wake
                        .wait_timeout(guard, next_wake.saturating_duration_since(now))
                        .unwrap();
                    guard = g;
                    if !guard.running || guard.generation != worker_gen {
                        return;
                    }
                }
                let now = Instant::now();
                if now >= next_detect {
                    sample_once_locked(&mut guard);
                    next_detect = now + detect_dur;
                }
                if now >= next_save {
                    flush_cache_locked(&mut guard, now_unix());
                    purge_expired_locked(&mut guard);
                    let _ = save_to_file_locked(&mut guard);
                    next_save = now + save_dur;
                }
            }
        });
}

pub fn start_or_continue() -> Result<(), String> {
    let sh = shared();
    let mut st = sh.state.lock().unwrap();
    if st.running {
        return Ok(());
    }
    ensure_init_locked(&mut st);
    load_from_file_locked(&mut st)?;
    st.running = true;
    st.generation = st.generation.wrapping_add(1);
    let worker_gen = st.generation;
    let detect = duration_from_secs_clamped(st.config.detect_interval, DEFAULT_DETECT_INTERVAL);
    let save = duration_from_secs_clamped(st.config.save_interval, DEFAULT_SAVE_INTERVAL);
    drop(st);
    spawn_worker(worker_gen, detect, save);
    Ok(())
}

pub fn clear() -> Result<(), String> {
    let mut st = shared().state.lock().unwrap();
    ensure_init_locked(&mut st);
    st.store.interfaces.clear();
    st.static_cache.clear();
    st.last_counters.clear();
    Ok(())
}

pub fn stop() -> Result<(), String> {
    let sh = shared();
    let mut st = sh.state.lock().unwrap();
    if !st.running {
        return Ok(());
    }
    st.running = false;
    st.generation = st.generation.wrapping_add(1);
    sh.wake.notify_all();
    flush_cache_locked(&mut st, now_unix());
    purge_expired_locked(&mut st);
    save_to_file_locked(&mut st)
}

pub fn get_net_static() -> Result<NetStatic, String> {
    let mut st = shared().state.lock().unwrap();
    ensure_init_locked(&mut st);
    let mut merged = NetStatic {
        interfaces: st.store.interfaces.clone(),
        config: config_or_default(st.config.clone()),
    };
    for (name, arr) in &st.static_cache {
        merged
            .interfaces
            .entry(name.clone())
            .or_default()
            .extend(arr.iter().copied());
    }
    Ok(merged)
}

pub fn get_net_static_between(start: u64, end: u64) -> Result<NetStatic, String> {
    let mut st = shared().state.lock().unwrap();
    ensure_init_locked(&mut st);
    let in_range = |ts: u64| (start == 0 || ts >= start) && (end == 0 || ts <= end);
    let mut res = NetStatic {
        interfaces: HashMap::new(),
        config: config_or_default(st.config.clone()),
    };
    for (name, arr) in &st.store.interfaces {
        let filtered: Vec<TrafficData> = arr
            .iter()
            .copied()
            .filter(|td| in_range(td.timestamp))
            .collect();
        if !filtered.is_empty() {
            res.interfaces.insert(name.clone(), filtered);
        }
    }
    for (name, arr) in &st.static_cache {
        for &td in arr {
            if in_range(td.timestamp) {
                res.interfaces.entry(name.clone()).or_default().push(td);
            }
        }
    }
    Ok(res)
}

pub fn get_total_traffic() -> Result<HashMap<String, TrafficData>, String> {
    get_total_traffic_between(0, 0)
}

pub fn get_total_traffic_between(
    start: u64,
    end: u64,
) -> Result<HashMap<String, TrafficData>, String> {
    let mut st = shared().state.lock().unwrap();
    ensure_init_locked(&mut st);
    let in_range = |ts: u64| (start == 0 || ts >= start) && (end == 0 || ts <= end);
    let mut res: HashMap<String, TrafficData> = HashMap::new();
    for (name, arr) in &st.store.interfaces {
        let mut tx = 0u64;
        let mut rx = 0u64;
        for td in arr {
            if in_range(td.timestamp) {
                tx = tx.saturating_add(td.tx);
                rx = rx.saturating_add(td.rx);
            }
        }
        if tx > 0 || rx > 0 {
            let cur = res.entry(name.clone()).or_default();
            cur.tx = cur.tx.saturating_add(tx);
            cur.rx = cur.rx.saturating_add(rx);
        }
    }
    for (name, arr) in &st.static_cache {
        let mut tx = 0u64;
        let mut rx = 0u64;
        for td in arr {
            if in_range(td.timestamp) {
                tx = tx.saturating_add(td.tx);
                rx = rx.saturating_add(td.rx);
            }
        }
        if tx > 0 || rx > 0 {
            let cur = res.entry(name.clone()).or_default();
            cur.tx = cur.tx.saturating_add(tx);
            cur.rx = cur.rx.saturating_add(rx);
        }
    }
    Ok(res)
}

pub fn set_new_config(new_cfg: NetStaticConfig) -> Result<(), String> {
    let sh = shared();
    let mut st = sh.state.lock().unwrap();
    ensure_init_locked(&mut st);
    if new_cfg.data_preserve_day.is_finite() && new_cfg.data_preserve_day > 0.0 {
        st.store.config.data_preserve_day = new_cfg.data_preserve_day;
    }
    if new_cfg.detect_interval.is_finite() && new_cfg.detect_interval > 0.0 {
        st.store.config.detect_interval = new_cfg.detect_interval;
    }
    if new_cfg.save_interval.is_finite() && new_cfg.save_interval > 0.0 {
        st.store.config.save_interval = new_cfg.save_interval;
    }
    if let Some(nics) = new_cfg.nics {
        st.store.config.nics = Some(nics);
    }
    let cfg = config_or_default(st.store.config.clone());
    st.store.config = cfg.clone();
    st.config = cfg.clone();

    let respawn = if st.running {
        st.generation = st.generation.wrapping_add(1);
        sh.wake.notify_all();
        if let Some(ref nics) = cfg.nics {
            if !nics.is_empty() {
                let allowed: HashSet<&str> = nics.iter().map(String::as_str).collect();
                st.last_counters
                    .retain(|name, _| allowed.contains(name.as_str()));
                st.static_cache
                    .retain(|name, _| allowed.contains(name.as_str()));
            }
        }
        Some((
            st.generation,
            duration_from_secs_clamped(cfg.detect_interval, DEFAULT_DETECT_INTERVAL),
            duration_from_secs_clamped(cfg.save_interval, DEFAULT_SAVE_INTERVAL),
        ))
    } else {
        None
    };

    let _ = save_to_file_locked(&mut st);
    purge_expired_locked(&mut st);
    drop(st);

    if let Some((worker_gen, detect, save)) = respawn {
        spawn_worker(worker_gen, detect, save);
    }
    Ok(())
}

pub fn force_replace_record(rec: HashMap<String, Vec<TrafficData>>) -> Result<(), String> {
    let mut st = shared().state.lock().unwrap();
    ensure_init_locked(&mut st);
    st.store.interfaces = rec;
    purge_expired_locked(&mut st);
    Ok(())
}

/// Test helper: injects cached samples, flushes at `flush_ts`, and saves to disk.
pub fn flush_and_save_cache_for_test(
    cache: HashMap<String, Vec<TrafficData>>,
    cfg: NetStaticConfig,
    flush_ts: u64,
) -> Result<(), String> {
    let mut st = shared().state.lock().unwrap();
    st.store = NetStatic::default();
    st.static_cache = cache;
    st.config = config_or_default(cfg);
    flush_cache_locked(&mut st, flush_ts);
    save_to_file_locked(&mut st)
}

/// Test helper: clears in-memory state and reloads from `save_file_path`.
pub fn reload_from_disk_for_test() -> Result<(), String> {
    let mut st = shared().state.lock().unwrap();
    st.store = NetStatic::default();
    st.static_cache.clear();
    load_from_file_locked(&mut st)
}
