use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::protection::Cursor;
use crate::protocol::v2::{
    check_protection_ssh_sources, is_protection_journal_path, normalize_protection_ip,
    protection_auto_ban_reasons, protection_ban_never, ProtectionBanReason, ProtectionConfig,
    ProtectionGroupSnapshot, ProtectionNflogSample, ProtectionPolicy, ProtectionPreviewParams,
    ProtectionReportParams, ProtectionResultParams, ProtectionRevoke, ProtectionUnbanParams,
    PROTECTION_BAN_ACTIVE, PROTECTION_BAN_REVOKED, PROTECTION_KIND_APPLY_CONFIG,
    PROTECTION_KIND_BAN, PROTECTION_KIND_GROUP_SNAPSHOT, PROTECTION_KIND_UNBAN,
    PROTECTION_STATUS_ERROR, PROTECTION_STATUS_OK, PROTECTION_UPGRADE_PHASE_FAILED,
    PROTECTION_UPGRADE_PHASE_INSTALL,
};

use super::engine::{op_mu, state_path};
use super::exec::look_path;
use super::protection_linux::{
    disable_protection_runtime_locked, enable_protection_runtime_locked,
    install_or_update_nftables, probe_protection_capability_locked, protection_precheck_locked,
    protection_preview_locked, protection_table_live, protection_upgrade_enable_locked,
    protection_upgrade_prepare_locked, sync_protection_bans_locked,
};
use super::protection_log::{
    live_protection_sources, max_policy_window, protection_source_stats, reconcile_live_resets,
    reconcile_log_stats, remember_resets, report_queue_ack, report_queue_clone,
    report_queue_restore_if_empty, reset_protection_counters, start_protection_log_locked,
};

pub const PROTECTION_STATE_FILE: &str = "protection-state.json";
pub const PROTECTION_NFT_TABLE: &str = "liteplus_protection";
pub const PROTECTION_SET_V4: &str = "ban4";
pub const PROTECTION_SET_V6: &str = "ban6";
pub const PROTECTION_BOOT_FILE: &str = "protection-boot.nft";
pub const PROTECTION_DROPIN: &str = "/etc/nftables.d/lite-plus-protection.nft";
pub const PROTECTION_NFLOG_GROUP: i32 = 4242;
pub const PROTECTION_HOOK_PRIO: i32 = -200;
pub const PROTECTION_QUEUE_LIMIT: usize = 4096;
pub const PROTECTION_ENABLE_BACKOFF_MAX: Duration = Duration::from_secs(60);
pub const BAN_TIMEOUT_SLACK_SEC: i64 = 3;

pub const ERR_INVALID_PROTECTION_IP: &str = "invalid protection ip";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanTimeout {
    Expired,
    Forever,
    Secs(i64),
}

impl BanTimeout {
    pub fn is_forever(self) -> bool {
        matches!(self, Self::Forever)
    }

    pub fn nft_timeout_sec(self) -> i64 {
        match self {
            Self::Forever => -1,
            Self::Expired => 0,
            Self::Secs(s) => s.max(0),
        }
    }
}

pub fn later_timeout(cur: BanTimeout, next: BanTimeout) -> BanTimeout {
    match (cur, next) {
        (_, BanTimeout::Forever) | (BanTimeout::Forever, _) => BanTimeout::Forever,
        (BanTimeout::Secs(a), BanTimeout::Secs(b)) => BanTimeout::Secs(a.max(b)),
        (BanTimeout::Secs(a), BanTimeout::Expired) => BanTimeout::Secs(a),
        (BanTimeout::Expired, BanTimeout::Secs(b)) => BanTimeout::Secs(b),
        (BanTimeout::Expired, BanTimeout::Expired) => BanTimeout::Expired,
    }
}

#[derive(Default)]
struct ProtectionRuntimeFlags {
    dirty: bool,
    runtime_ok: bool,
    enable_fail_at: Option<Instant>,
    enable_delay: Duration,
    last_boot_fp: String,
}

static PROT_FLAGS: OnceLock<Mutex<ProtectionRuntimeFlags>> = OnceLock::new();

fn prot_flags() -> &'static Mutex<ProtectionRuntimeFlags> {
    PROT_FLAGS.get_or_init(|| Mutex::new(ProtectionRuntimeFlags::default()))
}

pub fn get_last_protection_boot_fp() -> String {
    prot_flags().lock().unwrap().last_boot_fp.clone()
}

pub fn set_last_protection_boot_fp(fp: String) {
    prot_flags().lock().unwrap().last_boot_fp = fp;
}

pub fn mark_protection_dirty() {
    let mut f = prot_flags().lock().unwrap();
    f.dirty = true;
    f.runtime_ok = false;
}

pub fn note_protection_enable_fail() {
    let mut f = prot_flags().lock().unwrap();
    if f.enable_delay.is_zero() {
        f.enable_delay = Duration::from_secs(1);
    } else {
        f.enable_delay = (f.enable_delay * 2).min(PROTECTION_ENABLE_BACKOFF_MAX);
    }
    f.enable_fail_at = Some(Instant::now());
}

pub fn note_protection_enable_ok() {
    let mut f = prot_flags().lock().unwrap();
    f.enable_fail_at = None;
    f.enable_delay = Duration::ZERO;
    f.dirty = false;
    f.runtime_ok = true;
}

pub fn protection_enable_backoff() -> bool {
    let f = prot_flags().lock().unwrap();
    let Some(at) = f.enable_fail_at else {
        return false;
    };
    at.elapsed() < f.enable_delay
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedProtection {
    #[serde(default)]
    pub runtime_enabled: bool,
    #[serde(default)]
    pub config: ProtectionConfig,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub config_applied_revision: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ProtectionBanReason>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub group_applied: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub group_seen: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub revokes: HashMap<String, ProtectionRevoke>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub cursors: HashMap<String, Cursor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_reports: Vec<ProtectionReportParams>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

pub fn protection_state_path() -> PathBuf {
    let sp = state_path();
    sp.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(PROTECTION_STATE_FILE)
}

pub fn load_protection() -> PersistedProtection {
    let Ok(raw) = fs::read(protection_state_path()) else {
        return PersistedProtection::default();
    };
    if raw.is_empty() {
        return PersistedProtection::default();
    }
    serde_json::from_slice::<PersistedProtection>(&raw).unwrap_or_default()
}

pub fn save_protection(state: &mut PersistedProtection) -> Result<(), String> {
    state.pending_reports = report_queue_clone();
    let path = protection_state_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let raw = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = Path::new(&tmp);
    fs::write(tmp_path, raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(tmp_path, &path).map_err(|e| e.to_string())
}

pub fn protection_precheck() -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    protection_precheck_locked()
}

pub fn protection_upgrade(op_id: &str) -> ProtectionResultParams {
    let (mut result, need_pkg, was_active, was_enabled) = {
        let _guard = op_mu().lock().unwrap();
        protection_upgrade_prepare_locked(op_id)
    };
    if !result.status.is_empty() && result.status != PROTECTION_STATUS_OK {
        return result;
    }
    if result.phase == PROTECTION_UPGRADE_PHASE_FAILED {
        return result;
    }
    if need_pkg {
        result.phase = PROTECTION_UPGRADE_PHASE_INSTALL.to_string();
        if let Err(err) = install_or_update_nftables(was_active, was_enabled) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            let _guard = op_mu().lock().unwrap();
            result.capability = Some(probe_protection_capability_locked());
            return result;
        }
        result.package_installed = true;
    }
    let _guard = op_mu().lock().unwrap();
    protection_upgrade_enable_locked(result)
}

pub fn apply_protection_config(mut cfg: ProtectionConfig) -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    let mut result = ProtectionResultParams {
        kind: PROTECTION_KIND_APPLY_CONFIG.to_string(),
        revision: cfg.revision,
        ..Default::default()
    };
    let mut state = load_protection();
    if state.config.revision > 0 && cfg.revision < state.config.revision {
        result.status = PROTECTION_STATUS_OK.to_string();
        result.error = "stale config ignored".to_string();
        result.revision = state.config.revision;
        return result;
    }
    if let Err(err) = check_protection_ssh_sources(&cfg) {
        eprintln!("protection ssh sources: {err}");
    }
    cfg.sources = live_protection_sources(&cfg.sources);
    if !cfg.enabled {
        cfg.runtime_enabled = false;
    }
    let already_applied = should_skip_protection_apply(&state, &cfg);
    let now = Utc::now();
    let prev_resets = state.config.counter_reset_at.clone();
    state.config = cfg.clone();
    state.config.counter_reset_at = prune_counter_resets(
        &merge_counter_resets(&prev_resets, &cfg.counter_reset_at),
        &state.config.policies,
        now,
    );
    state.runtime_enabled = cfg.runtime_enabled;
    prune_whitelist_locked(&mut state);
    prune_protection_state_locked(&mut state, now);
    reconcile_live_resets(&state.config.counter_reset_at, &state.config.policies, now);
    reconcile_log_stats(&state.config.sources);
    if let Err(err) = save_protection(&mut state) {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    if !already_applied {
        if cfg.runtime_enabled {
            if let Err(err) = enable_protection_runtime_locked(&state, false) {
                state.runtime_enabled = false;
                let _ = save_protection(&mut state);
                let _ = disable_protection_runtime_locked(&state);
                result.status = PROTECTION_STATUS_ERROR.to_string();
                result.error = err;
                result.runtime_enabled = false;
                result.capability = Some(probe_protection_capability_locked());
                return result;
            }
            state.runtime_enabled = true;
            note_protection_enable_ok();
        } else if let Err(err) = disable_protection_runtime_locked(&state) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
        state.config_applied_revision = cfg.revision;
        if let Err(err) = save_protection(&mut state) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
        mark_protection_dirty();
        if state.runtime_enabled {
            if let Err(err) = sync_protection_bans_locked(&mut state) {
                result.status = PROTECTION_STATUS_ERROR.to_string();
                result.error = err;
                return result;
            }
        }
        start_protection_log_locked(&state, true);
    } else {
        start_protection_log_locked(&state, false);
    }
    result.status = PROTECTION_STATUS_OK.to_string();
    result.runtime_enabled = state.runtime_enabled;
    result.capability = Some(probe_protection_capability_locked());
    result.source_stats = protection_source_stats();
    result
}

pub fn protection_ban(mut reason: ProtectionBanReason, observed: u64) -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    let mut result = ProtectionResultParams {
        kind: PROTECTION_KIND_BAN.to_string(),
        group_id: reason.group_id.clone(),
        group_revision: observed,
        ..Default::default()
    };
    let mut state = load_protection();
    prune_protection_state_locked(&mut state, Utc::now());
    if observed > 0 {
        reason.observed_revision = observed;
    }
    if !reason.group_id.is_empty() {
        if snapshot_covers_group_event(&state, &reason.group_id, observed) {
            result.status = PROTECTION_STATUS_OK.to_string();
            result.error = "stale group event ignored".to_string();
            return result;
        }
        let key = revoke_key(&reason.group_id, &reason.ip);
        if let Some(rev) = state.revokes.get(&key) {
            if observed <= rev.revision || !ban_formed_after_revoke(&reason, rev) {
                result.status = PROTECTION_STATUS_OK.to_string();
                result.error = "revoked event ignored".to_string();
                return result;
            }
        }
    }
    let applied = match upsert_ban_locked(&mut state, reason.clone()) {
        Ok(a) => a,
        Err(err) => {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
    };
    if group_event_stored(&state, &reason) {
        note_group_seen(&mut state, &reason.group_id, observed);
        let _ = save_protection(&mut state);
    }
    mark_protection_dirty();
    result.status = PROTECTION_STATUS_OK.to_string();
    result.applied_bans = applied;
    result.runtime_enabled = state.runtime_enabled;
    result
}

pub fn protection_unban(p: ProtectionUnbanParams) -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    let mut result = ProtectionResultParams {
        kind: PROTECTION_KIND_UNBAN.to_string(),
        group_id: p.group_id.clone(),
        group_revision: p.revision,
        ..Default::default()
    };
    let mut state = load_protection();
    if !p.group_id.is_empty() && snapshot_covers_group_event(&state, &p.group_id, p.revision) {
        result.status = PROTECTION_STATUS_OK.to_string();
        result.error = "stale unban ignored".to_string();
        return result;
    }
    if p.ip.trim().is_empty() {
        if p.group_id.is_empty() {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "invalid ip".to_string();
            return result;
        }
        let cur = state.group_applied.get(&p.group_id).copied().unwrap_or(0);
        if p.revision > cur {
            state.group_applied.insert(p.group_id.clone(), p.revision);
        }
        state.reasons.retain(|r| r.group_id != p.group_id);
        if let Err(err) = save_protection(&mut state) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
        mark_protection_dirty();
        if let Err(err) = sync_protection_bans_locked(&mut state) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            return result;
        }
        result.status = PROTECTION_STATUS_OK.to_string();
        return result;
    }
    let Some(ip) = normalize_protection_ip(&p.ip) else {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = "invalid ip".to_string();
        return result;
    };
    if p.local && p.group_id.is_empty() {
        let mut local = 0usize;
        let mut grouped = 0usize;
        for reason in &state.reasons {
            if reason.ip != ip {
                continue;
            }
            if is_local_auto_reason(&reason.reason_type) && reason.group_id.is_empty() {
                local += 1;
            } else if !reason.group_id.is_empty() {
                grouped += 1;
            }
        }
        if local == 0 && grouped > 0 {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "grouped reason requires group unban".to_string();
            return result;
        }
    }
    if !p.group_id.is_empty() {
        let key = revoke_key(&p.group_id, &ip);
        if let Some(existing) = state.revokes.get(&key) {
            if existing.revision > p.revision {
                result.status = PROTECTION_STATUS_OK.to_string();
                result.error = "stale unban ignored".to_string();
                return result;
            }
        }
        state.revokes.insert(
            key,
            ProtectionRevoke {
                revision: p.revision,
                reset_at: p.reset_at.clone(),
            },
        );
    }
    state.reasons.retain(|reason| {
        if reason.ip != ip {
            return true;
        }
        if !p.group_id.is_empty() && reason.group_id == p.group_id {
            return reason_newer_than_unban(reason, p.revision, &p.reset_at);
        }
        if p.local
            && is_local_auto_reason(&reason.reason_type)
            && (reason.group_id.is_empty() || reason.group_id == p.group_id)
        {
            return !p.group_id.is_empty()
                && reason_newer_than_unban(reason, p.revision, &p.reset_at);
        }
        true
    });
    if !p.reset_at.is_empty() {
        state
            .config
            .counter_reset_at
            .insert(ip.clone(), p.reset_at.clone());
        let mut m = HashMap::new();
        m.insert(ip.clone(), p.reset_at.clone());
        remember_resets(&m);
    }
    reset_protection_counters(&ip);
    note_group_seen(&mut state, &p.group_id, p.revision);
    prune_protection_state_locked(&mut state, Utc::now());
    if let Err(err) = save_protection(&mut state) {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    mark_protection_dirty();
    if let Err(err) = sync_protection_bans_locked(&mut state) {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    result.status = PROTECTION_STATUS_OK.to_string();
    result.applied_bans = active_reasons_for_ip(&state, &ip);
    result
}

pub fn apply_protection_group_snapshot(snap: ProtectionGroupSnapshot) -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    let mut result = ProtectionResultParams {
        kind: PROTECTION_KIND_GROUP_SNAPSHOT.to_string(),
        group_id: snap.group.clone(),
        group_revision: snap.revision,
        ..Default::default()
    };
    let mut state = load_protection();
    if snapshot_stale(&state, &snap.group, snap.revision) {
        result.status = PROTECTION_STATUS_OK.to_string();
        return result;
    }
    state.reasons.retain(|r| r.group_id != snap.group);
    let now = Utc::now();
    for reason in &snap.bans {
        if expired_reason(reason, now) || snapshot_reason_blocked(&state, &snap, reason) {
            continue;
        }
        state.reasons.push(reason.clone());
    }
    for (ip, rev) in &snap.revoked {
        let key = revoke_key(&snap.group, ip);
        if let Some(existing) = state.revokes.get(&key) {
            if existing.revision > rev.revision {
                continue;
            }
        }
        state.revokes.insert(key, rev.clone());
    }
    apply_revoke_resets(&mut state, &snap.revoked);
    state.group_applied.insert(snap.group.clone(), snap.revision);
    prune_protection_state_locked(&mut state, now);
    if let Err(err) = save_protection(&mut state) {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    mark_protection_dirty();
    if let Err(err) = sync_protection_bans_locked(&mut state) {
        result.status = PROTECTION_STATUS_ERROR.to_string();
        result.error = err;
        return result;
    }
    result.status = PROTECTION_STATUS_OK.to_string();
    result.applied_bans = state.reasons.clone();
    result
}

pub fn protection_preview(p: ProtectionPreviewParams) -> ProtectionResultParams {
    let _guard = op_mu().lock().unwrap();
    protection_preview_locked(&p)
}

pub fn restore_protection_locked() -> Result<(), String> {
    restore_protection_inner(true)
}

pub fn restore_protection_if_needed() -> Result<(), String> {
    restore_protection_inner(false)
}

fn restore_protection_inner(force: bool) -> Result<(), String> {
    let mut state = load_protection();
    let now = Utc::now();
    if !state.pending_reports.is_empty() {
        report_queue_restore_if_empty(&state.pending_reports);
    }
    let mut need_save = prune_reasons(&mut state, now);
    reconcile_live_resets(&state.config.counter_reset_at, &state.config.policies, now);
    reconcile_log_stats(&state.config.sources);
    let stripped = live_protection_sources(&state.config.sources);
    if stripped.len() != state.config.sources.len() {
        state.config.sources = stripped;
        need_save = true;
    }
    if !state.config.enabled && (state.runtime_enabled || state.config.runtime_enabled) {
        state.runtime_enabled = false;
        state.config.runtime_enabled = false;
        need_save = true;
    }
    if need_save {
        let _ = save_protection(&mut state);
    }
    if !state.runtime_enabled {
        if look_path("nft") && protection_table_live() {
            disable_protection_runtime_locked(&state)?;
        }
        {
            let mut f = prot_flags().lock().unwrap();
            f.runtime_ok = true;
            f.dirty = false;
        }
        start_protection_log_locked(&state, false);
        return Ok(());
    }
    if !force && protection_enable_backoff() {
        return Ok(());
    }
    let is_dirty = prot_flags().lock().unwrap().dirty;
    if !force && !is_dirty && protection_runtime_present() {
        start_protection_log_locked(&state, false);
        return Ok(());
    }
    if !protection_table_live() {
        if let Err(err) = enable_protection_runtime_locked(&state, true) {
            note_protection_enable_fail();
            return Err(err);
        }
    }
    if let Err(err) = sync_protection_bans_locked(&mut state) {
        note_protection_enable_fail();
        return Err(err);
    }
    note_protection_enable_ok();
    start_protection_log_locked(&state, false);
    Ok(())
}

#[allow(dead_code)]
pub fn protection_wanted_locked() -> bool {
    load_protection().runtime_enabled
}

fn protection_runtime_present() -> bool {
    if !look_path("nft") {
        return true;
    }
    protection_table_live()
}

pub fn upsert_ban_locked(
    state: &mut PersistedProtection,
    mut reason: ProtectionBanReason,
) -> Result<Vec<ProtectionBanReason>, String> {
    let Some(ip) = normalize_protection_ip(&reason.ip) else {
        return Err(ERR_INVALID_PROTECTION_IP.to_string());
    };
    reason.ip = ip.clone();
    if reason.status.is_empty() {
        reason.status = PROTECTION_BAN_ACTIVE.to_string();
    }
    if is_whitelisted(state, &ip) {
        return Ok(active_reasons_for_ip(state, &ip));
    }
    let now = Utc::now();
    if expired_reason(&reason, now) {
        return Ok(active_reasons_for_ip(state, &ip));
    }
    let mut stored = reason.clone();
    let mut found = false;
    for existing in &mut state.reasons {
        if existing.event_id.is_empty() || existing.event_id != reason.event_id {
            continue;
        }
        existing.ip = ip.clone();
        if existing.ban_id.is_empty() {
            existing.ban_id = existing.event_id.clone();
        }
        if reason.observed_revision > existing.observed_revision {
            existing.observed_revision = reason.observed_revision;
        }
        if !reason.status.is_empty() {
            existing.status = reason.status.clone();
        }
        stored = existing.clone();
        found = true;
        break;
    }
    if !found {
        if stored.ban_id.is_empty() {
            stored.ban_id = stored.event_id.clone();
        }
        state.reasons.push(stored.clone());
    }
    save_protection(state)?;
    mark_protection_dirty();
    if expired_reason(&stored, now) {
        return Ok(active_reasons_for_ip(state, &ip));
    }
    sync_protection_bans_locked(state)?;
    Ok(vec![stored])
}

pub fn snapshot_reason_blocked(
    state: &PersistedProtection,
    snap: &ProtectionGroupSnapshot,
    reason: &ProtectionBanReason,
) -> bool {
    if let Some(rev) = snap.revoked.get(&reason.ip) {
        if snap.revision <= rev.revision || !ban_formed_after_revoke(reason, rev) {
            return true;
        }
    }
    if snap.group.is_empty() {
        return false;
    }
    let key = revoke_key(&snap.group, &reason.ip);
    let Some(local) = state.revokes.get(&key) else {
        return false;
    };
    if snap.revision <= local.revision {
        return true;
    }
    !ban_formed_after_revoke(reason, local)
}

pub fn prune_reasons(state: &mut PersistedProtection, now: DateTime<Utc>) -> bool {
    let before = state.reasons.len();
    state
        .reasons
        .retain(|r| !expired_reason(r, now) && r.status != PROTECTION_BAN_REVOKED);
    let state_pruned = prune_protection_state_locked(state, now);
    state.reasons.len() != before || state_pruned
}

pub fn protection_reset_retention(policies: &[ProtectionPolicy]) -> chrono::Duration {
    let d = max_policy_window(policies) + chrono::Duration::hours(1);
    d.max(chrono::Duration::hours(24))
}

pub fn prune_counter_resets(
    resets: &HashMap<String, String>,
    policies: &[ProtectionPolicy],
    now: DateTime<Utc>,
) -> HashMap<String, String> {
    if resets.is_empty() {
        return HashMap::new();
    }
    let retention = protection_reset_retention(policies);
    let mut out = HashMap::new();
    for (ip, raw) in resets {
        let Some(ts) = parse_protection_time(raw) else {
            continue;
        };
        if now - ts > retention {
            continue;
        }
        out.insert(ip.clone(), raw.clone());
    }
    out
}

pub fn prune_protection_state_locked(state: &mut PersistedProtection, now: DateTime<Utc>) -> bool {
    let before_resets = state.config.counter_reset_at.len();
    let before_revokes = state.revokes.len();
    let retention = protection_reset_retention(&state.config.policies);
    state.config.counter_reset_at =
        prune_counter_resets(&state.config.counter_reset_at, &state.config.policies, now);
    let group_applied = state.group_applied.clone();
    state.revokes.retain(|key, rev| {
        let group = key.split('|').next().unwrap_or("");
        let applied = group_applied.get(group).copied().unwrap_or(0);
        if !group.is_empty() && rev.revision > 0 && applied < rev.revision {
            return true;
        }
        if !rev.reset_at.trim().is_empty() {
            return parse_protection_time(&rev.reset_at)
                .map(|ts| now - ts <= retention)
                .unwrap_or(false);
        }
        !( !group.is_empty() && applied > rev.revision )
    });
    state.config.counter_reset_at.len() != before_resets || state.revokes.len() != before_revokes
}

pub fn expired_reason(reason: &ProtectionBanReason, now: DateTime<Utc>) -> bool {
    let Some(exp) = parse_protection_time(&reason.expires_at) else {
        return true;
    };
    if protection_ban_never(exp) {
        return false;
    }
    exp <= now
}

pub fn remaining_timeout(reason: &ProtectionBanReason, now: DateTime<Utc>) -> BanTimeout {
    let Some(exp) = parse_protection_time(&reason.expires_at) else {
        return BanTimeout::Expired;
    };
    if protection_ban_never(exp) {
        return BanTimeout::Forever;
    }
    let ms = (exp - now).num_milliseconds();
    if ms < 1000 {
        return BanTimeout::Expired;
    }
    BanTimeout::Secs((ms + 500) / 1000)
}

pub fn active_ips(state: &PersistedProtection, now: DateTime<Utc>) -> HashMap<String, BanTimeout> {
    let mut out: HashMap<String, BanTimeout> = HashMap::new();
    for reason in &state.reasons {
        if expired_reason(reason, now) || is_whitelisted(state, &reason.ip) {
            continue;
        }
        let next = remaining_timeout(reason, now);
        let entry = out.entry(reason.ip.clone()).or_insert(BanTimeout::Expired);
        *entry = later_timeout(*entry, next);
    }
    out
}

pub fn prune_whitelist_locked(state: &mut PersistedProtection) {
    let wl = state.config.whitelist.clone();
    state.reasons.retain(|r| !ip_in_whitelist(&wl, &r.ip));
}

fn merge_counter_resets(
    prev: &HashMap<String, String>,
    next: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut out = prev.clone();
    for (ip, raw) in next {
        out.insert(ip.clone(), raw.clone());
    }
    out
}

pub fn active_reasons_for_ip(state: &PersistedProtection, ip: &str) -> Vec<ProtectionBanReason> {
    let now = Utc::now();
    state
        .reasons
        .iter()
        .filter(|r| r.ip == ip && !expired_reason(r, now))
        .cloned()
        .collect()
}

pub fn is_local_auto_reason(kind: &str) -> bool {
    protection_auto_ban_reasons().contains(&kind)
}

pub fn is_whitelisted(state: &PersistedProtection, ip: &str) -> bool {
    ip_in_whitelist(&state.config.whitelist, ip)
}

pub fn ip_in_whitelist(whitelist: &[String], ip: &str) -> bool {
    whitelist
        .iter()
        .any(|item| normalize_protection_ip(item).as_deref() == Some(ip))
}

pub fn revoke_key(group: &str, ip: &str) -> String {
    format!("{group}|{ip}")
}

fn snapshot_covers_group_event(state: &PersistedProtection, group: &str, rev: u64) -> bool {
    if group.is_empty() || rev == 0 {
        return false;
    }
    state.group_applied.get(group).copied().unwrap_or(0) > rev
}

fn snapshot_stale(state: &PersistedProtection, group: &str, rev: u64) -> bool {
    if group.is_empty() {
        return false;
    }
    state.group_applied.get(group).copied().unwrap_or(0) > rev
        || state.group_seen.get(group).copied().unwrap_or(0) > rev
}

fn note_group_seen(state: &mut PersistedProtection, group: &str, rev: u64) {
    if group.is_empty() || rev == 0 {
        return;
    }
    let entry = state.group_seen.entry(group.to_string()).or_insert(0);
    if rev > *entry {
        *entry = rev;
    }
}

fn group_event_stored(state: &PersistedProtection, reason: &ProtectionBanReason) -> bool {
    if reason.event_id.is_empty() {
        return false;
    }
    state.reasons.iter().any(|r| r.event_id == reason.event_id)
}

fn apply_revoke_resets(
    state: &mut PersistedProtection,
    revoked: &HashMap<String, ProtectionRevoke>,
) {
    if revoked.is_empty() {
        return;
    }
    for (ip, rev) in revoked {
        if rev.reset_at.trim().is_empty() {
            continue;
        }
        let prev = state
            .config
            .counter_reset_at
            .get(ip)
            .and_then(|s| parse_protection_time(s));
        let next = parse_protection_time(&rev.reset_at);
        if prev.is_none() || next > prev {
            state
                .config
                .counter_reset_at
                .insert(ip.clone(), rev.reset_at.clone());
            reset_protection_counters(ip);
        }
    }
    remember_resets(&state.config.counter_reset_at);
}

pub fn parse_protection_time(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn sorted_ips(set: &HashMap<String, BanTimeout>) -> Vec<String> {
    let mut out: Vec<String> = set.keys().cloned().collect();
    out.sort();
    out
}

pub fn protection_ban_fingerprint(
    desired: &HashMap<String, BanTimeout>,
    now: DateTime<Utc>,
) -> String {
    let mut parts = Vec::with_capacity(desired.len());
    for ip in sorted_ips(desired) {
        match desired[&ip] {
            BanTimeout::Forever => parts.push(format!("{ip}=forever")),
            BanTimeout::Secs(sec) => {
                let exp = now.timestamp() + sec;
                parts.push(format!("{ip}={exp}"));
            }
            BanTimeout::Expired => {}
        }
    }
    parts.join(",")
}

pub fn timeout_needs_update(live_sec: i64, desired_sec: i64) -> bool {
    if desired_sec < 0 {
        return live_sec >= 0;
    }
    if live_sec < 0 {
        return true;
    }
    (live_sec - desired_sec).abs() > BAN_TIMEOUT_SLACK_SEC
}

pub fn parse_nft_set_timeouts(raw: &str) -> HashMap<String, i64> {
    let mut out = HashMap::new();
    let mut text = raw;
    if let Some(i) = text.find("elements") {
        text = &text[i..];
    }
    let flat = text.replace('\n', " ");
    let mut slice = flat.as_str();
    if let Some(i) = slice.find('{') {
        slice = &slice[i + 1..];
    }
    if let Some(j) = slice.find('}') {
        slice = &slice[..j];
    }
    for part in slice.split(',') {
        if let Some((ip, sec)) = nft_element_timeout(part) {
            out.insert(ip, sec);
        }
    }
    out
}

fn nft_element_timeout(part: &str) -> Option<(String, i64)> {
    let mut part = part.trim().trim_end_matches('}').trim().trim_matches(',');
    if part.is_empty() {
        return None;
    }
    let mut sec: i64 = -1;
    if let Some(i) = part.find(" expires ") {
        sec = parse_nft_duration(&part[i + " expires ".len()..]);
        part = part[..i].trim();
    }
    if let Some(i) = part.find(" timeout ") {
        if sec < 0 {
            sec = parse_nft_duration(&part[i + " timeout ".len()..]);
        }
        part = part[..i].trim();
    }
    let ip = normalize_protection_ip(part)?;
    Some((ip, sec))
}

pub fn parse_nft_duration(raw: &str) -> i64 {
    let tok = raw
        .trim()
        .split(|c: char| c.is_whitespace())
        .next()
        .unwrap_or("");
    let chars: Vec<char> = tok.chars().collect();
    let mut total: i64 = 0;
    let mut num: i64 = 0;
    let mut has_num = false;
    let mut i = 0;
    while i < chars.len() {
        let r = chars[i];
        if r.is_ascii_digit() {
            num = num * 10 + (r as u8 - b'0') as i64;
            has_num = true;
            i += 1;
            continue;
        }
        if has_num {
            match r {
                'd' => total += num * 86400,
                'h' => total += num * 3600,
                'm' => {
                    if chars.get(i + 1) == Some(&'s') {
                        i += 1;
                    } else {
                        total += num * 60;
                    }
                }
                's' => total += num,
                _ => {}
            }
            num = 0;
            has_num = false;
        }
        i += 1;
    }
    total
}

pub fn parse_protection_counters(raw: &str) -> Vec<ProtectionNflogSample> {
    let now = crate::protocol::v2::format_rfc3339_nano(Utc::now());
    let mut out = Vec::new();
    for line in raw.lines() {
        let trim = line.trim();
        if !trim.contains("counter packets") {
            continue;
        }
        let port = trim
            .find("tcp dport ")
            .and_then(|i| trim[i + "tcp dport ".len()..].split_whitespace().next())
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        let packets = trim
            .find("counter packets ")
            .and_then(|i| trim[i + "counter packets ".len()..].split_whitespace().next())
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        if packets <= 0 {
            continue;
        }
        out.push(ProtectionNflogSample {
            at: now.clone(),
            ip: String::new(),
            dport: port,
            proto: "tcp".to_string(),
            prefix: format!("lp-prot counter {packets}"),
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

pub fn find_protection_policy<'a>(
    cfg: &'a ProtectionConfig,
    id: &str,
) -> Option<&'a ProtectionPolicy> {
    let id = id.trim();
    if id.is_empty() {
        return None;
    }
    cfg.policies.iter().find(|p| p.id == id)
}

pub fn peek_protection_reports() -> Vec<ProtectionReportParams> {
    report_queue_clone()
}

pub fn ack_protection_reports(n: usize) {
    if n == 0 {
        return;
    }
    let _guard = op_mu().lock().unwrap();
    report_queue_ack(n);
    let mut state = load_protection();
    let _ = save_protection(&mut state);
}

fn should_skip_protection_apply(state: &PersistedProtection, cfg: &ProtectionConfig) -> bool {
    if cfg.revision == 0 {
        return false;
    }
    state.config_applied_revision == cfg.revision
        && protection_config_unchanged(&state.config, cfg)
}

fn ban_formed_after_revoke(reason: &ProtectionBanReason, rev: &ProtectionRevoke) -> bool {
    let (Some(created), Some(reset)) = (
        parse_protection_time(&reason.created_at),
        parse_protection_time(&rev.reset_at),
    ) else {
        return false;
    };
    created > reset
}

fn reason_newer_than_unban(reason: &ProtectionBanReason, rev: u64, reset_at: &str) -> bool {
    if reason.observed_revision > rev {
        return true;
    }
    if let (Some(created), Some(reset)) = (
        parse_protection_time(&reason.created_at),
        parse_protection_time(reset_at),
    ) {
        if created > reset {
            return true;
        }
    }
    false
}

fn protection_config_unchanged(prev: &ProtectionConfig, next: &ProtectionConfig) -> bool {
    let mut a = prev.clone();
    let mut b = next.clone();
    a.counter_reset_at.clear();
    b.counter_reset_at.clear();
    a == b
}

pub fn clean_linux_path(path: &str) -> String {
    let mut p = path.replace('\\', "/").trim().to_string();
    if p.is_empty() || p.contains("://") {
        return String::new();
    }
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    if p.contains("/../") || p.starts_with("../") || p.ends_with("/..") {
        return String::new();
    }
    p
}

pub fn protection_preview_path_allowed(
    state: &PersistedProtection,
    source_id: &str,
    path: &str,
) -> bool {
    let path_trim = path.trim();
    let source_id = source_id.trim();
    if is_protection_journal_path(path_trim) {
        for src in &state.config.sources {
            if !source_id.is_empty() && src.id == source_id {
                return is_protection_journal_path(&src.path);
            }
            if source_id.is_empty() && is_protection_journal_path(&src.path) {
                return true;
            }
        }
        return source_id.is_empty();
    }
    let clean = clean_linux_path(path_trim);
    if clean.is_empty() || !clean.starts_with('/') {
        return false;
    }
    for src in &state.config.sources {
        let src_path = clean_linux_path(&src.path);
        if !source_id.is_empty() && src.id == source_id {
            return src_path == clean;
        }
        if source_id.is_empty() && src_path == clean {
            return true;
        }
    }
    if !source_id.is_empty() {
        return false;
    }
    clean.starts_with("/var/log/")
}

pub fn skip_protection_inet_table(table: &str) -> bool {
    table.trim().eq_ignore_ascii_case(PROTECTION_NFT_TABLE)
}
