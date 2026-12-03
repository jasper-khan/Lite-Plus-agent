use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::protocol::v2;
use crate::server::basic_info::request_runtime_config_state_upload;
use crate::server::runtime_config::apply_runtime_config;

pub const CONFIG_RESULT_ERROR_LIMIT: usize = 512;

static RUNTIME_CONFIG_APPLY_MU: OnceLock<Mutex<()>> = OnceLock::new();
static PROCESSED_CONFIG_REVISION: AtomicU64 = AtomicU64::new(0);
static APPLIED_CONFIG_REVISION: AtomicU64 = AtomicU64::new(0);
static PENDING_CONFIG_RESULT: OnceLock<Mutex<Option<v2::ConfigResultParams>>> = OnceLock::new();

fn apply_mu() -> &'static Mutex<()> {
    RUNTIME_CONFIG_APPLY_MU.get_or_init(|| Mutex::new(()))
}

fn pending_lock() -> &'static Mutex<Option<v2::ConfigResultParams>> {
    PENDING_CONFIG_RESULT.get_or_init(|| Mutex::new(None))
}

pub fn reset_runtime_config_delivery_for_test() {
    PROCESSED_CONFIG_REVISION.store(0, Ordering::SeqCst);
    APPLIED_CONFIG_REVISION.store(0, Ordering::SeqCst);
    *pending_lock().lock().unwrap() = None;
}

pub fn process_runtime_config(config: v2::ConfigParams, event_id: &str) -> bool {
    let _guard = apply_mu().lock().unwrap();

    if config.revision > 0 && config.revision <= PROCESSED_CONFIG_REVISION.load(Ordering::Acquire) {
        return true;
    }

    let revision = config.revision;
    let res = apply_runtime_config(config);
    if revision == 0 {
        match res {
            Err(err) => {
                eprintln!("failed to apply unversioned runtime config: {err}");
                return false;
            }
            Ok(changed) => {
                if changed {
                    request_runtime_config_state_upload();
                }
                return true;
            }
        }
    }

    PROCESSED_CONFIG_REVISION.store(revision, Ordering::Release);
    let mut result = v2::ConfigResultParams {
        revision,
        event_id: event_id.to_string(),
        status: "applied".to_string(),
        error: String::new(),
    };
    match res {
        Err(err) => {
            result.status = "failed".to_string();
            result.error = sanitize_config_result_error(&err);
            eprintln!("failed to apply runtime config revision {revision}: {err}");
        }
        Ok(_) => {
            APPLIED_CONFIG_REVISION.store(revision, Ordering::Release);
        }
    }
    set_pending_config_result(result);
    request_runtime_config_state_upload();
    true
}

pub fn applied_runtime_config_revision() -> u64 {
    APPLIED_CONFIG_REVISION.load(Ordering::Acquire)
}

pub fn sanitize_config_result_error(message: &str) -> String {
    let mut cleaned: String = message
        .trim()
        .chars()
        .filter(|&c| c >= '\x20' && c != '\x7f')
        .collect();
    while cleaned.len() > CONFIG_RESULT_ERROR_LIMIT {
        cleaned.pop();
    }
    cleaned
}

pub fn set_pending_config_result(result: v2::ConfigResultParams) {
    let mut guard = pending_lock().lock().unwrap();
    if let Some(ref existing) = *guard {
        if existing.revision > result.revision {
            return;
        }
    }
    *guard = Some(result);
}

pub fn snapshot_pending_config_result() -> Option<v2::ConfigResultParams> {
    pending_lock().lock().unwrap().clone()
}

pub fn clear_pending_config_result(sent: Option<&v2::ConfigResultParams>) {
    let Some(sent) = sent else {
        return;
    };
    let mut guard = pending_lock().lock().unwrap();
    if let Some(ref existing) = *guard {
        if existing.revision == sent.revision
            && existing.status == sent.status
            && existing.event_id == sent.event_id
        {
            *guard = None;
        }
    }
}
