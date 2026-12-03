use serde::Deserialize;
use serde_json::{Map, Value};

use crate::monitoring::netstatic;
use crate::monitoring::unit as monitoring;
use crate::protocol::v2;
use crate::runtimeconfig;
use crate::server::basic_info::try_upload_data_inner;
use crate::server::runtime_config_delivery::{
    applied_runtime_config_revision, process_runtime_config,
};
use crate::server::v2_rpc::{parse_v2_response, RpcError};
use crate::utils;

#[derive(Debug, Default, Deserialize)]
struct RuntimeConfigEnvelope {
    #[serde(default)]
    config: Option<v2::ConfigParams>,
    #[serde(default)]
    request_config_state: bool,
}

pub async fn process_basic_info_response(body: &[u8]) -> Result<(), RpcError> {
    process_basic_info_response_inner(body, true).await
}

pub(crate) async fn process_basic_info_response_inner(
    body: &[u8],
    allow_state_followup: bool,
) -> Result<(), RpcError> {
    let response = parse_v2_response(body)?;
    let Some(result) = response.result else {
        return Ok(());
    };
    let envelope: RuntimeConfigEnvelope = v2::bind_result(&result)
        .map_err(|e| RpcError::V2Protocol(format!("failed to parse runtime config: {e}")))?;
    let Some(cfg) = envelope.config else {
        if envelope.request_config_state && allow_state_followup {
            let mut map = Map::new();
            map.insert(
                "month_rotate".to_string(),
                Value::from(runtimeconfig::month_rotate_day()),
            );
            map.insert(
                "month_rotate_time".to_string(),
                Value::from(runtimeconfig::month_rotate_time()),
            );
            map.insert(
                "month_rotate_timezone".to_string(),
                Value::from(runtimeconfig::month_rotate_timezone()),
            );
            return try_upload_data_inner(map, false).await;
        }
        return Ok(());
    };
    process_runtime_config(cfg, "");
    Ok(())
}

pub fn current_runtime_config_params() -> v2::ConfigParams {
    let state = runtimeconfig::snapshot();
    v2::ConfigParams {
        revision: applied_runtime_config_revision(),
        month_rotate: Some(state.month_rotate),
        month_rotate_time: Some(state.month_rotate_time),
        month_rotate_timezone: Some(state.month_rotate_timezone),
        interval: Some(state.interval),
        include_nics: Some(state.include_nics),
        exclude_nics: Some(state.exclude_nics),
        include_mountpoints: Some(state.include_mountpoints),
        memory_include_cache: Some(state.memory_include_cache),
        enable_gpu: Some(state.enable_gpu),
    }
}

pub fn apply_runtime_config(config: v2::ConfigParams) -> Result<bool, String> {
    let current = runtimeconfig::snapshot();
    let mut next = current.clone();

    if let Some(day) = config.month_rotate {
        if !(0..=31).contains(&day) {
            return Err("month_rotate must be 0 or a day from 1 to 31".to_string());
        }
        next.month_rotate = day;
    }
    if let Some(ref clock) = config.month_rotate_time {
        next.month_rotate_time = validate_runtime_text("month_rotate_time", clock, 16)?;
        if !next.month_rotate_time.is_empty()
            && utils::parse_reset_clock(&next.month_rotate_time).is_err()
        {
            return Err("month_rotate_time must be HH:MM or HH:MM:SS".to_string());
        }
    }
    if let Some(ref tz) = config.month_rotate_timezone {
        next.month_rotate_timezone = validate_runtime_text("month_rotate_timezone", tz, 64)?;
        if !next.month_rotate_timezone.is_empty()
            && utils::load_timezone(&next.month_rotate_timezone).is_err()
        {
            return Err(format!(
                "unknown month_rotate_timezone {:?}",
                next.month_rotate_timezone
            ));
        }
    }
    if let Some(interval) = config.interval {
        if !(1.0..=3600.0).contains(&interval) {
            return Err("interval must be between 1 and 3600 seconds".to_string());
        }
        next.interval = interval;
    }
    if let Some(ref inc) = config.include_nics {
        next.include_nics = validate_runtime_text("include_nics", inc, 1024)?;
    }
    if let Some(ref exc) = config.exclude_nics {
        next.exclude_nics = validate_runtime_text("exclude_nics", exc, 1024)?;
    }
    if let Some(ref mounts) = config.include_mountpoints {
        next.include_mountpoints = validate_runtime_text("include_mountpoints", mounts, 2048)?;
    }
    if let Some(cache) = config.memory_include_cache {
        next.memory_include_cache = cache;
    }
    if let Some(gpu) = config.enable_gpu {
        next.enable_gpu = gpu;
    }

    if next == current {
        return Ok(false);
    }

    let network_config_changed = next.month_rotate != current.month_rotate
        || next.month_rotate_time != current.month_rotate_time
        || next.month_rotate_timezone != current.month_rotate_timezone
        || next.include_nics != current.include_nics
        || next.exclude_nics != current.exclude_nics;

    if network_config_changed {
        netstatic::set_reset_clock(
            next.month_rotate,
            &next.month_rotate_time,
            &next.month_rotate_timezone,
        );
        if next.month_rotate == 0 {
            netstatic::stop().map_err(|e| format!("stop network statistics: {e}"))?;
        } else {
            netstatic::start_or_continue()
                .map_err(|e| format!("start network statistics: {e}"))?;
            let nics = monitoring::interface_list_for_filters(&next.include_nics, &next.exclude_nics)
                .map_err(|e| format!("list network interfaces: {e}"))?;
            netstatic::set_new_config(netstatic::NetStaticConfig {
                nics: Some(nics),
                ..Default::default()
            })
                .map_err(|e| format!("configure network statistics: {e}"))?;
        }
    }

    runtimeconfig::set(next.clone());
    eprintln!(
        "Applied Lite runtime config: interval={}s month_rotate={} time={} tz={}",
        next.interval, next.month_rotate, next.month_rotate_time, next.month_rotate_timezone
    );
    Ok(true)
}

fn validate_runtime_text(field: &str, value: &str, max_length: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.len() > max_length {
        return Err(format!("{field} is too long"));
    }
    if trimmed.contains(['\0', '\r', '\n']) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(trimmed.to_string())
}
