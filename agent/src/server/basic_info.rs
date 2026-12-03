use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use http::StatusCode;
use serde_json::{Map, Value};
use tokio::sync::Notify;

use crate::cmd::flags;
use crate::monitoring::unit as monitoring;
use crate::protocol::v2;
use crate::server::runtime_config::{
    current_runtime_config_params, process_basic_info_response_inner,
};
use crate::server::runtime_config_delivery::{
    clear_pending_config_result, snapshot_pending_config_result,
};
use crate::server::v2_http::post_v2_jsonrpc;
use crate::server::v2_rpc::RpcError;
use crate::update;
use crate::utils;

pub const ADDRESS_WATCH_EVERY: Duration = Duration::from_secs(30);

struct UploadSignal {
    pending: AtomicBool,
    notify: Notify,
}

impl UploadSignal {
    fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn request(&self) {
        self.pending.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub(crate) fn drain(&self) {
        self.pending.store(false, Ordering::Release);
    }

    async fn wait(&self) {
        loop {
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            let fut = self.notify.notified();
            tokio::pin!(fut);
            fut.as_mut().enable();
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            fut.await;
        }
    }
}

static RUNTIME_CONFIG_STATE_UPLOAD_REQUESTS: OnceLock<UploadSignal> = OnceLock::new();

fn upload_signal() -> &'static UploadSignal {
    RUNTIME_CONFIG_STATE_UPLOAD_REQUESTS.get_or_init(UploadSignal::new)
}

pub fn drain_runtime_config_upload_requests() {
    upload_signal().drain();
}

pub async fn do_upload_basic_info_works() {
    tokio::spawn(watch_host_addresses());
    let minutes = flags::global().info_report_interval.max(1) as u64;
    let mut ticker = tokio::time::interval(Duration::from_secs(minutes * 60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip immediate first tick to match Go time.NewTicker.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if let Err(err) = upload_basic_info().await {
            eprintln!("Error uploading basic info: {err}");
        }
    }
}

async fn watch_host_addresses() {
    let mut ticker = tokio::time::interval(ADDRESS_WATCH_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut last4 = String::new();
    let mut last6 = String::new();
    loop {
        let (next4, next6, _) = tokio::task::spawn_blocking(monitoring::get_ip_address)
            .await
            .unwrap_or_default();
        if addresses_changed(&last4, &last6, &next4, &next6) {
            if let Err(err) = upload_basic_info().await {
                eprintln!("Error uploading address change: {err}");
            } else {
                last4 = next4;
                last6 = next6;
            }
        }
        ticker.tick().await;
    }
}

pub fn addresses_changed(prev4: &str, prev6: &str, next4: &str, next6: &str) -> bool {
    prev4.trim() != next4.trim() || prev6.trim() != next6.trim()
}

pub async fn update_basic_info() {
    if let Err(err) = upload_basic_info().await {
        eprintln!("Error uploading basic info: {err}");
    } else {
        eprintln!("Basic info uploaded successfully");
    }
}

pub async fn do_runtime_config_state_upload_works() {
    loop {
        upload_signal().wait().await;
        if let Err(err) = upload_basic_info().await {
            eprintln!("Error uploading runtime config state: {err}");
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                request_runtime_config_state_upload();
            });
        }
    }
}

pub fn request_runtime_config_state_upload() {
    upload_signal().request();
}

pub async fn upload_basic_info() -> Result<(), RpcError> {
    let map = tokio::task::spawn_blocking(build_basic_info_map)
        .await
        .map_err(|e| RpcError::Transport(format!("build basic info task failed: {e}")))?;
    try_upload_data(map).await
}

pub fn build_basic_info_map() -> Map<String, Value> {
    let cpu = monitoring::cpu_static_info();
    let osname = monitoring::cached_os_name();
    let kernel_version = monitoring::cached_kernel_version();
    let (ipv4, ipv6, _) = monitoring::get_ip_address();

    let mut map = Map::new();
    map.insert("cpu_name".to_string(), Value::from(cpu.cpu_name));
    map.insert("cpu_cores".to_string(), Value::from(cpu.cpu_cores));
    map.insert(
        "cpu_physical_cores".to_string(),
        Value::from(cpu.cpu_physical_cores),
    );
    map.insert("arch".to_string(), Value::from(cpu.cpu_architecture));
    map.insert("os".to_string(), Value::from(osname));
    map.insert("kernel_version".to_string(), Value::from(kernel_version));
    map.insert("ipv4".to_string(), Value::from(ipv4));
    map.insert("ipv6".to_string(), Value::from(ipv6));
    map.insert("mem_total".to_string(), Value::from(monitoring::ram().total));
    map.insert(
        "swap_total".to_string(),
        Value::from(monitoring::swap().total),
    );
    map.insert(
        "disk_total".to_string(),
        Value::from(monitoring::disk().total),
    );
    map.insert(
        "gpu_name".to_string(),
        Value::from(monitoring::cached_gpu_name()),
    );
    map.insert(
        "virtualization".to_string(),
        Value::from(monitoring::cached_virtualized()),
    );
    map.insert("version".to_string(), Value::from(update::CURRENT_VERSION));
    map.insert("remote_protocol".to_string(), Value::from(2));
    map.insert(
        "remote_control_enabled".to_string(),
        Value::from(flags::remote_control_enabled()),
    );
    // mcp_full is advertised on pull, not basic info: 2.3.2 Lite updates
    // every map key as a column and would reject the whole report.
    map
}

pub fn try_upload_data(
    data: Map<String, Value>,
) -> Pin<Box<dyn Future<Output = Result<(), RpcError>> + Send>> {
    try_upload_data_inner(data, true)
}

pub(crate) fn try_upload_data_inner(
    data: Map<String, Value>,
    allow_state_followup: bool,
) -> Pin<Box<dyn Future<Output = Result<(), RpcError>> + Send>> {
    Box::pin(try_upload_data_v2(data, allow_state_followup))
}

async fn try_upload_data_v2(
    data: Map<String, Value>,
    allow_state_followup: bool,
) -> Result<(), RpcError> {
    let sent_config_result = snapshot_pending_config_result();
    let payload = v2::build_basic_info_payload(
        data,
        current_runtime_config_params(),
        sent_config_result.clone(),
        utils::go_os(),
    );
    let (status, resp_body) = post_v2_jsonrpc(&payload, Duration::from_secs(30)).await?;
    let message = String::from_utf8_lossy(&resp_body).into_owned();
    if status != StatusCode::OK.as_u16() {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string();
        return Err(RpcError::HttpStatus {
            status_code: status,
            status: reason,
            body: message,
        });
    }
    if !resp_body.iter().all(|b| b.is_ascii_whitespace()) {
        process_basic_info_response_inner(&resp_body, allow_state_followup).await?;
    }
    clear_pending_config_result(sent_config_result.as_ref());
    Ok(())
}
