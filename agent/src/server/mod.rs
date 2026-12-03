pub mod auth;
pub mod basic_info;
pub mod decode_output;
#[path = "firewall.rs"]
pub mod firewall_rpc;
pub mod mcp;
pub mod nodemgt_hook;
pub mod ping;
#[path = "protection.rs"]
pub mod protection_rpc;
pub mod route;
pub mod runtime_config;
pub mod runtime_config_delivery;
pub mod task;
pub mod v2_http;
pub mod v2_rpc;
pub mod websocket;

use std::sync::{Mutex, OnceLock};

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::firewall;
use crate::protocol::v2;
use crate::tasklog::TaskLog;
use crate::ws::SafeConn;

pub use basic_info::{
    do_runtime_config_state_upload_works, do_upload_basic_info_works, update_basic_info,
};
pub use websocket::establish_websocket_connection;

static LIVE_WS: OnceLock<Mutex<Option<SafeConn>>> = OnceLock::new();

fn live_ws_lock() -> &'static Mutex<Option<SafeConn>> {
    LIVE_WS.get_or_init(|| Mutex::new(None))
}

pub fn set_live_websocket(conn: SafeConn) {
    *live_ws_lock().lock().unwrap() = Some(conn);
}

pub fn clear_live_websocket(conn: &SafeConn) {
    let mut guard = live_ws_lock().lock().unwrap();
    if let Some(ref current) = *guard {
        if current.ptr_eq(conn) {
            *guard = None;
        }
    }
}

pub fn live_control_plane_peer() -> String {
    let guard = live_ws_lock().lock().unwrap();
    guard
        .as_ref()
        .and_then(|c| c.remote_addr())
        .map(|a| a.to_string())
        .unwrap_or_default()
}

pub fn set_task_log(log: TaskLog) {
    task::set_task_log(Some(log));
}

/// B5 hook: restores persisted firewall rules before auto-update.
pub fn restore_persisted_firewall() {
    firewall::set_control_plane_peer(live_control_plane_peer);
    if let Err(err) = firewall::restore_persisted() {
        eprintln!("firewall restore: {err}");
    }
}

/// B5 hook: watches owned firewall rules for drift and flushes protection reports.
pub async fn watch_persisted_firewall() {
    firewall::set_control_plane_peer(live_control_plane_peer);
    tokio::spawn(protection_rpc::flush_protection_reports_loop());
    firewall::watch_owned().await;
}

/// B4: recovers unacked finished/interrupted tasks from tasklog on startup.
pub fn start_task_recovery() {
    task::start_task_recovery();
}

pub fn stop_task_recovery() {
    task::stop_task_recovery();
}

/// B3: starts Go `nodemgt-runner` child process and IPC bridge.
pub async fn start_nodemgt_runtime(config_file: &str) {
    nodemgt_hook::start_nodemgt_runtime(config_file).await;
}

pub fn stop_nodemgt_runtime() {
    nodemgt_hook::stop_nodemgt_runtime();
}

pub(crate) async fn nodemgt_handle_control(params: Option<&Value>, event_id: &str) -> Option<bool> {
    nodemgt_hook::nodemgt_handle_control(params, event_id).await
}

/// Helper used by task execution and auth tests to report a task result over v2 RPC.
pub async fn upload_task_result(
    task_id: &str,
    result: &str,
    exit_code: i32,
    finished_at: DateTime<Utc>,
    status: &str,
) {
    let _ = task::upload_task_result_bool(task_id, result, exit_code, finished_at, status).await;
}

pub(crate) async fn accept_task(task_id: &str) -> (bool, bool) {
    task::accept_task(task_id).await
}

pub(crate) async fn execute_accepted_task(task_id: String, command: String) {
    task::execute_accepted_task(task_id, command).await;
}

pub(crate) async fn accept_mcp_exec(params: &v2::MCPExecParams) -> (bool, bool) {
    mcp::accept_mcp_exec(params).await
}

pub(crate) async fn execute_mcp_exec(params: v2::MCPExecParams) {
    mcp::execute_mcp_exec(params).await;
}

pub(crate) fn cancel_mcp_operation(operation_id: &str) -> bool {
    mcp::cancel_mcp_operation(operation_id)
}

pub(crate) fn renew_mcp_lease(lease_id: &str, deadline: &str) {
    mcp::renew_mcp_lease(lease_id, deadline);
}

pub(crate) fn revoke_mcp_lease(lease_id: &str) {
    mcp::revoke_mcp_lease(lease_id);
}

pub(crate) async fn accept_mcp_file(params: &v2::MCPFileParams) -> (bool, bool) {
    mcp::accept_mcp_file(params).await
}

pub(crate) async fn execute_mcp_file(params: v2::MCPFileParams) {
    mcp::execute_mcp_file(params).await;
}

pub(crate) async fn new_ping_task(
    conn: Option<SafeConn>,
    task_id: u64,
    ping_type: String,
    target: String,
) {
    ping::new_ping_task(conn, task_id, ping_type, target).await;
}

pub(crate) async fn new_route_task(conn: Option<SafeConn>, params: v2::RouteParams) {
    route::new_route_task(conn, params).await;
}

pub(crate) fn process_firewall_event(
    conn: Option<SafeConn>,
    method: &str,
    params: Option<&Value>,
) -> bool {
    firewall_rpc::process_firewall_event(conn, method, params)
}

pub(crate) fn process_protection_event(
    conn: Option<SafeConn>,
    method: &str,
    params: Option<&Value>,
) -> bool {
    protection_rpc::process_protection_event(conn, method, params)
}
