use std::sync::OnceLock;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{mpsc, Mutex};

use crate::cmd::flags;
use crate::firewall;
use crate::protocol::v2;
use crate::server::firewall_rpc::report_v2_result;
use crate::server::v2_http;
use crate::ws::SafeConn;

type ProtectionJob = Box<dyn FnOnce() + Send + 'static>;

static PROTECTION_CMD_TX: OnceLock<mpsc::Sender<ProtectionJob>> = OnceLock::new();
static FLUSH_REPORT_MU: OnceLock<Mutex<()>> = OnceLock::new();

fn protection_cmd_tx() -> &'static mpsc::Sender<ProtectionJob> {
    PROTECTION_CMD_TX.get_or_init(|| {
        let (tx, mut rx) = mpsc::channel::<ProtectionJob>(32);
        std::thread::spawn(move || {
            while let Some(job) = rx.blocking_recv() {
                job();
            }
        });
        tx
    })
}

fn flush_report_mu() -> &'static Mutex<()> {
    FLUSH_REPORT_MU.get_or_init(|| Mutex::new(()))
}

pub fn protection_method_kind(method: &str) -> Option<&'static str> {
    match method {
        v2::METHOD_AGENT_PROTECTION_PRECHECK => Some(v2::PROTECTION_KIND_PRECHECK),
        v2::METHOD_AGENT_PROTECTION_UPGRADE => Some(v2::PROTECTION_KIND_UPGRADE),
        v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG => Some(v2::PROTECTION_KIND_APPLY_CONFIG),
        v2::METHOD_AGENT_PROTECTION_BAN => Some(v2::PROTECTION_KIND_BAN),
        v2::METHOD_AGENT_PROTECTION_UNBAN => Some(v2::PROTECTION_KIND_UNBAN),
        v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT => Some(v2::PROTECTION_KIND_GROUP_SNAPSHOT),
        v2::METHOD_AGENT_PROTECTION_PREVIEW => Some(v2::PROTECTION_KIND_PREVIEW),
        _ => None,
    }
}

pub(crate) fn process_protection_event(
    conn: Option<SafeConn>,
    method: &str,
    params: Option<&Value>,
) -> bool {
    let Some(kind) = protection_method_kind(method) else {
        return false;
    };
    let null_val = Value::Null;
    let params_val = params.unwrap_or(&null_val);

    if !flags::remote_control_enabled() {
        let res = v2::ProtectionResultParams {
            request_id: protection_params_request_id(params_val),
            kind: kind.to_string(),
            status: v2::PROTECTION_STATUS_ERROR.to_string(),
            error: "remote control is disabled.".to_string(),
            ..Default::default()
        };
        spawn_report_protection_result(conn, res);
        return true;
    }

    match method {
        v2::METHOD_AGENT_PROTECTION_PRECHECK => {
            let p: v2::ProtectionRequest = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_PRECHECK,
                        &err,
                    );
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_PRECHECK,
                Box::new(move || {
                    let res = with_protection_request(
                        firewall::protection_precheck(),
                        &p.request_id,
                        v2::PROTECTION_KIND_PRECHECK,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        v2::METHOD_AGENT_PROTECTION_UPGRADE => {
            let p: v2::ProtectionUpgradeParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_UPGRADE,
                        &err,
                    );
                    return true;
                }
            };
            tokio::spawn(async move {
                let op_id = p.op_id;
                let req_id = p.request_id;
                let res = tokio::task::spawn_blocking(move || firewall::protection_upgrade(&op_id))
                    .await
                    .unwrap_or_else(|e| v2::ProtectionResultParams {
                        status: v2::PROTECTION_STATUS_ERROR.to_string(),
                        error: e.to_string(),
                        ..Default::default()
                    });
                report_protection_result(
                    conn,
                    with_protection_request(res, &req_id, v2::PROTECTION_KIND_UPGRADE),
                )
                .await;
            });
            true
        }
        v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG => {
            let p: v2::ProtectionApplyConfigParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_APPLY_CONFIG,
                        &err,
                    );
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_APPLY_CONFIG,
                Box::new(move || {
                    let res = with_protection_request(
                        firewall::apply_protection_config(p.config),
                        &p.request_id,
                        v2::PROTECTION_KIND_APPLY_CONFIG,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        v2::METHOD_AGENT_PROTECTION_BAN => {
            let p: v2::ProtectionBanParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(conn, params_val, v2::PROTECTION_KIND_BAN, &err);
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_BAN,
                Box::new(move || {
                    let res = with_protection_request(
                        firewall::protection_ban(p.reason, p.observed_revision),
                        &p.request_id,
                        v2::PROTECTION_KIND_BAN,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        v2::METHOD_AGENT_PROTECTION_UNBAN => {
            let p: v2::ProtectionUnbanParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_UNBAN,
                        &err,
                    );
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_UNBAN,
                Box::new(move || {
                    let rid = p.request_id.clone();
                    let res = with_protection_request(
                        firewall::protection_unban(p),
                        &rid,
                        v2::PROTECTION_KIND_UNBAN,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT => {
            let p: v2::ProtectionGroupSnapshotParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_GROUP_SNAPSHOT,
                        &err,
                    );
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_GROUP_SNAPSHOT,
                Box::new(move || {
                    let res = with_protection_request(
                        firewall::apply_protection_group_snapshot(p.snapshot),
                        &p.request_id,
                        v2::PROTECTION_KIND_GROUP_SNAPSHOT,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        v2::METHOD_AGENT_PROTECTION_PREVIEW => {
            let p: v2::ProtectionPreviewParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    report_protection_param_error(
                        conn,
                        params_val,
                        v2::PROTECTION_KIND_PREVIEW,
                        &err,
                    );
                    return true;
                }
            };
            let req_id = p.request_id.clone();
            enqueue_or_reject(
                conn.clone(),
                &req_id,
                v2::PROTECTION_KIND_PREVIEW,
                Box::new(move || {
                    let rid = p.request_id.clone();
                    let res = with_protection_request(
                        firewall::protection_preview(p),
                        &rid,
                        v2::PROTECTION_KIND_PREVIEW,
                    );
                    spawn_report_protection_result(conn, res);
                }),
            )
        }
        _ => false,
    }
}

fn enqueue_or_reject(
    conn: Option<SafeConn>,
    request_id: &str,
    kind: &str,
    job: ProtectionJob,
) -> bool {
    let handle = tokio::runtime::Handle::try_current().ok();
    let wrapped: ProtectionJob = match handle {
        Some(h) => Box::new(move || {
            let _enter = h.enter();
            job();
        }),
        None => job,
    };
    if protection_cmd_tx().try_send(wrapped).is_ok() {
        return true;
    }
    spawn_report_protection_result(
        conn,
        v2::ProtectionResultParams {
            request_id: request_id.to_string(),
            kind: kind.to_string(),
            status: v2::PROTECTION_STATUS_ERROR.to_string(),
            error: "protection command queue full".to_string(),
            ..Default::default()
        },
    );
    true
}

fn protection_params_request_id(params: &Value) -> String {
    params
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn report_protection_param_error(
    conn: Option<SafeConn>,
    params: &Value,
    kind: &str,
    err: &dyn std::fmt::Display,
) {
    eprintln!("bad protection {kind} params: {err}");
    spawn_report_protection_result(
        conn,
        v2::ProtectionResultParams {
            request_id: protection_params_request_id(params),
            kind: kind.to_string(),
            status: v2::PROTECTION_STATUS_ERROR.to_string(),
            error: "invalid params".to_string(),
            ..Default::default()
        },
    );
}

pub fn with_protection_request(
    mut result: v2::ProtectionResultParams,
    request_id: &str,
    kind: &str,
) -> v2::ProtectionResultParams {
    result.request_id = request_id.to_string();
    if result.kind.is_empty() {
        result.kind = kind.to_string();
    }
    result
}

fn spawn_report_protection_result(conn: Option<SafeConn>, result: v2::ProtectionResultParams) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            report_protection_result(conn, result).await;
        });
    }
}

pub async fn report_protection_result(conn: Option<SafeConn>, result: v2::ProtectionResultParams) {
    report_v2_result(
        conn,
        v2::METHOD_AGENT_PROTECTION_RESULT,
        &result,
        "failed to upload protection result",
    )
    .await;
}

pub async fn flush_protection_reports(conn: Option<SafeConn>) {
    let _guard = flush_report_mu().lock().await;
    let reports = firewall::peek_protection_reports();
    if reports.is_empty() {
        return;
    }
    let mut sent = 0usize;
    for report in reports {
        let payload = serde_json::json!({
            "jsonrpc": v2::VERSION,
            "method": v2::METHOD_AGENT_PROTECTION_REPORT,
            "params": report,
        });
        if let Err(err) = send_protection_report(conn.as_ref(), &payload).await {
            eprintln!("failed to upload protection report: {err}");
            if sent > 0 {
                let _ = tokio::task::spawn_blocking(move || firewall::ack_protection_reports(sent))
                    .await;
            }
            return;
        }
        sent += 1;
    }
    if sent > 0 {
        let _ = tokio::task::spawn_blocking(move || firewall::ack_protection_reports(sent)).await;
    }
}

async fn send_protection_report(conn: Option<&SafeConn>, payload: &Value) -> Result<(), String> {
    if let Some(c) = conn {
        if let Ok(bytes) = serde_json::to_vec(payload) {
            if c.write_text(bytes).await.is_ok() {
                return Ok(());
            }
        }
    }
    v2_http::post_v2_rpc(payload)
        .await
        .map_err(|e| e.to_string())
}

pub async fn flush_protection_reports_loop() {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        flush_protection_reports(None).await;
    }
}
