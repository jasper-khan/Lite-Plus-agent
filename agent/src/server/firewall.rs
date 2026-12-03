use serde::Serialize;
use serde_json::Value;

use crate::cmd::flags;
use crate::firewall;
use crate::protocol::v2;
use crate::server::v2_http;
use crate::ws::SafeConn;

pub fn firewall_method_kind(method: &str) -> Option<&'static str> {
    match method {
        v2::METHOD_AGENT_FIREWALL_SNAPSHOT => Some(v2::FIREWALL_KIND_SNAPSHOT),
        v2::METHOD_AGENT_FIREWALL_APPLY => Some(v2::FIREWALL_KIND_APPLY),
        v2::METHOD_AGENT_FIREWALL_ADOPT => Some(v2::FIREWALL_KIND_ADOPT),
        v2::METHOD_AGENT_FIREWALL_INSTALL => Some(v2::FIREWALL_KIND_INSTALL),
        _ => None,
    }
}

pub(crate) fn process_firewall_event(
    conn: Option<SafeConn>,
    method: &str,
    params: Option<&Value>,
) -> bool {
    let Some(kind) = firewall_method_kind(method) else {
        return false;
    };
    let null_val = Value::Null;
    let params_val = params.unwrap_or(&null_val);

    if !flags::remote_control_enabled() {
        let request_id = params_val
            .get("request_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let res = v2::FirewallResultParams {
            request_id,
            kind: kind.to_string(),
            status: v2::FIREWALL_STATUS_ERROR.to_string(),
            error: "remote control is disabled.".to_string(),
            ..Default::default()
        };
        tokio::spawn(async move {
            report_firewall_result(conn, res).await;
        });
        return true;
    }

    match method {
        v2::METHOD_AGENT_FIREWALL_SNAPSHOT => {
            let p: v2::FirewallSnapshotParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("bad firewall snapshot params: {err}");
                    return true;
                }
            };
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(firewall::snapshot)
                    .await
                    .unwrap_or_else(|e| v2::FirewallResultParams {
                        status: v2::FIREWALL_STATUS_ERROR.to_string(),
                        error: e.to_string(),
                        ..Default::default()
                    });
                report_firewall_result(
                    conn,
                    with_request(res, &p.request_id, v2::FIREWALL_KIND_SNAPSHOT),
                )
                .await;
            });
            true
        }
        v2::METHOD_AGENT_FIREWALL_APPLY => {
            let p: v2::FirewallApplyParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("bad firewall apply params: {err}");
                    return true;
                }
            };
            tokio::spawn(async move {
                let req_id = p.request_id;
                let intent = p.intent;
                let holes = p.listen_holes;
                let res = tokio::task::spawn_blocking(move || firewall::apply(intent, holes))
                    .await
                    .unwrap_or_else(|e| v2::FirewallResultParams {
                        status: v2::FIREWALL_STATUS_ERROR.to_string(),
                        error: e.to_string(),
                        ..Default::default()
                    });
                report_firewall_result(conn, with_request(res, &req_id, v2::FIREWALL_KIND_APPLY))
                    .await;
            });
            true
        }
        v2::METHOD_AGENT_FIREWALL_ADOPT => {
            let p: v2::FirewallAdoptParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("bad firewall adopt params: {err}");
                    return true;
                }
            };
            tokio::spawn(async move {
                let req_id = p.request_id;
                let keys = p.keys;
                let res = tokio::task::spawn_blocking(move || firewall::adopt(keys))
                    .await
                    .unwrap_or_else(|e| v2::FirewallResultParams {
                        status: v2::FIREWALL_STATUS_ERROR.to_string(),
                        error: e.to_string(),
                        ..Default::default()
                    });
                report_firewall_result(conn, with_request(res, &req_id, v2::FIREWALL_KIND_ADOPT))
                    .await;
            });
            true
        }
        v2::METHOD_AGENT_FIREWALL_INSTALL => {
            let p: v2::FirewallInstallParams = match v2::bind_params(params_val) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("bad firewall install params: {err}");
                    return true;
                }
            };
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(firewall::install_nftables)
                    .await
                    .unwrap_or_else(|e| v2::FirewallResultParams {
                        status: v2::FIREWALL_STATUS_ERROR.to_string(),
                        error: e.to_string(),
                        ..Default::default()
                    });
                report_firewall_result(
                    conn,
                    with_request(res, &p.request_id, v2::FIREWALL_KIND_INSTALL),
                )
                .await;
            });
            true
        }
        _ => false,
    }
}

pub fn with_request(
    mut result: v2::FirewallResultParams,
    request_id: &str,
    kind: &str,
) -> v2::FirewallResultParams {
    result.request_id = request_id.to_string();
    if result.kind.is_empty() {
        result.kind = kind.to_string();
    }
    result
}

pub(crate) async fn report_v2_result<T: Serialize>(
    conn: Option<SafeConn>,
    method: &str,
    params: &T,
    err_prefix: &str,
) {
    let payload = serde_json::json!({
        "jsonrpc": v2::VERSION,
        "method": method,
        "params": params,
    });
    if let Some(c) = conn {
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            if c.write_text(bytes).await.is_ok() {
                return;
            }
        }
    }
    if let Err(err) = v2_http::post_v2_rpc(&payload).await {
        eprintln!("{err_prefix}: {err}");
    }
}

pub async fn report_firewall_result(conn: Option<SafeConn>, result: v2::FirewallResultParams) {
    report_v2_result(
        conn,
        v2::METHOD_AGENT_FIREWALL_RESULT,
        &result,
        "failed to upload firewall result",
    )
    .await;
}
