use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::HeaderMap;
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request as WsReq, Response as WsResp};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::protocol::v2;
use lite_plus_agent::runtimeconfig;
use lite_plus_agent::server::auth::{authorize_agent_headers, remote_authorization_header};
use lite_plus_agent::server::basic_info::{
    addresses_changed, build_basic_info_map, drain_runtime_config_upload_requests, try_upload_data,
};
use lite_plus_agent::server::runtime_config::{
    apply_runtime_config, current_runtime_config_params, process_basic_info_response,
};
use lite_plus_agent::server::runtime_config_delivery::{
    applied_runtime_config_revision, clear_pending_config_result, process_runtime_config,
    reset_runtime_config_delivery_for_test, set_pending_config_result,
    snapshot_pending_config_result,
};
use lite_plus_agent::server::upload_task_result;
use lite_plus_agent::server::v2_http::{
    gateway_rejected_compressed_json, post_v2_jsonrpc, post_v2_rpc,
    reset_http_jsonrpc_gzip_blocked_for_test, HTTP_JSONRPC_GZIP_BLOCKED,
};
use lite_plus_agent::server::v2_rpc::{is_http_status, parse_v2_response, RpcError};
use lite_plus_agent::server::websocket::{
    build_websocket_endpoint, connect_websocket, current_v2_pull_capabilities,
    handle_websocket_messages, mark_v2_event_seen, post_v2_request, process_v2_event,
    process_v2_response_events, reset_seen_events_for_test, seen_events_counts_for_test,
    v2_pull_payload, REMOTE_WEBSOCKET_READ_LIMIT, V2_BASE_PULL_CAPABILITIES, V2_SEEN_EVENT_LIMIT,
    WEBSOCKET_HANDSHAKE_ALIVE_WAIT, WEBSOCKET_HEARTBEAT_INTERVAL, WEBSOCKET_PONG_WAIT,
    WEBSOCKET_RECONNECT_DELAY,
};
use lite_plus_agent::ws::{SafeConn, WsStream, WRITE_TIMEOUT};

/// Serializes tests that mutate global `flags`, `runtimeconfig`, or `HTTP_JSONRPC_GZIP_BLOCKED`.
fn test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String, HashMapHeaders, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next()?.to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMapHeaders::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim().to_string();
            if k_lower == "content-length" {
                content_len = v_trim.parse().unwrap_or(0);
            }
            headers.insert(k_lower, v_trim);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, target, headers, body))
}

type HashMapHeaders = std::collections::HashMap<String, String>;

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn test_auth_headers_and_websocket_endpoint() {
    let _guard = test_lock().lock().await;
    let prev = flags::global();
    flags::set_global(Config {
        endpoint: "https://example.com".into(),
        token: "secret-token".into(),
        cf_access_client_id: "access-id".into(),
        cf_access_client_secret: "access-secret".into(),
        ..Config::default()
    });

    let mut headers = HeaderMap::new();
    authorize_agent_headers(&mut headers, "secret-token");
    assert_eq!(headers.get("Authorization").unwrap(), "Bearer secret-token");
    assert_eq!(headers.get("CF-Access-Client-Id").unwrap(), "access-id");
    assert_eq!(headers.get("CF-Access-Client-Secret").unwrap(), "access-secret");

    let remote = remote_authorization_header("agent-token", "remote-session", "remote-ticket");
    assert_eq!(remote.get("X-Lite-Remote-Session").unwrap(), "remote-session");
    assert_eq!(remote.get("X-Lite-Remote-Ticket").unwrap(), "remote-ticket");
    for forbidden in [
        "X-Komari-Remote-Session",
        "X-Komari-Remote-Ticket",
        "X-Komari-Terminal-Session",
        "X-Lite-Terminal-Session",
    ] {
        assert!(remote.get(forbidden).is_none());
    }

    let ws_ep = build_websocket_endpoint();
    let parsed = Url::parse(&ws_ep).unwrap();
    assert!(parsed.query().is_none());
    assert_eq!(parsed.host_str(), Some("example.com"));
    assert_eq!(parsed.path(), "/api/clients/v2/rpc");

    // Scheme normalization avoids wswss:// and wsHTTPS://.
    for (ep, want_scheme) in [
        ("HTTPS://example.com", "wss"),
        ("wss://example.com", "wss"),
        ("ws://example.com", "ws"),
    ] {
        flags::with_global_mut(|c| c.endpoint = ep.into());
        let u = Url::parse(&build_websocket_endpoint()).unwrap();
        assert_eq!(u.scheme(), want_scheme, "ep={ep}");
    }

    flags::set_global(prev);
}

#[tokio::test]
async fn test_cloudflare_access_protected_websocket() {
    let _guard = test_lock().lock().await;
    let prev = flags::global();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let res = tokio_tungstenite::accept_hdr_async(stream, |req: &WsReq, resp: WsResp| {
                    let ok = req.headers().get("authorization").and_then(|v| v.to_str().ok())
                        == Some("Bearer agent-token")
                        && req.headers().get("cf-access-client-id").and_then(|v| v.to_str().ok())
                            == Some("access-id")
                        && req
                            .headers()
                            .get("cf-access-client-secret")
                            .and_then(|v| v.to_str().ok())
                            == Some("access-secret");
                    if !ok {
                        let mut err = ErrorResponse::new(Some("Cloudflare Access denied".into()));
                        *err.status_mut() = http::StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                    Ok(resp)
                })
                .await;
                if let Ok(mut ws) = res {
                    let _ = ws.close(None).await;
                }
            });
        }
    });

    let ws_ep = format!("ws://{addr}/api/clients/v2/rpc");
    flags::set_global(Config {
        endpoint: format!("http://{addr}"),
        token: "agent-token".into(),
        disable_compression: true,
        ..Config::default()
    });
    assert!(connect_websocket(&ws_ep).await.is_err());

    flags::with_global_mut(|c| {
        c.cf_access_client_id = "access-id".into();
        c.cf_access_client_secret = "access-secret".into();
    });
    let conn = connect_websocket(&ws_ep).await.unwrap();
    let _ = conn.close().await;

    let _ = srv.await;
    flags::set_global(prev);
}

#[tokio::test]
async fn test_cloudflare_access_protected_http_flows() {
    let _guard = test_lock().lock().await;
    let prev = flags::global();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicI32::new(0));
    let seen_srv = seen.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..5 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen_c = seen_srv.clone();
            tokio::spawn(async move {
                let Some((_method, target, headers, _body)) = read_http_request(&mut stream).await else {
                    return;
                };
                let ok = headers.get("authorization").map(|s| s.as_str()) == Some("Bearer agent-token")
                    && headers.get("cf-access-client-id").map(|s| s.as_str()) == Some("access-id")
                    && headers.get("cf-access-client-secret").map(|s| s.as_str()) == Some("access-secret");
                if !ok {
                    write_http_response(&mut stream, 403, "Forbidden", "text/plain", b"Cloudflare Access denied").await;
                    return;
                }
                assert!(!target.contains('?'), "query leaked: {target}");
                if target == "/api/clients/v2/rpc" {
                    seen_c.fetch_add(1, Ordering::SeqCst);
                }
                let body = br#"{"jsonrpc":"2.0","id":"access-test","result":{"status":"ok"}}"#;
                write_http_response(&mut stream, 200, "OK", "application/json", body).await;
            });
        }
    });

    flags::set_global(Config {
        endpoint: format!("http://{addr}"),
        token: "agent-token".into(),
        disable_compression: true,
        ..Config::default()
    });
    let mut info = Map::new();
    info.insert("name".into(), Value::from("test"));
    assert!(try_upload_data(info.clone()).await.is_err());

    flags::with_global_mut(|c| {
        c.cf_access_client_id = "access-id".into();
        c.cf_access_client_secret = "access-secret".into();
    });
    try_upload_data(info).await.unwrap();
    upload_task_result("task-id", "ok", 0, Utc::now(), v2::TASK_RESULT_STATUS_FINISHED).await;
    post_v2_rpc(&v2::Request {
        jsonrpc: v2::VERSION.into(),
        id: Some(Value::from("task")),
        method: v2::METHOD_AGENT_TASK_RESULT.into(),
        params: None,
    })
    .await
    .unwrap();
    post_v2_request(&v2::new_request("access-test", v2::METHOD_AGENT_PULL, Value::Null))
        .await
        .unwrap();

    assert_eq!(seen.load(Ordering::SeqCst), 4);
    srv.abort();
    flags::set_global(prev);
}

#[tokio::test]
async fn test_gzip_fallback_and_non_fallback_on_json_unauthorized() {
    let _guard = test_lock().lock().await;
    let prev = flags::global();
    reset_http_jsonrpc_gzip_blocked_for_test();

    // Unit cases for gateway_rejected_compressed_json.
    assert!(gateway_rejected_compressed_json(
        "<html><meta charset=\"utf-8\" /><title>json格式错误</title><div>请传递正确的json参数</div></html>\n".as_bytes()
    ));
    assert!(!gateway_rejected_compressed_json(br#"{"status":"error","message":"Unauthorized."}"#));
    assert!(!gateway_rejected_compressed_json(br#"{"jsonrpc":"2.0","result":{}}"#));
    assert!(!gateway_rejected_compressed_json(b"  "));

    // HTML rejection triggers sticky gzip fallback.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gzip_hits = Arc::new(AtomicI32::new(0));
    let plain_hits = Arc::new(AtomicI32::new(0));
    let (gh, ph) = (gzip_hits.clone(), plain_hits.clone());
    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let (gh, ph) = (gh.clone(), ph.clone());
            tokio::spawn(async move {
                let Some((_m, _t, headers, _b)) = read_http_request(&mut stream).await else {
                    return;
                };
                if headers.get("content-encoding").map(|s| s.as_str()) == Some("gzip") {
                    gh.fetch_add(1, Ordering::SeqCst);
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "text/html; charset=utf-8",
                        "<html><title>json格式错误</title><div>请传递正确的json参数</div></html>\n".as_bytes(),
                    )
                    .await;
                } else {
                    ph.fetch_add(1, Ordering::SeqCst);
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        br#"{"jsonrpc":"2.0","result":{}}"#,
                    )
                    .await;
                }
            });
        }
    });

    flags::set_global(Config {
        endpoint: format!("http://{addr}"),
        token: "agent-token".into(),
        disable_compression: false,
        ..Config::default()
    });
    let (st1, b1) = post_v2_jsonrpc(br#"{"jsonrpc":"2.0","method":"agent.basicInfo"}"#, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(st1, 200);
    assert!(String::from_utf8_lossy(&b1).contains("\"jsonrpc\""));
    assert_eq!(gzip_hits.load(Ordering::SeqCst), 1);
    assert_eq!(plain_hits.load(Ordering::SeqCst), 1);

    let (st2, _) = post_v2_jsonrpc(br#"{"jsonrpc":"2.0","method":"agent.basicInfo"}"#, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(st2, 200);
    assert_eq!(gzip_hits.load(Ordering::SeqCst), 1);
    assert_eq!(plain_hits.load(Ordering::SeqCst), 2);
    srv.abort();

    // JSON 401 must NOT trigger fallback or set HTTP_JSONRPC_GZIP_BLOCKED.
    reset_http_jsonrpc_gzip_blocked_for_test();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let hits2 = Arc::new(AtomicI32::new(0));
    let h2 = hits2.clone();
    let srv2 = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener2.accept().await {
            let _ = read_http_request(&mut stream).await;
            h2.fetch_add(1, Ordering::SeqCst);
            write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                "application/json",
                br#"{"status":"error","message":"Unauthorized."}"#,
            )
            .await;
        }
    });
    flags::with_global_mut(|c| c.endpoint = format!("http://{addr2}"));
    let (st3, b3) = post_v2_jsonrpc(br#"{"jsonrpc":"2.0"}"#, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(st3, 401);
    assert!(String::from_utf8_lossy(&b3).contains("Unauthorized"));
    assert_eq!(hits2.load(Ordering::SeqCst), 1);
    assert!(!HTTP_JSONRPC_GZIP_BLOCKED.load(Ordering::SeqCst));
    srv2.abort();

    reset_http_jsonrpc_gzip_blocked_for_test();
    flags::set_global(prev);
}

#[tokio::test]
async fn test_basic_info_and_runtime_config_delivery() {
    let _guard = test_lock().lock().await;
    let prev_flags = flags::global();
    let prev_rc = runtimeconfig::snapshot();
    reset_runtime_config_delivery_for_test();
    drain_runtime_config_upload_requests();

    // Address change detection.
    assert!(!addresses_changed("203.0.113.9", "", "203.0.113.9", ""));
    assert!(addresses_changed("203.0.113.9", "", "203.0.113.9", "2001:db8::9"));
    assert!(addresses_changed("203.0.113.9", "2001:db8::9", "203.0.113.9", ""));
    assert!(addresses_changed("203.0.113.9", "", "198.51.100.9", ""));

    // BasicInfo remote_protocol + remote_control_enabled + no forbidden mcp keys.
    flags::with_global_mut(|c| c.remote_control_enabled = true);
    let map = build_basic_info_map();
    assert_eq!(map["remote_protocol"], Value::from(2));
    assert_eq!(map["remote_control_enabled"], Value::from(true));
    for forbidden in ["mcp_full", "mcp_full_version", "mcp_enabled", "remote_control_protected"] {
        assert!(!map.contains_key(forbidden));
    }
    flags::with_global_mut(|c| c.remote_control_enabled = false);
    assert_eq!(build_basic_info_map()["remote_control_enabled"], Value::from(false));

    // Process basic info response disabling month_rotate.
    runtimeconfig::initialize(runtimeconfig::State {
        month_rotate: 26,
        interval: 3.0,
        ..Default::default()
    });
    let body = br#"{"jsonrpc":"2.0","id":"test","result":{"status":"success","config":{"month_rotate":0}}}"#;
    process_basic_info_response(body).await.unwrap();
    assert_eq!(runtimeconfig::month_rotate_day(), 0);

    // Validation failures.
    assert!(apply_runtime_config(v2::ConfigParams { month_rotate: Some(32), ..Default::default() }).is_err());
    assert!(apply_runtime_config(v2::ConfigParams { month_rotate_time: Some("99:00:00".into()), ..Default::default() }).is_err());
    assert!(apply_runtime_config(v2::ConfigParams { month_rotate_timezone: Some("Not/AZone".into()), ..Default::default() }).is_err());

    // Safe field updates + current_runtime_config_params.
    let changed = apply_runtime_config(v2::ConfigParams {
        month_rotate: Some(9),
        month_rotate_time: Some("12:38:12".into()),
        month_rotate_timezone: Some("UTC".into()),
        interval: Some(12.5),
        include_nics: Some("eth0".into()),
        exclude_nics: Some("lo".into()),
        include_mountpoints: Some("/;/data".into()),
        memory_include_cache: Some(true),
        enable_gpu: Some(true),
        ..Default::default()
    })
    .unwrap();
    assert!(changed);
    let params = current_runtime_config_params();
    assert_eq!(params.month_rotate, Some(9));
    assert_eq!(params.month_rotate_time.as_deref(), Some("12:38:12"));
    assert_eq!(params.month_rotate_timezone.as_deref(), Some("UTC"));
    assert_eq!(params.interval, Some(12.5));
    assert_eq!(params.include_nics.as_deref(), Some("eth0"));
    assert_eq!(params.exclude_nics.as_deref(), Some("lo"));
    assert_eq!(params.include_mountpoints.as_deref(), Some("/;/data"));
    assert_eq!(params.memory_include_cache, Some(true));
    assert_eq!(params.enable_gpu, Some(true));

    // Versioned delivery: applied -> failed -> stale ignored.
    reset_runtime_config_delivery_for_test();
    assert!(process_runtime_config(v2::ConfigParams { revision: 1, interval: Some(7.0), ..Default::default() }, "event-1"));
    let r1 = snapshot_pending_config_result().unwrap();
    assert_eq!(r1.revision, 1);
    assert_eq!(r1.status, "applied");
    assert_eq!(applied_runtime_config_revision(), 1);
    clear_pending_config_result(Some(&r1));

    assert!(process_runtime_config(v2::ConfigParams { revision: 2, interval: Some(0.5), ..Default::default() }, "event-2"));
    let r2 = snapshot_pending_config_result().unwrap();
    assert_eq!(r2.revision, 2);
    assert_eq!(r2.status, "failed");
    assert!(!r2.error.is_empty());
    assert_eq!(applied_runtime_config_revision(), 1);
    clear_pending_config_result(Some(&r2));

    assert!(process_runtime_config(v2::ConfigParams { revision: 1, interval: Some(9.0), ..Default::default() }, "stale-event"));
    assert!(snapshot_pending_config_result().is_none());
    assert_eq!(runtimeconfig::report_interval(), 7.0);

    // Pending result keeps latest & clearing sent preserves newer.
    let older = v2::ConfigResultParams { revision: 4, event_id: "e4".into(), status: "applied".into(), error: "".into() };
    let newer = v2::ConfigResultParams { revision: 5, event_id: "e5".into(), status: "failed".into(), error: "".into() };
    set_pending_config_result(older.clone());
    set_pending_config_result(newer.clone());
    set_pending_config_result(older.clone());
    assert_eq!(snapshot_pending_config_result(), Some(newer.clone()));
    clear_pending_config_result(Some(&older));
    assert_eq!(snapshot_pending_config_result(), Some(newer.clone()));
    clear_pending_config_result(Some(&newer));
    assert!(snapshot_pending_config_result().is_none());

    reset_runtime_config_delivery_for_test();
    runtimeconfig::initialize(prev_rc);
    flags::set_global(prev_flags);
}

#[tokio::test]
async fn test_v2_rpc_parsing_seen_events_and_pull_capabilities() {
    let _guard = test_lock().lock().await;
    let prev = flags::global();

    // v2_rpc errors & status classification.
    assert!(parse_v2_response(b"<!DOCTYPE html><html></html>").is_err());
    assert!(parse_v2_response(br#"{"jsonrpc":"1.0","id":"x","result":{}}"#).is_err());
    let net_err = RpcError::Transport("dial tcp: no such host".into());
    assert!(!is_http_status(&net_err, 404));
    let http_err = RpcError::HttpStatus { status_code: 404, status: "404 Not Found".into(), body: "".into() };
    assert!(is_http_status(&http_err, 404));
    assert!(!is_http_status(&http_err, 500));

    // Seen events dedup & bounded history.
    reset_seen_events_for_test();
    assert!(mark_v2_event_seen("event-1"));
    assert!(!mark_v2_event_seen("event-1"));
    reset_seen_events_for_test();
    for i in 0..=V2_SEEN_EVENT_LIMIT {
        assert!(mark_v2_event_seen(&format!("event-{i}")));
    }
    let (map_len, order_len, has_zero) = seen_events_counts_for_test();
    assert_eq!(map_len, V2_SEEN_EVENT_LIMIT);
    assert_eq!(order_len, V2_SEEN_EVENT_LIMIT);
    assert!(!has_zero);

    // Keepalive & read-limit constants.
    assert_eq!(WEBSOCKET_HEARTBEAT_INTERVAL, Duration::from_secs(30));
    assert_eq!(WEBSOCKET_PONG_WAIT, Duration::from_secs(60));
    assert_eq!(WEBSOCKET_HANDSHAKE_ALIVE_WAIT, Duration::from_secs(10));
    assert!(WEBSOCKET_RECONNECT_DELAY >= Duration::from_secs(1) && WEBSOCKET_RECONNECT_DELAY <= Duration::from_secs(2));
    assert_eq!(REMOTE_WEBSOCKET_READ_LIMIT, 2 << 20);

    // Pull capabilities.
    assert!(V2_BASE_PULL_CAPABILITIES.contains(&"remote"));
    assert!(!V2_BASE_PULL_CAPABILITIES.contains(&"terminal"));
    assert!(!V2_BASE_PULL_CAPABILITIES.contains(&"mcp_full"));
    for req in ["files", "exec", "ping", "route", "message", "event", "config"] {
        assert!(V2_BASE_PULL_CAPABILITIES.contains(&req));
    }

    flags::with_global_mut(|c| c.remote_control_enabled = false);
    let (caps_off, vers_off) = current_v2_pull_capabilities();
    for cap in ["mcp_full", "firewall", "service_protection"] {
        assert!(!caps_off.iter().any(|c| c == cap));
        assert!(!vers_off.contains_key(cap));
    }

    flags::with_global_mut(|c| c.remote_control_enabled = true);
    let (caps_on, vers_on) = current_v2_pull_capabilities();
    for cap in ["mcp_full", "firewall", "service_protection"] {
        assert!(caps_on.iter().any(|c| c == cap));
        assert_eq!(vers_on.get(cap), Some(&1));
    }
    let pull_bytes = v2_pull_payload(Vec::new());
    let pull_str = String::from_utf8(pull_bytes).unwrap();
    assert!(pull_str.contains(r#""method":"agent.pull""#));
    assert!(pull_str.contains(r#""mcp_full""#));

    // Failed/unknown events must be forgotten so redelivery does not falsely ACK.
    reset_seen_events_for_test();
    assert!(!process_v2_event(None, "agent.unknown.method", None, "ev-unknown").await);
    assert!(!process_v2_event(None, "agent.unknown.method", None, "ev-unknown").await);
    assert!(
        !process_v2_event(None, v2::METHOD_AGENT_REMOTE, Some(&Value::Null), "ev-bad-remote")
            .await
    );
    assert!(
        !process_v2_event(None, v2::METHOD_AGENT_REMOTE, Some(&Value::Null), "ev-bad-remote")
            .await
    );

    // Official server nil-slice `events: null` binds cleanly without error.
    let null_events_resp = v2::Response {
        jsonrpc: v2::VERSION.into(),
        id: Some(Value::from("r1")),
        result: Some(serde_json::json!({"status": "success", "events": null})),
        error: None,
    };
    process_v2_response_events(&null_events_resp).await;

    flags::set_global(prev);
}

#[tokio::test]
async fn test_safe_conn_remote_addr_close_keepalive_and_empty_handshake() {
    // 1. RemoteAddr + Close unblocks in-flight write + Read timeout without pong + Pong extends read deadline.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else { return };
        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return };
        // Respond to pings with pongs for 2 iterations, then stay silent.
        let mut pongs = 0;
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Ping(payload) = msg {
                if pongs < 2 {
                    pongs += 1;
                    let _ = ws.send(Message::Pong(payload)).await;
                } else {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    break;
                }
            }
        }
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (ws_stream, _) = tokio_tungstenite::client_async(format!("ws://{addr}/"), WsStream::Plain(tcp))
        .await
        .unwrap();
    let conn = SafeConn::new(ws_stream);
    assert!(conn.remote_addr().is_some());

    // Keepalive 300ms: pong extends deadline past 300ms, then silence triggers timeout!
    conn.attach_read_keepalive(Duration::from_millis(300));
    let conn_ping = conn.clone();
    let pinger = tokio::spawn(async move {
        for _ in 0..2 {
            let _ = conn_ping.write_ping(Vec::new()).await;
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
    });
    let started = tokio::time::Instant::now();
    let err = conn.read_message().await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(err.contains("timeout") || err.contains("closed") || err.contains("EOF"), "err={err}");
    assert!(elapsed >= Duration::from_millis(350), "pong should have extended deadline beyond 300ms, elapsed={elapsed:?}");
    // F-07: read timeout must clear source so subsequent reads fail immediately even without deadline.
    conn.set_read_deadline(None);
    let err_after_timeout = tokio::time::timeout(Duration::from_millis(200), conn.read_message())
        .await
        .expect("read after timeout must fail immediately without blocking")
        .unwrap_err();
    assert!(err_after_timeout.contains("closed"), "err_after_timeout={err_after_timeout}");
    let _ = pinger.await;
    let _ = conn.close().await;
    srv.abort();

    // 2. Close unblocks concurrent writes immediately.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        let Ok((stream, _)) = listener2.accept().await else { return };
        let Ok(_ws) = tokio_tungstenite::accept_async(stream).await else { return };
        tokio::time::sleep(WRITE_TIMEOUT + Duration::from_secs(2)).await;
    });
    let tcp2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
    let (ws2, _) = tokio_tungstenite::client_async(format!("ws://{addr2}/"), WsStream::Plain(tcp2))
        .await
        .unwrap();
    let conn2 = SafeConn::new(ws2);
    let writer_conn = conn2.clone();
    let write_task = tokio::spawn(async move {
        let payload = vec![0u8; 256 * 1024];
        loop {
            if writer_conn.write_binary(payload.clone()).await.is_err() {
                break;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let close_start = tokio::time::Instant::now();
    let _ = conn2.close().await;
    tokio::time::timeout(Duration::from_secs(2), write_task)
        .await
        .expect("Close must unblock in-flight write")
        .unwrap();
    assert!(close_start.elapsed() < WRITE_TIMEOUT);
    srv2.abort();

    // 3. Empty 101 handshake drops within WEBSOCKET_HANDSHAKE_ALIVE_WAIT + margin (10s).
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv3 = tokio::spawn(async move {
        let Ok((stream, _)) = listener3.accept().await else { return };
        let Ok(_ws) = tokio_tungstenite::accept_async(stream).await else { return };
        tokio::time::sleep(WEBSOCKET_HANDSHAKE_ALIVE_WAIT + Duration::from_secs(5)).await;
    });
    let tcp3 = tokio::net::TcpStream::connect(addr3).await.unwrap();
    let (ws3, _) = tokio_tungstenite::client_async(format!("ws://{addr3}/"), WsStream::Plain(tcp3))
        .await
        .unwrap();
    let conn3 = SafeConn::new(ws3);
    let weak3 = conn3.downgrade();
    let (done_tx, done_rx) = oneshot::channel();
    let started3 = tokio::time::Instant::now();
    tokio::spawn(handle_websocket_messages(conn3.clone(), done_tx));
    tokio::time::timeout(WEBSOCKET_HANDSHAKE_ALIVE_WAIT + Duration::from_secs(4), done_rx)
        .await
        .expect("empty 101 must not be treated as healthy")
        .unwrap();
    assert!(started3.elapsed() >= WEBSOCKET_HANDSHAKE_ALIVE_WAIT - Duration::from_millis(500));
    let _ = conn3.close().await;
    drop(conn3);
    // Ensure handle_websocket_messages + pong_handler left no Arc reference cycle.
    assert_eq!(weak3.strong_count(), 0, "SafeConn must not leak via Arc cycle");
    srv3.abort();

    // 4. Server Ping receives exactly one Pong (no duplicate Pong frames) and SafeConn drops cleanly.
    let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr4 = listener4.local_addr().unwrap();
    let pong_count = Arc::new(AtomicI32::new(0));
    let pong_count_srv = pong_count.clone();
    let srv4 = tokio::spawn(async move {
        let Ok((stream, _)) = listener4.accept().await else { return };
        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else { return };
        let _ = ws.send(Message::Ping(b"hi".to_vec().into())).await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        while let Ok(Some(Ok(msg))) = tokio::time::timeout_at(deadline, ws.next()).await {
            if matches!(msg, Message::Pong(_)) {
                pong_count_srv.fetch_add(1, Ordering::SeqCst);
            }
        }
        let _ = ws.send(Message::Text("done".into())).await;
    });
    let tcp4 = tokio::net::TcpStream::connect(addr4).await.unwrap();
    let (ws4, _) = tokio_tungstenite::client_async(format!("ws://{addr4}/"), WsStream::Plain(tcp4))
        .await
        .unwrap();
    let conn4 = SafeConn::new(ws4);
    let weak4 = conn4.downgrade();
    conn4.attach_read_keepalive(Duration::from_secs(2));
    let msg = conn4.read_message().await.unwrap();
    assert!(matches!(msg, Message::Text(_)));
    let _ = conn4.close().await;
    drop(conn4);
    assert_eq!(weak4.strong_count(), 0, "attach_read_keepalive must not leak SafeConn");
    let _ = srv4.await;
    assert_eq!(pong_count.load(Ordering::SeqCst), 1, "expected exactly 1 Pong per server Ping");

    // 5. Repeated request_config_state=true must be bounded to 1 follow-up (no infinite recursion).
    {
        let _guard = test_lock().lock().await;
        let prev_flags = flags::global();
        let listener5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr5 = listener5.local_addr().unwrap();
        let hits5 = Arc::new(AtomicI32::new(0));
        let hits5_srv = hits5.clone();
        let srv5 = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener5.accept().await else { break };
                let hc = hits5_srv.clone();
                tokio::spawn(async move {
                    if read_http_request(&mut stream).await.is_some() {
                        hc.fetch_add(1, Ordering::SeqCst);
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/json",
                            br#"{"jsonrpc":"2.0","result":{"status":"success","request_config_state":true}}"#,
                        )
                        .await;
                    }
                });
            }
        });
        flags::set_global(Config {
            endpoint: format!("http://{addr5}"),
            token: "tok".into(),
            disable_compression: true,
            ..Config::default()
        });
        try_upload_data(Map::new()).await.unwrap();
        assert_eq!(hits5.load(Ordering::SeqCst), 2, "initial upload + at most 1 follow-up");
        srv5.abort();
        flags::set_global(prev_flags);
    }

    let _ = StdMutex::new(());
}
