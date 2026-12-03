use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::cmd::flags;
use crate::dnsresolver;
use crate::monitoring;
use crate::protocol::v2;
use crate::runtimeconfig;
use crate::server::auth::{agent_authorization_header, remote_authorization_header};
use crate::server::runtime_config_delivery::process_runtime_config;
use crate::server::v2_http::post_v2_jsonrpc;
use crate::server::v2_rpc::{parse_v2_response, RpcError};
use crate::server::{
    accept_mcp_exec, accept_mcp_file, accept_task, cancel_mcp_operation, clear_live_websocket,
    execute_accepted_task, execute_mcp_exec, execute_mcp_file, new_ping_task, new_route_task,
    nodemgt_handle_control, process_firewall_event, process_protection_event, renew_mcp_lease,
    revoke_mcp_lease, set_live_websocket,
};
use crate::terminal;
use crate::utils;
use crate::ws::{SafeConn, WsStream};

pub const V2_SEEN_EVENT_LIMIT: usize = 512;

pub const WEBSOCKET_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
pub const WEBSOCKET_PONG_WAIT: Duration = Duration::from_secs(60);
pub const WEBSOCKET_HANDSHAKE_ALIVE_WAIT: Duration = Duration::from_secs(10);
pub const WEBSOCKET_RECONNECT_DELAY: Duration = Duration::from_millis(1500);
pub const REMOTE_WEBSOCKET_READ_LIMIT: usize = 2 << 20;

pub const V2_BASE_PULL_CAPABILITIES: &[&str] = &[
    "exec", "ping", "route", "message", "event", "remote", "files", "config",
];

struct V2EventState {
    ack_event_ids: Vec<String>,
    seen_events: HashSet<String>,
    seen_event_order: VecDeque<String>,
}

static V2_EVENT_STATE: OnceLock<Mutex<V2EventState>> = OnceLock::new();

fn event_state() -> &'static Mutex<V2EventState> {
    V2_EVENT_STATE.get_or_init(|| {
        Mutex::new(V2EventState {
            ack_event_ids: Vec::new(),
            seen_events: HashSet::new(),
            seen_event_order: VecDeque::new(),
        })
    })
}

pub fn reset_seen_events_for_test() {
    let mut st = event_state().lock().unwrap();
    st.ack_event_ids.clear();
    st.seen_events.clear();
    st.seen_event_order.clear();
}

pub fn seen_events_counts_for_test() -> (usize, usize, bool) {
    let st = event_state().lock().unwrap();
    (
        st.seen_events.len(),
        st.seen_event_order.len(),
        st.seen_events.contains("event-0"),
    )
}

pub fn current_v2_pull_capabilities() -> (Vec<String>, HashMap<String, i32>) {
    let mut caps: Vec<String> = V2_BASE_PULL_CAPABILITIES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut versions: HashMap<String, i32> = HashMap::new();
    if flags::remote_control_enabled() {
        caps.push(v2::CAPABILITY_MCP_FULL.to_string());
        versions.insert(v2::CAPABILITY_MCP_FULL.to_string(), v2::MCP_FULL_VERSION);
        caps.push(v2::CAPABILITY_FIREWALL.to_string());
        versions.insert(v2::CAPABILITY_FIREWALL.to_string(), v2::FIREWALL_VERSION);
        caps.push(v2::CAPABILITY_SERVICE_PROTECTION.to_string());
        versions.insert(
            v2::CAPABILITY_SERVICE_PROTECTION.to_string(),
            v2::SERVICE_PROTECTION_VERSION,
        );
    }
    (caps, versions)
}

pub fn v2_pull_payload(ack_ids: Vec<String>) -> Vec<u8> {
    let (caps, versions) = current_v2_pull_capabilities();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    v2::new_request(
        format!("pull-{nanos}"),
        v2::METHOD_AGENT_PULL,
        json!({
            "capabilities": caps,
            "capability_versions": versions,
            "ack_event_ids": ack_ids,
        }),
    )
}

pub async fn advertise_v2_pull_capabilities(conn: &SafeConn) -> Result<(), String> {
    conn.write_text(v2_pull_payload(snapshot_v2_ack_event_ids()))
        .await
}

struct AgentWebSocketSession {
    conn: Option<SafeConn>,
    read_done: Option<oneshot::Receiver<()>>,
}

impl AgentWebSocketSession {
    fn new() -> Self {
        Self {
            conn: None,
            read_done: None,
        }
    }

    async fn drop_conn(&mut self, reason: &str) {
        if !reason.is_empty() {
            eprintln!("{reason}");
        }
        if let Some(conn) = self.conn.take() {
            clear_live_websocket(&conn);
            let _ = conn.close().await;
        }
        self.read_done = None;
    }

    fn attach(&mut self, conn: SafeConn) {
        set_live_websocket(conn.clone());
        let (tx, rx) = oneshot::channel();
        self.conn = Some(conn.clone());
        self.read_done = Some(rx);
        tokio::spawn(handle_websocket_messages(conn, tx));
    }

    async fn dial(&mut self) -> bool {
        if self.conn.is_some() {
            return false;
        }
        eprintln!("Attempting to connect to WebSocket...");
        let cfg = flags::global();
        let mut retry = 0;
        while retry <= cfg.max_retries {
            if retry > 0 {
                eprintln!("Retrying websocket connection, attempt: {retry}");
            }
            match connect_websocket(&build_websocket_endpoint()).await {
                Ok(conn) => {
                    self.attach(conn);
                    return false;
                }
                Err(err) => {
                    eprintln!("Failed to connect to WebSocket: {err}");
                    retry += 1;
                    tokio::time::sleep(Duration::from_secs(cfg.reconnect_interval.max(1) as u64))
                        .await;
                }
            }
        }

        eprintln!("Max retries reached.");
        match run_post_fallback(&build_websocket_endpoint()).await {
            Ok(conn) => {
                eprintln!("WebSocket recovered from POST fallback");
                self.attach(conn);
                false
            }
            Err(err) => {
                eprintln!("POST fallback stopped: {err}");
                true
            }
        }
    }
}

fn new_delay_interval(period: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
}

pub async fn establish_websocket_connection() {
    let mut session = AgentWebSocketSession::new();
    let mut data_ticker = new_delay_interval(report_interval_duration());
    data_ticker.tick().await;
    let mut heartbeat_ticker = new_delay_interval(WEBSOCKET_HEARTBEAT_INTERVAL);
    heartbeat_ticker.tick().await;

    if session.dial().await {
        session.drop_conn("").await;
        return;
    }

    loop {
        tokio::select! {
            _ = data_ticker.tick() => {
                if session.dial().await {
                    session.drop_conn("").await;
                    return;
                }
                let Some(conn) = session.conn.clone() else {
                    continue;
                };
                let report = tokio::task::spawn_blocking(monitoring::generate_report)
                    .await
                    .unwrap_or_else(|_| b"{}".to_vec());
                let data = v2::build_report_payload(&report);
                if let Err(err) = conn.write_text(data).await {
                    eprintln!("Failed to send WebSocket message: {err}");
                    session.drop_conn("WebSocket write failed, reconnecting").await;
                    tokio::time::sleep(WEBSOCKET_RECONNECT_DELAY).await;
                    if session.dial().await {
                        session.drop_conn("").await;
                        return;
                    }
                }
            }
            _ = heartbeat_ticker.tick() => {
                let Some(conn) = session.conn.clone() else {
                    continue;
                };
                if let Err(err) = conn.write_ping(Vec::new()).await {
                    eprintln!("Failed to send heartbeat: {err}");
                    session.drop_conn("WebSocket heartbeat failed, reconnecting").await;
                    tokio::time::sleep(WEBSOCKET_RECONNECT_DELAY).await;
                    if session.dial().await {
                        session.drop_conn("").await;
                        return;
                    }
                }
            }
            _ = runtimeconfig::wait_changed() => {
                data_ticker = new_delay_interval(report_interval_duration());
                data_ticker.tick().await;
            }
            _ = async {
                if let Some(ref mut rx) = session.read_done {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                eprintln!("WebSocket disconnected, reconnecting");
                session.drop_conn("").await;
                tokio::time::sleep(WEBSOCKET_RECONNECT_DELAY).await;
                if session.dial().await {
                    session.drop_conn("").await;
                    return;
                }
            }
        }
    }
}

fn http_to_ws_endpoint(endpoint: &str, suffix: &str) -> String {
    let raw = format!("{}{suffix}", endpoint.trim_end_matches('/'));
    let lower = raw.to_ascii_lowercase();
    let ws_endpoint = if lower.starts_with("https://") {
        format!("wss://{}", &raw[8..])
    } else if lower.starts_with("http://") {
        format!("ws://{}", &raw[7..])
    } else if lower.starts_with("wss://") || lower.starts_with("ws://") {
        raw
    } else {
        format!("ws{raw}")
    };
    match utils::convert_idn_to_ascii(&ws_endpoint) {
        Ok(converted) => converted,
        Err(err) => {
            eprintln!("Warning: Failed to convert WebSocket IDN to ASCII: {err}");
            ws_endpoint
        }
    }
}

pub fn build_websocket_endpoint() -> String {
    http_to_ws_endpoint(&flags::global().endpoint, "/api/clients/v2/rpc")
}

async fn run_post_fallback(websocket_endpoint: &str) -> Result<SafeConn, RpcError> {
    eprintln!("Entering v2 POST fallback mode");
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let pull_handle = tokio::spawn(run_v2_pull_loop(cancel_rx));

    let mut report_ticker = new_delay_interval(report_interval_duration());
    report_ticker.tick().await;
    let reconnect_secs = flags::global().reconnect_interval.max(1) as u64;
    let mut reconnect_ticker = new_delay_interval(Duration::from_secs(reconnect_secs));
    reconnect_ticker.tick().await;

    loop {
        tokio::select! {
            _ = report_ticker.tick() => {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let report_id = format!("report-{nanos}");
                let ack_ids = snapshot_v2_ack_event_ids();
                let report = tokio::task::spawn_blocking(monitoring::generate_report)
                    .await
                    .unwrap_or_else(|_| b"{}".to_vec());
                let payload = v2::build_report_request(report_id, &report, ack_ids.clone());
                match post_v2_request(&payload).await {
                    Ok(resp) => {
                        clear_v2_ack_event_ids(&ack_ids);
                        process_v2_response_events(&resp).await;
                    }
                    Err(err) => {
                        eprintln!("Failed to POST v2 report: {err}");
                    }
                }
            }
            _ = reconnect_ticker.tick() => {
                match connect_websocket(websocket_endpoint).await {
                    Ok(conn) => {
                        let _ = cancel_tx.send(());
                        pull_handle.abort();
                        return Ok(conn);
                    }
                    Err(err) => {
                        eprintln!("POST fallback WebSocket recovery failed: {err}");
                    }
                }
            }
            _ = runtimeconfig::wait_changed() => {
                report_ticker = new_delay_interval(report_interval_duration());
                report_ticker.tick().await;
            }
        }
    }
}

fn report_interval_duration() -> Duration {
    let secs = runtimeconfig::report_interval();
    let safe = if secs.is_finite() {
        secs.max(0.1)
    } else {
        runtimeconfig::DEFAULT_REPORT_INTERVAL
    };
    Duration::try_from_secs_f64(safe)
        .unwrap_or_else(|_| Duration::from_secs_f64(runtimeconfig::DEFAULT_REPORT_INTERVAL))
}

async fn run_v2_pull_loop(mut cancel: oneshot::Receiver<()>) {
    loop {
        if cancel.try_recv().is_ok() {
            return;
        }
        let ack_ids = snapshot_v2_ack_event_ids();
        let payload = v2_pull_payload(ack_ids.clone());
        let res = tokio::select! {
            _ = &mut cancel => return,
            r = post_v2_request(&payload) => r,
        };
        match res {
            Ok(resp) => {
                clear_v2_ack_event_ids(&ack_ids);
                process_v2_response_events(&resp).await;
            }
            Err(err) => {
                eprintln!("Failed to POST v2 pull: {err}");
                let secs = flags::global().reconnect_interval.max(1) as u64;
                tokio::select! {
                    _ = &mut cancel => return,
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                }
            }
        }
    }
}

pub async fn post_v2_request(payload: &[u8]) -> Result<v2::Response, RpcError> {
    let (status, bytes_body) = post_v2_jsonrpc(payload, Duration::from_secs(35)).await?;
    if status != StatusCode::OK.as_u16() {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string();
        return Err(RpcError::HttpStatus {
            status_code: status,
            status: reason,
            body: String::from_utf8_lossy(&bytes_body).into_owned(),
        });
    }
    parse_v2_response(&bytes_body)
}

pub async fn process_v2_response_events(resp: &v2::Response) {
    let Some(ref result_val) = resp.result else {
        return;
    };
    let result: v2::EventResult = match v2::bind_result(result_val) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Failed to bind v2 event result: {err}");
            return;
        }
    };
    for event in result.events {
        if process_v2_event(None, &event.method, event.params.as_ref(), &event.id).await {
            add_v2_ack_event_id(&event.id);
        }
    }
}

pub fn snapshot_v2_ack_event_ids() -> Vec<String> {
    event_state().lock().unwrap().ack_event_ids.clone()
}

pub fn clear_v2_ack_event_ids(sent: &[String]) {
    if sent.is_empty() {
        return;
    }
    let sent_set: HashSet<&str> = sent.iter().map(|s| s.as_str()).collect();
    let mut st = event_state().lock().unwrap();
    st.ack_event_ids.retain(|id| !sent_set.contains(id.as_str()));
}

pub fn add_v2_ack_event_id(id: &str) {
    if id.is_empty() {
        return;
    }
    event_state()
        .lock()
        .unwrap()
        .ack_event_ids
        .push(id.to_string());
}

pub fn mark_v2_event_seen(id: &str) -> bool {
    if id.is_empty() {
        return true;
    }
    let mut st = event_state().lock().unwrap();
    if st.seen_events.contains(id) {
        return false;
    }
    st.seen_events.insert(id.to_string());
    st.seen_event_order.push_back(id.to_string());
    if st.seen_event_order.len() > V2_SEEN_EVENT_LIMIT {
        if let Some(oldest) = st.seen_event_order.pop_front() {
            st.seen_events.remove(&oldest);
        }
    }
    true
}

pub fn forget_v2_event(id: &str) {
    if id.is_empty() {
        return;
    }
    let mut st = event_state().lock().unwrap();
    st.seen_events.remove(id);
    if let Some(pos) = st.seen_event_order.iter().position(|s| s == id) {
        st.seen_event_order.remove(pos);
    }
}

pub async fn connect_websocket(websocket_endpoint: &str) -> Result<SafeConn, RpcError> {
    let cfg = flags::global();
    let headers = agent_authorization_header(&cfg.token);
    dial_websocket(websocket_endpoint, headers, None).await
}

pub(crate) async fn dial_websocket(
    websocket_endpoint: &str,
    headers: http::HeaderMap,
    read_limit: Option<usize>,
) -> Result<SafeConn, RpcError> {
    // shortcut: tokio-tungstenite does not negotiate RFC 7692 permessage-deflate (HTTP JSON-RPC gzip + fallback is fully active); add RFC 7692 support if WS compression is required.
    let cfg = flags::global();
    let parsed = Url::parse(websocket_endpoint)
        .map_err(|e| RpcError::Transport(format!("invalid websocket URL: {e}")))?;

    let tcp = dnsresolver::dial_url_tcp_with_preference(
        &parsed,
        Duration::from_secs(15),
        &cfg.prefer_ip_version,
    )
    .await
    .map_err(RpcError::Transport)?;

    let stream = if parsed.scheme().eq_ignore_ascii_case("wss") {
        let host = parsed
            .host_str()
            .ok_or_else(|| RpcError::Transport("missing wss host".to_string()))?;
        let bare_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let server_name = ServerName::try_from(bare_host.to_string())
            .map_err(|e| RpcError::Transport(format!("invalid TLS server name: {e}")))?;
        let tls_cfg = dnsresolver::build_tls_client_config(cfg.ignore_unsafe_cert);
        let connector = TlsConnector::from(tls_cfg);
        let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
            .await
            .map_err(|_| RpcError::Transport("TLS handshake timeout".to_string()))?
            .map_err(|e| RpcError::Transport(format!("TLS handshake failed: {e}")))?;
        WsStream::Tls(Box::new(tls))
    } else {
        WsStream::Plain(tcp)
    };

    let mut req = websocket_endpoint
        .into_client_request()
        .map_err(|e| RpcError::Transport(e.to_string()))?;
    for (k, v) in &headers {
        req.headers_mut().insert(k.clone(), v.clone());
    }

    let mut ws_cfg = WebSocketConfig::default();
    if let Some(limit) = read_limit {
        ws_cfg.max_message_size = Some(limit);
        ws_cfg.max_frame_size = Some(limit);
    }

    let ws_stream = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::client_async_with_config(req, stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| RpcError::Transport("websocket handshake timeout".to_string()))?
    .map_err(|err| match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            let status_code = resp.status().as_u16();
            let status = resp.status().to_string();
            let body = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            RpcError::HttpStatus {
                status_code,
                status,
                body,
            }
        }
        other => RpcError::Transport(other.to_string()),
    })?
    .0;

    Ok(SafeConn::new(ws_stream))
}

pub async fn handle_websocket_messages(conn: SafeConn, done: oneshot::Sender<()>) {
    let alive = Arc::new(AtomicBool::new(false));
    let mark_alive = {
        let alive = alive.clone();
        // Use a Weak handle inside the pong callback to avoid an Arc cycle leaking SafeConn.
        let weak = conn.downgrade();
        Arc::new(move || {
            if alive
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                eprintln!("WebSocket connected using v2 protocol");
            }
            if let Some(c) = weak.upgrade() {
                c.set_read_deadline(Some(Instant::now() + WEBSOCKET_PONG_WAIT));
            }
        })
    };

    conn.set_read_deadline(Some(Instant::now() + WEBSOCKET_HANDSHAKE_ALIVE_WAIT));
    {
        let mark_alive = mark_alive.clone();
        conn.set_pong_handler(move |_| {
            mark_alive();
        });
    }

    if let Err(err) = conn.write_ping(Vec::new()).await {
        eprintln!("Failed to send heartbeat: {err}");
        let _ = done.send(());
        return;
    }
    if let Err(err) = advertise_v2_pull_capabilities(&conn).await {
        eprintln!("Failed to advertise v2 pull capabilities: {err}");
        let _ = done.send(());
        return;
    }

    #[derive(Deserialize)]
    struct IncomingMessage {
        #[serde(default)]
        jsonrpc: String,
        #[serde(default)]
        method: String,
        #[serde(default)]
        params: Option<Value>,
        #[serde(default)]
        id: Option<Value>,
    }

    loop {
        let msg = match conn.read_message().await {
            Ok(m) => m,
            Err(err) => {
                eprintln!("WebSocket read error: {err}");
                break;
            }
        };
        mark_alive();
        let raw_bytes: Vec<u8> = match msg {
            Message::Text(s) => s.as_bytes().to_vec(),
            Message::Binary(b) => b.to_vec(),
            _ => continue,
        };
        let message: IncomingMessage = match serde_json::from_slice(&raw_bytes) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("Bad ws message: {err}");
                continue;
            }
        };
        if message.jsonrpc != v2::VERSION {
            eprintln!("ignored non-v2 websocket message method={:?}", message.method);
            continue;
        }
        if message.method.is_empty() {
            continue;
        }
        let event_id = message
            .id
            .as_ref()
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if process_v2_event(
            Some(conn.clone()),
            &message.method,
            message.params.as_ref(),
            &event_id,
        )
        .await
        {
            add_v2_ack_event_id(&event_id);
        }
    }

    let _ = done.send(());
}

pub async fn process_v2_event(
    conn: Option<SafeConn>,
    method: &str,
    params: Option<&Value>,
    event_id: &str,
) -> bool {
    if !mark_v2_event_seen(event_id) {
        return true;
    }
    let null_val = Value::Null;
    let params_val = params.unwrap_or(&null_val);

    let handled = match method {
        v2::METHOD_AGENT_EXEC => {
            #[derive(Deserialize)]
            struct ExecParams {
                #[serde(default)]
                task_id: String,
                #[serde(default)]
                command: String,
            }
            match v2::bind_params::<ExecParams>(params_val) {
                Ok(p) => {
                    let (run, ack) = accept_task(&p.task_id).await;
                    if run {
                        tokio::spawn(execute_accepted_task(p.task_id, p.command));
                    }
                    ack
                }
                Err(err) => {
                    eprintln!("bad v2 exec params: {err}");
                    false
                }
            }
        }
        v2::METHOD_AGENT_MCP_EXEC => match v2::bind_params::<v2::MCPExecParams>(params_val) {
            Ok(p) => {
                let (run, ack) = accept_mcp_exec(&p).await;
                if run {
                    tokio::spawn(execute_mcp_exec(p));
                }
                ack
            }
            Err(err) => {
                eprintln!("bad v2 mcp exec params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_MCP_CANCEL => match v2::bind_params::<v2::MCPCancelParams>(params_val) {
            Ok(p) => {
                let _ = cancel_mcp_operation(&p.operation_id);
                true
            }
            Err(err) => {
                eprintln!("bad v2 mcp cancel params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_MCP_RENEW => match v2::bind_params::<v2::MCPRenewParams>(params_val) {
            Ok(p) => {
                renew_mcp_lease(&p.lease_id, &p.execution_lease_deadline);
                true
            }
            Err(err) => {
                eprintln!("bad v2 mcp renew params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_MCP_REVOKE => match v2::bind_params::<v2::MCPRevokeParams>(params_val) {
            Ok(p) => {
                revoke_mcp_lease(&p.lease_id);
                true
            }
            Err(err) => {
                eprintln!("bad v2 mcp revoke params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_MCP_FILE => match v2::bind_params::<v2::MCPFileParams>(params_val) {
            Ok(p) => {
                let (run, ack) = accept_mcp_file(&p).await;
                if run {
                    tokio::spawn(execute_mcp_file(p));
                }
                ack
            }
            Err(err) => {
                eprintln!("bad v2 mcp file params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_PING => {
            #[derive(Deserialize)]
            struct PingParams {
                #[serde(default)]
                ping_task_id: u64,
                #[serde(default)]
                ping_type: String,
                #[serde(default)]
                ping_target: String,
            }
            match v2::bind_params::<PingParams>(params_val) {
                Ok(p) => {
                    tokio::spawn(new_ping_task(conn, p.ping_task_id, p.ping_type, p.ping_target));
                    true
                }
                Err(err) => {
                    eprintln!("bad v2 ping params: {err}");
                    false
                }
            }
        }
        v2::METHOD_AGENT_ROUTE => match v2::bind_params::<v2::RouteParams>(params_val) {
            Ok(p) => {
                tokio::spawn(new_route_task(conn, p));
                true
            }
            Err(err) => {
                eprintln!("bad v2 route params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_REMOTE => match v2::bind_params::<v2::RemoteRequestParams>(params_val) {
            Ok(p) if !p.request_id.is_empty() && !p.ticket.is_empty() => {
                let cfg = flags::global();
                tokio::spawn(establish_remote_connection(
                    cfg.token,
                    p.request_id,
                    p.ticket,
                    cfg.endpoint,
                ));
                true
            }
            Ok(_) => {
                eprintln!("bad v2 remote params: empty request_id or ticket");
                false
            }
            Err(err) => {
                eprintln!("bad v2 remote params: {err}");
                false
            }
        },
        v2::METHOD_AGENT_CONFIG => match v2::bind_params::<v2::ConfigParams>(params_val) {
            Ok(p) => process_runtime_config(p, event_id),
            Err(err) => {
                eprintln!("bad v2 config params: {err}");
                false
            }
        },
        v2::METHOD_NODEMGT_CONTROL | v2::METHOD_NODEMGT_PROBE => {
            if let Some(ok) = nodemgt_handle_control(params, event_id).await {
                ok
            } else {
                eprintln!("{method} received before runtime start");
                false
            }
        }
        v2::METHOD_AGENT_FIREWALL_SNAPSHOT
        | v2::METHOD_AGENT_FIREWALL_APPLY
        | v2::METHOD_AGENT_FIREWALL_ADOPT
        | v2::METHOD_AGENT_FIREWALL_INSTALL => process_firewall_event(conn, method, params),
        v2::METHOD_AGENT_PROTECTION_PRECHECK
        | v2::METHOD_AGENT_PROTECTION_UPGRADE
        | v2::METHOD_AGENT_PROTECTION_APPLY_CONFIG
        | v2::METHOD_AGENT_PROTECTION_BAN
        | v2::METHOD_AGENT_PROTECTION_UNBAN
        | v2::METHOD_AGENT_PROTECTION_GROUP_SNAPSHOT
        | v2::METHOD_AGENT_PROTECTION_PREVIEW => process_protection_event(conn, method, params),
        v2::METHOD_AGENT_MESSAGE | v2::METHOD_AGENT_EVENT => {
            eprintln!("received v2 {method}: {params_val}");
            true
        }
        _ => {
            eprintln!("unknown v2 event method {method}");
            false
        }
    };

    if !handled {
        forget_v2_event(event_id);
    }
    handled
}

pub async fn establish_remote_connection(
    token: String,
    id: String,
    ticket: String,
    endpoint: String,
) {
    let ws_endpoint = http_to_ws_endpoint(&endpoint, "/api/clients/remote");
    let headers = remote_authorization_header(&token, &id, &ticket);
    let conn = match dial_websocket(&ws_endpoint, headers, Some(REMOTE_WEBSOCKET_READ_LIMIT)).await
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Failed to establish remote connection: {err}");
            return;
        }
    };
    terminal::start_remote_session(conn.clone()).await;
    let _ = conn.close().await;
}
