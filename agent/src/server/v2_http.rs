use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;

use crate::cmd::flags;
use crate::dnsresolver;
use crate::protocol::transport;
use crate::server::auth;
use crate::server::v2_rpc::RpcError;

pub static HTTP_JSONRPC_GZIP_BLOCKED: AtomicBool = AtomicBool::new(false);

pub fn reset_http_jsonrpc_gzip_blocked_for_test() {
    HTTP_JSONRPC_GZIP_BLOCKED.store(false, Ordering::SeqCst);
}

pub fn should_gzip_http_jsonrpc() -> bool {
    !flags::global().disable_compression && !HTTP_JSONRPC_GZIP_BLOCKED.load(Ordering::Acquire)
}

pub fn mark_http_jsonrpc_gzip_blocked() {
    if HTTP_JSONRPC_GZIP_BLOCKED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        eprintln!(
            "HTTP JSON-RPC gzip was rejected; later HTTP posts will skip gzip (WebSocket compression unchanged)"
        );
    }
}

pub fn gateway_rejected_compressed_json(body: &[u8]) -> bool {
    let trimmed = trim_ascii_whitespace(body);
    if trimmed.is_empty() {
        return false;
    }
    match trimmed[0] {
        b'{' | b'[' => return false,
        b'<' => return true,
        _ => {}
    }
    let lower: Vec<u8> = trimmed.iter().map(|b| b.to_ascii_lowercase()).collect();
    contains_subslice(&lower, b"<html")
        || contains_subslice(trimmed, "json格式错误".as_bytes())
        || contains_subslice(trimmed, "请传递正确的json参数".as_bytes())
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = data.split_first() {
        if first.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = data.split_last() {
        if last.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    data
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub async fn post_v2_jsonrpc(
    payload: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), RpcError> {
    let compressed = should_gzip_http_jsonrpc();
    let (status, resp_body) = do_v2_jsonrpc(payload, timeout, compressed).await?;
    if compressed && gateway_rejected_compressed_json(&resp_body) {
        mark_http_jsonrpc_gzip_blocked();
        return do_v2_jsonrpc(payload, timeout, false).await;
    }
    Ok((status, resp_body))
}

async fn do_v2_jsonrpc(
    payload: &[u8],
    timeout: Duration,
    compress: bool,
) -> Result<(u16, Vec<u8>), RpcError> {
    let body = if compress {
        transport::gzip_bytes(payload).map_err(|e| RpcError::Transport(e.to_string()))?
    } else {
        payload.to_vec()
    };

    let cfg = flags::global();
    let endpoint = format!("{}/api/clients/v2/rpc", cfg.endpoint.trim_end_matches('/'));
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    auth::authorize_agent_headers(&mut headers, &cfg.token);
    if compress {
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }

    let client = dnsresolver::get_http_client_with_preference(timeout, &cfg.prefer_ip_version);
    let resp = client
        .post(&endpoint)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|e| RpcError::Transport(e.to_string()))?;

    let status = resp.status().as_u16();
    let resp_body = resp
        .bytes()
        .await
        .map_err(|e| RpcError::Transport(e.to_string()))?
        .to_vec();
    Ok((status, resp_body))
}

pub async fn post_v2_rpc<T: Serialize>(payload: &T) -> Result<(), RpcError> {
    let body = serde_json::to_vec(payload).map_err(|e| RpcError::Transport(e.to_string()))?;
    let (status, resp_body) = post_v2_jsonrpc(&body, Duration::from_secs(30)).await?;
    if status != StatusCode::OK.as_u16() {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("")
            .to_string();
        return Err(RpcError::HttpStatus {
            status_code: status,
            status: reason,
            body: String::from_utf8_lossy(&resp_body).into_owned(),
        });
    }
    Ok(())
}
