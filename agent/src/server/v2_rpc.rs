use std::fmt;

use crate::protocol::v2;

#[derive(Debug, Clone)]
pub enum RpcError {
    HttpStatus {
        status_code: u16,
        status: String,
        body: String,
    },
    V2Protocol(String),
    Transport(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::HttpStatus {
                status_code,
                status,
                body,
            } => {
                if !body.is_empty() {
                    write!(f, "status code: {status_code},{body}")
                } else if !status.is_empty() {
                    write!(f, "{status}")
                } else {
                    write!(f, "status code: {status_code}")
                }
            }
            RpcError::V2Protocol(msg) => write!(f, "{msg}"),
            RpcError::Transport(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for RpcError {}

pub fn is_http_status(err: &RpcError, status_code: u16) -> bool {
    matches!(err, RpcError::HttpStatus { status_code: code, .. } if *code == status_code)
}

pub fn parse_v2_response(body: &[u8]) -> Result<v2::Response, RpcError> {
    let rpc_resp: v2::Response = serde_json::from_slice(body).map_err(|err| {
        RpcError::V2Protocol(format!(
            "invalid v2 JSON-RPC response: {err}, body: {}",
            body_snippet(body)
        ))
    })?;
    if rpc_resp.jsonrpc != v2::VERSION {
        return Err(RpcError::V2Protocol(format!(
            "invalid v2 JSON-RPC version {:?}, body: {}",
            rpc_resp.jsonrpc,
            body_snippet(body)
        )));
    }
    if let Some(ref rpc_err) = rpc_resp.error {
        return Err(RpcError::V2Protocol(format!(
            "v2 rpc error {}: {}",
            rpc_err.code, rpc_err.message
        )));
    }
    Ok(rpc_resp)
}

pub fn body_snippet(body: &[u8]) -> String {
    const MAX: usize = 120;
    let slice = if body.len() > MAX { &body[..MAX] } else { body };
    format!("{:?}", String::from_utf8_lossy(slice))
}
