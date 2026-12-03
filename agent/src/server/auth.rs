use http::header::{HeaderName, HeaderValue};
use http::HeaderMap;

use crate::cmd::flags;
use crate::requestheaders;

pub fn agent_authorization_header(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    authorize_agent_headers(&mut headers, token);
    headers
}

pub fn authorize_agent_headers(headers: &mut HeaderMap, token: &str) {
    let cfg = flags::global();
    requestheaders::apply_agent_authentication(
        headers,
        token,
        &cfg.cf_access_client_id,
        &cfg.cf_access_client_secret,
    );
}

pub fn remote_authorization_header(token: &str, session_id: &str, ticket: &str) -> HeaderMap {
    let mut headers = agent_authorization_header(token);
    if let (Ok(k), Ok(v)) = (
        HeaderName::from_bytes(b"X-Lite-Remote-Session"),
        HeaderValue::from_str(session_id),
    ) {
        headers.insert(k, v);
    }
    if let (Ok(k), Ok(v)) = (
        HeaderName::from_bytes(b"X-Lite-Remote-Ticket"),
        HeaderValue::from_str(ticket),
    ) {
        headers.insert(k, v);
    }
    headers
}
