use http::header::{HeaderName, HeaderValue, AUTHORIZATION};
use http::HeaderMap;

pub const CLOUDFLARE_ACCESS_CLIENT_ID_HEADER: &str = "CF-Access-Client-Id";
pub const CLOUDFLARE_ACCESS_CLIENT_SECRET_HEADER: &str = "CF-Access-Client-Secret";

/// Adds Cloudflare Access service-token credentials when both values are configured.
/// Partial credentials are deliberately ignored; runtime configuration validation
/// reports that case before the agent starts.
pub fn apply_cloudflare_access(headers: &mut HeaderMap, client_id: &str, client_secret: &str) {
    if client_id.is_empty() || client_secret.is_empty() {
        return;
    }
    if let (Ok(id_name), Ok(id_val), Ok(sec_name), Ok(sec_val)) = (
        HeaderName::from_bytes(CLOUDFLARE_ACCESS_CLIENT_ID_HEADER.as_bytes()),
        HeaderValue::from_str(client_id),
        HeaderName::from_bytes(CLOUDFLARE_ACCESS_CLIENT_SECRET_HEADER.as_bytes()),
        HeaderValue::from_str(client_secret),
    ) {
        headers.insert(id_name, id_val);
        headers.insert(sec_name, sec_val);
    }
}

/// Keeps Lite agent authentication separate from the Cloudflare Access service token.
/// Both authentication layers can coexist on the same HTTP or WebSocket handshake.
pub fn apply_agent_authentication(
    headers: &mut HeaderMap,
    token: &str,
    client_id: &str,
    client_secret: &str,
) {
    if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
        headers.insert(AUTHORIZATION, val);
    }
    apply_cloudflare_access(headers, client_id, client_secret);
}
