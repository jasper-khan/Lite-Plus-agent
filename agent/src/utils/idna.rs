use std::net::IpAddr;
use url::Url;

/// Converts an internationalized domain name (IDN) inside a URL into ASCII
/// Compatible Encoding (ACE / Punycode), e.g.
/// `"https://中文域名.com"` -> `"https://xn--fiq228c.com"`.
pub fn convert_idn_to_ascii(url_str: &str) -> Result<String, String> {
    let parsed = Url::parse(url_str).map_err(|e| e.to_string())?;
    let host_str = parsed.host_str().unwrap_or("");

    // Strip brackets for IPv6 check.
    let bare_host = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);

    let converted = if bare_host.parse::<IpAddr>().is_ok() {
        parsed.to_string()
    } else {
        let ascii_host =
            idna::domain_to_ascii(bare_host).map_err(|e| format!("idna to ascii: {e:?}"))?;
        let mut rebuilt = parsed.clone();
        rebuilt
            .set_host(Some(&ascii_host))
            .map_err(|e| e.to_string())?;
        rebuilt.to_string()
    };

    // Match Go url.Parse().String(): do not append a synthetic trailing '/'
    // when the original URL had no path component after authority.
    if !url_has_explicit_path(url_str) && converted.ends_with('/') {
        Ok(converted[..converted.len() - 1].to_string())
    } else {
        Ok(converted)
    }
}

fn url_has_explicit_path(raw: &str) -> bool {
    let Some(after_scheme) = raw.find("://").map(|i| &raw[i + 3..]) else {
        return raw.contains('/');
    };
    let authority_end = after_scheme
        .find(['?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme[..authority_end].contains('/')
}
