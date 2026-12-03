use std::collections::{HashMap, HashSet};

use crate::protocol::v2::{
    FirewallHostRule, FIREWALL_ACTION_ALLOW, FIREWALL_ACTION_DENY, FIREWALL_PROTO_TCP,
    FIREWALL_PROTO_UDP, FIREWALL_STACK_V4, FIREWALL_STACK_V6,
};

use super::protection::PROTECTION_NFT_TABLE;

pub const PLUS_NFT_TABLE: &str = "liteplus";
pub const PLUS_IPTABLES_CHAIN: &str = "LITE_PLUS";
pub const PLUS_COMMENT_MARK: &str = "lite-plus:";
pub const FIREWALLD_HOST_MARK: &str = "FIREWALLD_HOST_V1\n";

const CAP_NET_ADMIN: u32 = 12;

/// Pure-Rust FIPS 180-4 SHA-1 for deterministic `host_key` parity with Go `crypto/sha1`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
    }
    out
}

pub fn host_key(parts: &[&str]) -> String {
    let joined = parts.join("\x1f");
    let sum = sha1_digest(joined.as_bytes());
    let mut hex = String::with_capacity(24);
    for &b in &sum[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn plus_comment(id: &str) -> String {
    format!("{PLUS_COMMENT_MARK}{id}")
}

pub fn all_ports(raw: &str) -> bool {
    let port = raw.trim();
    port == "*" || port.eq_ignore_ascii_case("any")
}

pub fn valid_host_port(port: &str) -> bool {
    if all_ports(port) {
        return true;
    }
    let Some((from, to)) = port.split_once('-') else {
        return port.parse::<i32>().is_ok();
    };
    let (Ok(start), Ok(end)) = (from.parse::<i32>(), to.parse::<i32>()) else {
        return false;
    };
    start >= 1 && end >= start && end <= 65535
}

pub fn cap_effective_has_net_admin(status: &str) -> bool {
    for raw in status.lines() {
        let Some(rest) = raw.trim().strip_prefix("CapEff:") else {
            continue;
        };
        let mut hex = rest.trim();
        if hex.is_empty() {
            return false;
        }
        if hex.len() > 16 {
            hex = &hex[hex.len() - 16..];
        }
        return u64::from_str_radix(hex, 16)
            .map(|v| (v & (1u64 << CAP_NET_ADMIN)) != 0)
            .unwrap_or(false);
    }
    false
}

pub fn ufw_conf_enabled(raw: &str) -> bool {
    for line in raw.lines() {
        let trim = line.trim_end_matches('\r').trim();
        if trim.is_empty() || trim.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trim.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("ENABLED") {
            return val.trim().eq_ignore_ascii_case("yes");
        }
    }
    false
}

pub fn parse_firewalld_host_dump(text: &str) -> (Vec<String>, Vec<String>) {
    let Some(rest) = text.strip_prefix(FIREWALLD_HOST_MARK) else {
        return (Vec::new(), Vec::new());
    };
    let mut services = Vec::new();
    let mut ports = Vec::new();
    for line in rest.lines() {
        if let Some(val) = line.strip_prefix("SERVICES ") {
            services = val.split_whitespace().map(String::from).collect();
            continue;
        }
        if let Some(val) = line.strip_prefix("PORTS ") {
            ports = val.split_whitespace().map(String::from).collect();
        }
    }
    (services, ports)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    let hb = h.as_bytes();
    let nb = n.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = h[start..].find(&n) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_word_n = is_word_byte(nb[0]);
        let right_word_n = is_word_byte(nb[nb.len() - 1]);
        let left_ok = if pos == 0 {
            left_word_n
        } else {
            is_word_byte(hb[pos - 1]) != left_word_n
        };
        let right_ok = if end == hb.len() {
            right_word_n
        } else {
            is_word_byte(hb[end]) != right_word_n
        };
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn matches_complex_iptables(text: &str) -> bool {
    const WORDS: &[&str] = &[
        "docker",
        "fail2ban",
        "br-",
        "docker0",
        "multiport",
        "connlimit",
        "limit",
        "owner",
        "physdev",
        "policy",
        "helper",
        "recent",
    ];
    for w in WORDS {
        if contains_word_ci(text, w) {
            return true;
        }
    }
    // `set\s+--match-set`
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0].eq_ignore_ascii_case("set") && pair[1].eq_ignore_ascii_case("--match-set") {
            return true;
        }
    }
    false
}

fn parse_iptables_append(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("-A")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let trimmed = rest.trim_start();
    let ws = trimmed.find(char::is_whitespace)?;
    let chain = &trimmed[..ws];
    let body = trimmed[ws..].trim_start();
    if chain.is_empty() || body.is_empty() {
        return None;
    }
    Some((chain, body))
}

fn find_flag_value<'a>(body: &'a str, flag: &str) -> Option<&'a str> {
    let mut iter = body.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == flag {
            return iter.next();
        }
    }
    None
}

fn parse_dport(body: &str) -> Option<String> {
    let mut iter = body.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "--dport" || tok == "--dports" {
            let val = iter.next()?;
            if let Some((a, b)) = val.split_once(':') {
                if !a.is_empty()
                    && a.bytes().all(|c| c.is_ascii_digit())
                    && !b.is_empty()
                    && b.bytes().all(|c| c.is_ascii_digit())
                {
                    return Some(if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    });
                }
                return None;
            }
            if !val.is_empty() && val.bytes().all(|c| c.is_ascii_digit()) {
                return Some(val.to_string());
            }
            return None;
        }
    }
    None
}

pub fn iptables_comment(body: &str) -> String {
    let Some(idx) = body.find("--comment") else {
        return String::new();
    };
    let after = &body[idx + "--comment".len()..];
    if !after.starts_with(char::is_whitespace) {
        return String::new();
    }
    let rest = after.trim_start();
    if let Some(inner) = rest.strip_prefix('"') {
        if let Some(end) = inner.find('"') {
            return inner[..end].to_string();
        }
        return String::new();
    }
    if let Some(inner) = rest.strip_prefix('\'') {
        if let Some(end) = inner.find('\'') {
            return inner[..end].to_string();
        }
        return String::new();
    }
    rest.split_whitespace().next().unwrap_or("").to_string()
}

pub fn parse_iptables_save(raw: &str, stack: &str, chain: &str) -> Vec<FirewallHostRule> {
    let mut by_chain: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('*')
            || line.starts_with(':')
            || line == "COMMIT"
        {
            continue;
        }
        if line.contains(PLUS_COMMENT_MARK)
            || line.contains(&format!("-j {PLUS_IPTABLES_CHAIN}"))
        {
            continue;
        }
        let Some((ch, body)) = parse_iptables_append(line) else {
            continue;
        };
        by_chain
            .entry(ch.to_string())
            .or_default()
            .push((line.to_string(), body.to_string()));
    }
    let mut visited = HashSet::new();
    collect_iptables_chain(&by_chain, chain, stack, &mut visited)
}

fn collect_iptables_chain(
    by_chain: &HashMap<String, Vec<(String, String)>>,
    chain: &str,
    stack: &str,
    visited: &mut HashSet<String>,
) -> Vec<FirewallHostRule> {
    if chain.is_empty() || !visited.insert(chain.to_string()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(items) = by_chain.get(chain) {
        for (line, body) in items {
            let rule = classify_iptables_body(line, body, stack);
            let adoptable = rule.adoptable;
            out.push(rule);
            if adoptable {
                continue;
            }
            if let Some(target) = find_flag_value(body, "-j") {
                if follow_iptables_chain(target) {
                    out.extend(collect_iptables_chain(by_chain, target, stack, visited));
                }
            }
        }
    }
    out
}

fn follow_iptables_chain(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty()
        || name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | ';' | '|' | '\'' | '"'))
    {
        return false;
    }
    if matches!(
        name.to_ascii_uppercase().as_str(),
        "ACCEPT"
            | "DROP"
            | "REJECT"
            | "RETURN"
            | "LOG"
            | "ULOG"
            | "NFLOG"
            | "MASQUERADE"
            | "DNAT"
            | "SNAT"
            | "REDIRECT"
            | "MARK"
            | "CONNMARK"
            | "CHECKSUM"
            | "CT"
            | "NOTRACK"
            | "TPROXY"
            | "TEE"
            | "QUEUE"
            | "NFQUEUE"
            | "LITE_PLUS"
            | "INPUT"
            | "FORWARD"
            | "OUTPUT"
            | "PREROUTING"
            | "POSTROUTING"
    ) {
        return false;
    }
    !matches_complex_iptables(name)
}

fn classify_iptables_body(raw: &str, body: &str, stack: &str) -> FirewallHostRule {
    let mut rule = FirewallHostRule {
        key: host_key(&["iptables", stack, raw]),
        raw: raw.to_string(),
        stack: stack.to_string(),
        comment: iptables_comment(body),
        ..Default::default()
    };
    if find_flag_value(body, "-i").is_some()
        || matches_complex_iptables(body)
        || body.contains('!')
    {
        rule.reason = "complex".to_string();
        return rule;
    }
    let jump = find_flag_value(body, "-j")
        .filter(|v| matches!(*v, "ACCEPT" | "DROP" | "REJECT"));
    let proto = find_flag_value(body, "-p")
        .filter(|v| matches!(*v, "tcp" | "udp"));
    let (Some(jump), Some(proto)) = (jump, proto) else {
        rule.reason = "unsupported match".to_string();
        return rule;
    };
    let action = if jump == "ACCEPT" {
        FIREWALL_ACTION_ALLOW
    } else {
        FIREWALL_ACTION_DENY
    };
    let port = parse_dport(body).unwrap_or_else(|| "*".to_string());
    let source = find_flag_value(body, "-s").unwrap_or("").to_string();
    rule.adoptable = true;
    rule.action = action.to_string();
    rule.protocol = proto.to_ascii_lowercase();
    rule.port = port;
    rule.source = source;
    rule
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUfwLine {
    pub num: String,
    pub to: String,
    pub action: String,
    pub dir: String,
    pub from: String,
}

pub fn parse_ufw_line(line: &str) -> Option<ParsedUfwLine> {
    let trimmed = line.trim();
    let after_open = trimmed.strip_prefix('[')?;
    let close = after_open.find(']')?;
    let num = after_open[..close].trim();
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let rest = after_open[close + 1..].trim_start();
    if rest.is_empty() {
        return None;
    }
    // Scan whitespace-delimited tokens with byte offsets to find `(ALLOW|DENY|REJECT|LIMIT) (IN|OUT|FWD)`
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i > start {
            spans.push((start, i, &rest[start..i]));
        }
    }
    for idx in 1..spans.len().saturating_sub(2) {
        let act = spans[idx].2;
        let dir = spans[idx + 1].2;
        if matches!(
            act.to_ascii_uppercase().as_str(),
            "ALLOW" | "DENY" | "REJECT" | "LIMIT"
        ) && matches!(dir.to_ascii_uppercase().as_str(), "IN" | "OUT" | "FWD")
        {
            let to = rest[..spans[idx].0].trim();
            let from = rest[spans[idx + 2].0..].trim();
            if !to.is_empty() && !from.is_empty() {
                return Some(ParsedUfwLine {
                    num: num.to_string(),
                    to: to.to_string(),
                    action: act.to_ascii_uppercase(),
                    dir: dir.to_ascii_uppercase(),
                    from: from.to_string(),
                });
            }
        }
    }
    None
}

pub fn parse_ufw_status(raw: &str, stack: &str) -> Vec<FirewallHostRule> {
    parse_ufw_status_apps(raw, stack, &HashMap::new())
}

pub fn parse_ufw_status_apps(
    raw: &str,
    stack: &str,
    app_ports: &HashMap<String, String>,
) -> Vec<FirewallHostRule> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.contains(PLUS_COMMENT_MARK) {
            continue;
        }
        let v6 = line.contains("(v6)");
        if stack == FIREWALL_STACK_V4 && v6 {
            continue;
        }
        if stack == FIREWALL_STACK_V6 && !v6 {
            continue;
        }
        let Some(m) = parse_ufw_line(line) else {
            continue;
        };
        let from = ufw_from_field(&m.from);
        let mut rule = FirewallHostRule {
            key: host_key(&["ufw", stack, &m.num, line]),
            raw: line.to_string(),
            stack: stack.to_string(),
            comment: format!("ufw #{}", m.num),
            ..Default::default()
        };
        if m.dir != "IN" {
            rule.reason = "not inbound".to_string();
            out.push(rule);
            continue;
        }
        let mapped = match m.action.as_str() {
            "ALLOW" => FIREWALL_ACTION_ALLOW,
            "DENY" | "REJECT" => FIREWALL_ACTION_DENY,
            _ => {
                rule.reason = "complex".to_string();
                out.push(rule);
                continue;
            }
        };
        rule.action = mapped.to_string();
        rule.source = from;
        let (mut proto, mut port) = split_port_proto(&m.to);
        if proto.is_empty() || port.is_empty() {
            if let Some(spec) = app_ports.get(&ufw_app_name(&m.to)) {
                (proto, port) = split_port_proto(spec);
            }
        }
        if proto.is_empty() || port.is_empty() {
            rule.reason = "unsupported match".to_string();
            out.push(rule);
            continue;
        }
        rule.adoptable = true;
        rule.protocol = proto;
        rule.port = port;
        out.push(rule);
    }
    out
}

pub fn ufw_app_name(to: &str) -> String {
    to.trim()
        .strip_suffix("(v6)")
        .unwrap_or(to.trim())
        .trim()
        .to_string()
}

pub fn parse_ufw_app_info(info: &str) -> String {
    for line in info.lines() {
        let trim = line.trim();
        let lower = trim.to_ascii_lowercase();
        if !lower.starts_with("ports:") {
            continue;
        }
        let rest = trim["ports:".len()..].trim();
        if rest.is_empty() || rest.contains(',') || rest.contains('|') {
            return String::new();
        }
        let (proto, port) = split_port_proto(rest);
        if proto.is_empty() || port.is_empty() {
            return String::new();
        }
        return format!("{port}/{proto}");
    }
    String::new()
}

fn ufw_from_field(raw: &str) -> String {
    let mut from = raw.split('#').next().unwrap_or("").trim();
    from = from.strip_suffix("(v6)").unwrap_or(from).trim();
    from = from.strip_suffix("(log)").unwrap_or(from).trim();
    if from.is_empty() || from.eq_ignore_ascii_case("anywhere") {
        return String::new();
    }
    from.to_string()
}

pub fn split_port_proto(to: &str) -> (String, String) {
    let mut to = to.trim();
    to = to.strip_suffix("(v6)").unwrap_or(to).trim();
    if to.is_empty() {
        return (String::new(), String::new());
    }
    if let Some((port_raw, proto_raw)) = to.split_once('/') {
        let proto = proto_raw.trim().to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            return (String::new(), String::new());
        }
        let port = port_raw.trim().replace(':', "-");
        if all_ports(&port) || port.eq_ignore_ascii_case("anywhere") {
            return (proto, "*".to_string());
        }
        if !valid_host_port(&port) {
            return (String::new(), String::new());
        }
        return (proto, port);
    }
    if to.eq_ignore_ascii_case("anywhere") {
        return (String::new(), String::new());
    }
    if to.parse::<i32>().is_ok() {
        return ("tcp".to_string(), to.to_string());
    }
    (String::new(), String::new())
}

pub fn parse_nft_ruleset(raw: &str) -> Vec<FirewallHostRule> {
    let mut out = Vec::new();
    let (mut family, mut table, mut chain) = (String::new(), String::new(), String::new());
    let mut skip_table = false;
    for line in raw.lines() {
        let trim = line.trim();
        if trim.starts_with("table ") {
            let (f, t, skip) = nft_table_header(trim);
            family = f;
            table = t;
            skip_table = skip;
            chain.clear();
            continue;
        }
        if skip_table {
            continue;
        }
        if trim.starts_with("chain ") {
            let fields: Vec<&str> = trim.split_whitespace().collect();
            if fields.len() >= 2 {
                chain = fields[1].trim_end_matches('{').to_string();
            }
            continue;
        }
        if nft_skip_host_line(trim, &chain) {
            continue;
        }
        if trim.contains("dnat")
            || trim.contains("snat")
            || trim.contains("masquerade")
            || trim.contains("redirect")
        {
            continue;
        }
        if !nft_rule_line(trim) {
            continue;
        }
        out.push(nft_simple_line(trim, &family, &table, &chain));
    }
    out
}

fn nft_table_header(trim: &str) -> (String, String, bool) {
    let cleaned = trim.trim().trim_end_matches('{');
    let fields: Vec<&str> = cleaned.split_whitespace().collect();
    if fields.len() < 3 {
        return (String::new(), String::new(), true);
    }
    let family = fields[1].to_string();
    let table = fields[2].to_string();
    let skip = matches!(
        table.as_str(),
        PLUS_NFT_TABLE | PROTECTION_NFT_TABLE | "nat" | "mangle" | "raw"
    ) || matches!(family.as_str(), "arp" | "bridge" | "netdev");
    (family, table, skip)
}

pub fn parse_firewalld_ports(raw: &str) -> Vec<FirewallHostRule> {
    firewalld_port_rules("", raw, "firewalld-port")
}

pub fn parse_firewalld_service(name: &str, info: &str) -> Vec<FirewallHostRule> {
    let mut ports = Vec::new();
    for line in info.lines() {
        let trim = line.trim();
        if trim.to_ascii_lowercase().starts_with("ports:") {
            ports.extend(trim["ports:".len()..].split_whitespace().map(String::from));
        }
    }
    firewalld_port_rules(name, &ports.join(" "), "firewalld-service")
}

fn firewalld_port_rules(name: &str, raw: &str, kind: &str) -> Vec<FirewallHostRule> {
    let mut out = Vec::new();
    for field in raw.split_whitespace() {
        let (proto, port) = split_port_proto(field);
        if proto.is_empty() || port.is_empty() {
            continue;
        }
        let comment = if kind == "firewalld-service" {
            format!("{kind} {name}")
        } else {
            format!("{kind} {port}/{proto}")
        };
        let raw_s = format!("{name} {field}").trim().to_string();
        for stack in [FIREWALL_STACK_V4, FIREWALL_STACK_V6] {
            out.push(FirewallHostRule {
                key: host_key(&[kind, name, stack, &proto, &port]),
                adoptable: true,
                action: FIREWALL_ACTION_ALLOW.to_string(),
                protocol: proto.clone(),
                port: port.clone(),
                source: String::new(),
                stack: stack.to_string(),
                comment: comment.clone(),
                raw: raw_s.clone(),
                reason: String::new(),
            });
        }
    }
    out
}

fn nft_skip_host_line(trim: &str, chain: &str) -> bool {
    if trim.contains(PLUS_COMMENT_MARK) || trim.starts_with('}') {
        return true;
    }
    if chain.eq_ignore_ascii_case(PLUS_IPTABLES_CHAIN) {
        return true;
    }
    let lower = trim.to_ascii_lowercase();
    let chain_lower = PLUS_IPTABLES_CHAIN.to_ascii_lowercase();
    if lower.contains(&format!("jump {chain_lower}"))
        || lower.contains(&format!("goto {chain_lower}"))
    {
        return true;
    }
    if lower.starts_with("type ") || lower.starts_with("policy ") || lower.starts_with("hook ") {
        return true;
    }
    if lower.contains("hook") && lower.contains("priority") {
        return true;
    }
    false
}

fn nft_rule_line(trim: &str) -> bool {
    let lower = trim.to_ascii_lowercase();
    lower.contains("accept")
        || lower.contains("drop")
        || lower.contains("reject")
        || lower.contains("jump")
        || lower.contains("goto")
        || lower.contains("dport")
}

fn strip_nft_handle_suffix(raw: &str) -> (&str, String) {
    let Some(idx) = raw.rfind('#') else {
        return (raw, String::new());
    };
    let tail = raw[idx + 1..].trim();
    let lower = tail.to_ascii_lowercase();
    if let Some(after) = lower.strip_prefix("handle") {
        if after.starts_with(char::is_whitespace) {
            let num = after.trim();
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                return (raw[..idx].trim(), num.to_string());
            }
        }
    }
    (raw, String::new())
}

fn nft_simple_line(line: &str, family: &str, table: &str, chain: &str) -> FirewallHostRule {
    let trimmed = line.trim();
    let (raw_body, handle) = strip_nft_handle_suffix(trimmed);
    let lower_body = raw_body.to_ascii_lowercase();
    let stack = if family == "ip6" || lower_body.contains("ip6") {
        FIREWALL_STACK_V6
    } else {
        FIREWALL_STACK_V4
    };
    let mut rule = FirewallHostRule {
        key: host_key(&["nft", family, table, chain, &handle, raw_body]),
        raw: trimmed.to_string(),
        stack: stack.to_string(),
        ..Default::default()
    };
    if !handle.is_empty() && !family.is_empty() && !table.is_empty() && !chain.is_empty() {
        rule.comment = format!("nft {family} {table} {chain} {handle}");
    }
    if lower_body.contains("iif")
        || lower_body.contains("oif")
        || lower_body.contains("goto")
        || lower_body.contains("jump")
        || lower_body.contains("limit")
        || lower_body.contains("set")
    {
        rule.reason = "complex".to_string();
        return rule;
    }
    let action = nft_action(&lower_body);
    if action.is_empty() {
        rule.reason = "unsupported match".to_string();
        return rule;
    }
    let proto = if lower_body.contains("tcp") {
        FIREWALL_PROTO_TCP
    } else if lower_body.contains("udp") {
        FIREWALL_PROTO_UDP
    } else {
        rule.reason = "unsupported match".to_string();
        return rule;
    };
    let mut port = String::new();
    let parts: Vec<&str> = lower_body.split_whitespace().collect();
    for (i, &part) in parts.iter().enumerate() {
        if part == "dport" {
            if let Some(&next) = parts.get(i + 1) {
                port = next
                    .replace(':', "-")
                    .trim_matches(|c| c == '{' || c == '}')
                    .trim()
                    .to_string();
                break;
            }
        }
    }
    port = port.replace(':', "-");
    if all_ports(&port) || port.is_empty() {
        port = "*".to_string();
    } else if port.contains(',') || !valid_host_port(&port) {
        rule.reason = "unsupported match".to_string();
        return rule;
    }
    let mut source = String::new();
    for key in ["ip saddr", "ip6 saddr"] {
        if let Some(idx) = lower_body.find(key) {
            let rest = lower_body[idx + key.len()..].trim();
            if let Some(first) = rest.split_whitespace().next() {
                source = first.to_string();
            }
        }
    }
    rule.adoptable = true;
    rule.action = action.to_string();
    rule.protocol = proto.to_string();
    rule.port = port;
    rule.source = source;
    rule
}

fn nft_action(lower: &str) -> &'static str {
    for tok in lower.split_whitespace().rev() {
        match tok.trim_matches(|c| c == '"' || c == '\'') {
            "accept" => return FIREWALL_ACTION_ALLOW,
            "drop" | "reject" => return FIREWALL_ACTION_DENY,
            _ => {}
        }
    }
    ""
}

pub fn parse_windows_rules(raw: &str) -> Vec<FirewallHostRule> {
    let mut out = Vec::new();
    let blocks: Vec<&str> = raw.split("Rule Name:").collect();
    for block in blocks.iter().skip(1) {
        let mut fields: HashMap<String, String> = HashMap::new();
        let name = block.lines().next().unwrap_or("").trim().to_string();
        fields.insert("name".to_string(), name.clone());
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                fields.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let dir = fields.get("direction").map(String::as_str).unwrap_or("");
        if !dir.is_empty() && !dir.eq_ignore_ascii_case("in") {
            continue;
        }
        let proto = fields
            .get("protocol")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let mut port = fields.get("localport").cloned().unwrap_or_default();
        let local_ip = fields.get("localip").map(String::as_str).unwrap_or("");
        let stack = if local_ip.contains(':') || name.to_ascii_lowercase().contains("ipv6") {
            FIREWALL_STACK_V6
        } else {
            FIREWALL_STACK_V4
        };
        let mut rule = FirewallHostRule {
            key: host_key(&["windows", &name, &proto, &port]),
            raw: block.trim().to_string(),
            comment: name,
            stack: stack.to_string(),
            ..Default::default()
        };
        if proto != "tcp" && proto != "udp" {
            rule.reason = "unsupported match".to_string();
            out.push(rule);
            continue;
        }
        if port.contains(',') {
            rule.reason = "unsupported match".to_string();
            out.push(rule);
            continue;
        }
        if all_ports(&port) || port.is_empty() {
            port = "*".to_string();
        } else {
            port = port.replace(':', "-");
            if !valid_host_port(&port) {
                rule.reason = "unsupported match".to_string();
                out.push(rule);
                continue;
            }
        }
        let action_raw = fields.get("action").map(String::as_str).unwrap_or("");
        let action = if action_raw.eq_ignore_ascii_case("block") {
            FIREWALL_ACTION_DENY
        } else {
            FIREWALL_ACTION_ALLOW
        };
        rule.adoptable = true;
        rule.action = action.to_string();
        rule.protocol = proto;
        rule.port = port;
        if let Some(remote) = fields.get("remoteip") {
            if !remote.is_empty() && !remote.eq_ignore_ascii_case("any") {
                rule.source = remote.clone();
            }
        }
        out.push(rule);
    }
    out
}
