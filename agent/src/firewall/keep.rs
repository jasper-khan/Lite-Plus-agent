use std::collections::HashSet;
use std::net::IpAddr;

use crate::protocol::v2::{
    FirewallHole, FirewallIntent, FirewallRule, FIREWALL_ACTION_ALLOW, FIREWALL_ACTION_DENY,
    FIREWALL_ORIGIN_KEEP, FIREWALL_PROTO_TCP, FIREWALL_PROTO_UDP, FIREWALL_STACK_V4,
    FIREWALL_STACK_V6,
};

use super::engine::{enabled_rules, live_holes, load_persist, stack_allowed};
use super::parse::all_ports;
use super::ssh::detected_ssh_port;

pub fn ssh_port_of(intent: &FirewallIntent) -> String {
    let port = keep_port(&intent.ssh_port);
    if !port.is_empty() {
        return port;
    }
    keep_port(&detected_ssh_port())
}

pub fn port_spec_ok(raw: &str) -> bool {
    let raw = raw.trim();
    if all_ports(raw) {
        return true;
    }
    let Some((from, to)) = raw.split_once('-') else {
        return !keep_port(raw).is_empty();
    };
    let a = keep_port(from);
    let b = keep_port(to);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let ai: i32 = a.parse().unwrap_or(0);
    let bi: i32 = b.parse().unwrap_or(0);
    ai <= bi
}

pub fn source_ok(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        return true;
    }
    !raw.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t' | '\n' | '\r' | ';' | '"' | '\'' | '`' | '$' | '|' | '&' | '{' | '}' | '(' | ')' | '\\' | '%'
        )
    })
}

pub fn rule_id_ok(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() > 64 {
        return false;
    }
    raw.bytes().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-')
    })
}

pub fn rule_safe(rule: &FirewallRule) -> bool {
    if !rule_id_ok(&rule.id) {
        return false;
    }
    if !matches!(rule.protocol.as_str(), FIREWALL_PROTO_TCP | FIREWALL_PROTO_UDP) {
        return false;
    }
    let action = rule.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        FIREWALL_ACTION_ALLOW | FIREWALL_ACTION_DENY | ""
    ) {
        return false;
    }
    if !matches!(rule.stack.as_str(), FIREWALL_STACK_V4 | FIREWALL_STACK_V6) {
        return false;
    }
    port_spec_ok(&rule.port) && source_ok(&rule.source)
}

pub fn hole_safe(hole: &FirewallHole) -> bool {
    rule_safe(&FirewallRule {
        action: FIREWALL_ACTION_ALLOW.to_string(),
        protocol: hole.protocol.clone(),
        port: hole.port.clone(),
        stack: hole.stack.clone(),
        ..Default::default()
    })
}

pub fn keep_port(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.parse::<i32>() {
        Ok(port) if (1..=65535).contains(&port) => port.to_string(),
        _ => String::new(),
    }
}

pub fn filter_omitted_keep(intent: &FirewallIntent, rules: Vec<FirewallRule>) -> Vec<FirewallRule> {
    if intent.omit_keep.is_empty() || rules.is_empty() {
        return rules;
    }
    let skip: HashSet<String> = intent
        .omit_keep
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if skip.is_empty() {
        return rules;
    }
    rules
        .into_iter()
        .filter(|r| !skip.contains(&r.comment.trim().to_ascii_lowercase()))
        .collect()
}

pub fn keep_tcp(port: &str, comment: &str) -> Vec<FirewallRule> {
    let port = keep_port(port);
    if port.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2);
    for stack in [FIREWALL_STACK_V4, FIREWALL_STACK_V6] {
        if !stack_allowed(stack) {
            continue;
        }
        out.push(FirewallRule {
            id: format!("keep-{stack}-{port}"),
            enabled: true,
            action: FIREWALL_ACTION_ALLOW.to_string(),
            protocol: FIREWALL_PROTO_TCP.to_string(),
            port: port.clone(),
            source: String::new(),
            stack: stack.to_string(),
            comment: comment.to_string(),
            origin: FIREWALL_ORIGIN_KEEP.to_string(),
            priority: 1,
            inbound_id: String::new(),
            host_key: String::new(),
        });
    }
    out
}

#[cfg(target_os = "windows")]
pub fn keep_rules(intent: &FirewallIntent) -> Vec<FirewallRule> {
    let mut out = Vec::new();
    out.extend(keep_tcp("3389", "RDP"));
    out.extend(keep_tcp("5985", "WinRM"));
    out.extend(keep_tcp("5986", "WinRM HTTPS"));
    out.extend(keep_tcp(&ssh_port_of(intent), "SSH"));
    filter_omitted_keep(intent, out)
}

#[cfg(not(target_os = "windows"))]
pub fn keep_rules(intent: &FirewallIntent) -> Vec<FirewallRule> {
    filter_omitted_keep(intent, keep_tcp(&ssh_port_of(intent), "SSH"))
}

pub fn each_keep_rule<F>(intent: &FirewallIntent, mut f: F)
where
    F: FnMut(FirewallRule),
{
    if !intent.default_deny4 && !intent.default_deny6 {
        return;
    }
    for rule in keep_rules(intent) {
        if rule.stack == FIREWALL_STACK_V4 && !intent.default_deny4 {
            continue;
        }
        if rule.stack == FIREWALL_STACK_V6 && !intent.default_deny6 {
            continue;
        }
        if !stack_allowed(&rule.stack) || !rule_safe(&rule) {
            continue;
        }
        f(rule);
    }
}

pub fn source_fits_stack(source: &str, stack: &str) -> bool {
    let source = source.trim();
    if source.is_empty() {
        return true;
    }
    let host = source.split('/').next().unwrap_or(source).trim();
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    let is4 = match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    };
    if stack == FIREWALL_STACK_V6 {
        !is4
    } else {
        is4
    }
}

pub fn rule_applies_to_stack(rule: &FirewallRule, stack: &str) -> bool {
    if stack != FIREWALL_STACK_V4 && stack != FIREWALL_STACK_V6 {
        return false;
    }
    if !source_fits_stack(&rule.source, stack) {
        return false;
    }
    let declared = rule.stack.trim();
    if declared.is_empty() {
        return true;
    }
    declared == stack
}

pub fn hole_applies_to_stack(hole: &FirewallHole, stack: &str) -> bool {
    rule_applies_to_stack(
        &FirewallRule {
            action: FIREWALL_ACTION_ALLOW.to_string(),
            protocol: hole.protocol.clone(),
            port: hole.port.clone(),
            stack: hole.stack.clone(),
            ..Default::default()
        },
        stack,
    )
}

pub fn each_stacked_rule<F>(rule: &FirewallRule, mut f: F)
where
    F: FnMut(FirewallRule),
{
    for stack in [FIREWALL_STACK_V4, FIREWALL_STACK_V6] {
        if !stack_allowed(stack) || !rule_applies_to_stack(rule, stack) {
            continue;
        }
        let mut next = rule.clone();
        next.stack = stack.to_string();
        f(next);
    }
}

pub fn persist_wants_marked_allows(stack: &str) -> bool {
    let Some(state) = load_persist() else {
        return false;
    };
    intent_wants_marked_allows(&state.intent, &state.listen_holes, stack)
}

pub fn intent_wants_marked_allows(
    intent: &FirewallIntent,
    holes: &[FirewallHole],
    stack: &str,
) -> bool {
    if stack != FIREWALL_STACK_V4 && stack != FIREWALL_STACK_V6 {
        return false;
    }
    for rule in enabled_rules(intent) {
        if rule.action.trim().eq_ignore_ascii_case(FIREWALL_ACTION_DENY) {
            continue;
        }
        if rule_applies_to_stack(&rule, stack) {
            return true;
        }
    }
    let deny = (stack == FIREWALL_STACK_V4 && intent.default_deny4)
        || (stack == FIREWALL_STACK_V6 && intent.default_deny6);
    if !deny {
        return false;
    }
    for hole in live_holes(intent, holes) {
        if hole_applies_to_stack(&hole, stack) {
            return true;
        }
    }
    let mut want = false;
    each_keep_rule(intent, |rule| {
        if want || rule.action.trim().eq_ignore_ascii_case(FIREWALL_ACTION_DENY) {
            return;
        }
        if rule_applies_to_stack(&rule, stack) {
            want = true;
        }
    });
    want
}
