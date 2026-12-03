use std::collections::HashSet;

use crate::protocol::v2::{
    FirewallHole, FirewallIntent, FirewallRule, FIREWALL_ACTION_ALLOW, FIREWALL_ACTION_DENY,
    FIREWALL_BACKEND_FIREWALLD, FIREWALL_BACKEND_UFW, FIREWALL_STACK_V4, FIREWALL_STACK_V6,
};

use super::engine::{enabled_rules, live_holes, match_port, stack_allowed};
use super::keep::{each_keep_rule, each_stacked_rule};
use super::nft::{nft_quoted_tokens, NftInputHook};
use super::parse::{all_ports, plus_comment, PLUS_IPTABLES_CHAIN, PLUS_NFT_TABLE};

pub fn default_deny_blocked(backend: &str, outer: &[String]) -> bool {
    if backend == FIREWALL_BACKEND_UFW || backend == FIREWALL_BACKEND_FIREWALLD {
        return false;
    }
    outer
        .iter()
        .any(|name| name == FIREWALL_BACKEND_UFW || name == FIREWALL_BACKEND_FIREWALLD)
}

pub fn plus_rule_mark(rule: &FirewallRule) -> String {
    let id = rule.id.trim();
    if !id.is_empty() {
        return plus_comment(id);
    }
    let comment = rule.comment.trim();
    if !comment.is_empty() {
        return plus_comment(comment);
    }
    let fallback = format!("{}-{}", rule.protocol, rule.port);
    let trimmed = fallback.trim();
    if trimmed.is_empty() || trimmed == "-" {
        String::new()
    } else {
        plus_comment(trimmed)
    }
}

pub fn nft_rule_tokens(rule: &FirewallRule) -> Vec<String> {
    let mut tokens = if rule.stack == FIREWALL_STACK_V6 {
        let mut t = vec!["meta".to_string(), "nfproto".to_string(), "ipv6".to_string()];
        if !rule.source.is_empty() {
            t.push("ip6".to_string());
            t.push("saddr".to_string());
            t.push(rule.source.clone());
        }
        t
    } else {
        let mut t = vec!["meta".to_string(), "nfproto".to_string(), "ipv4".to_string()];
        if !rule.source.is_empty() {
            t.push("ip".to_string());
            t.push("saddr".to_string());
            t.push(rule.source.clone());
        }
        t
    };
    tokens.push(rule.protocol.clone());
    if !all_ports(&rule.port) {
        let port = if rule.port.contains('-') {
            let (from, to) = match_port(&rule.port);
            format!("{from}-{to}")
        } else {
            rule.port.clone()
        };
        tokens.push("dport".to_string());
        tokens.push(port);
    }
    if rule.action == FIREWALL_ACTION_DENY {
        tokens.push("drop".to_string());
    } else {
        tokens.push("accept".to_string());
    }
    let mark = plus_rule_mark(rule);
    if !mark.is_empty() {
        tokens.push("comment".to_string());
        tokens.push(mark);
    }
    tokens
}

pub fn nft_rule(rule: &FirewallRule) -> String {
    nft_quoted_tokens(&nft_rule_tokens(rule)).join(" ")
}

pub fn nft_plus_chain_body(intent: &FirewallIntent, holes: &[FirewallHole]) -> String {
    let mut b = String::new();
    b.push_str("    iif lo accept\n");
    b.push_str("    ct state established,related accept\n");
    if stack_allowed(FIREWALL_STACK_V4) {
        b.push_str("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n");
    }
    if stack_allowed(FIREWALL_STACK_V6) {
        b.push_str("    ip6 nexthdr ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
    }
    if intent.block_ping4 && stack_allowed(FIREWALL_STACK_V4) {
        b.push_str("    ip protocol icmp icmp type echo-request drop\n");
    }
    if intent.block_ping6 && stack_allowed(FIREWALL_STACK_V6) {
        b.push_str("    ip6 nexthdr ipv6-icmp icmpv6 type echo-request drop\n");
    }
    for rule in enabled_rules(intent) {
        each_stacked_rule(&rule, |next| {
            b.push_str(&format!("    {}\n", nft_rule(&next)));
        });
    }
    if intent.default_deny4 || intent.default_deny6 {
        for hole in live_holes(intent, holes) {
            let hole_rule = FirewallRule {
                action: FIREWALL_ACTION_ALLOW.to_string(),
                protocol: hole.protocol,
                port: hole.port,
                stack: hole.stack,
                comment: hole.comment,
                ..Default::default()
            };
            each_stacked_rule(&hole_rule, |next| {
                b.push_str(&format!("    {}\n", nft_rule(&next)));
            });
        }
        each_keep_rule(intent, |rule| {
            b.push_str(&format!("    {}\n", nft_rule(&rule)));
        });
        if intent.default_deny4 && stack_allowed(FIREWALL_STACK_V4) {
            b.push_str("    meta nfproto ipv4 drop\n");
        }
        if intent.default_deny6 && stack_allowed(FIREWALL_STACK_V6) {
            b.push_str("    meta nfproto ipv6 drop\n");
        }
    }
    b
}

pub fn nft_table_script(intent: &FirewallIntent, holes: &[FirewallHole]) -> String {
    let mut b = String::new();
    b.push_str(&format!("table inet {PLUS_NFT_TABLE} {{\n"));
    b.push_str("  chain input {\n");
    b.push_str("    type filter hook input priority -150; policy accept;\n");
    b.push_str("  }\n}\n");
    b.push_str(&format!("flush chain inet {PLUS_NFT_TABLE} input\n"));
    b.push_str(&format!("table inet {PLUS_NFT_TABLE} {{\n"));
    b.push_str("  chain input {\n");
    b.push_str(&nft_plus_chain_body(intent, holes));
    b.push_str("  }\n}\n");
    b
}

pub fn nft_attach_script(
    hooks: &[NftInputHook],
    intent: &FirewallIntent,
    holes: &[FirewallHole],
) -> String {
    let body = nft_plus_chain_body(intent, holes);
    let mut seen = HashSet::new();
    let mut b = String::new();
    for hook in hooks {
        let key = format!("{} {}", hook.family, hook.table);
        if !seen.insert(key) {
            continue;
        }
        b.push_str(&format!("table {} {} {{\n", hook.family, hook.table));
        b.push_str(&format!("  chain {PLUS_IPTABLES_CHAIN} {{\n"));
        b.push_str("  }\n}\n");
        b.push_str(&format!(
            "flush chain {} {} {PLUS_IPTABLES_CHAIN}\n",
            hook.family, hook.table
        ));
        b.push_str(&format!("table {} {} {{\n", hook.family, hook.table));
        b.push_str(&format!("  chain {PLUS_IPTABLES_CHAIN} {{\n"));
        b.push_str(&body);
        b.push_str("  }\n}\n");
    }
    b
}

pub fn iptables_args(rule: &FirewallRule) -> Vec<String> {
    let mut args = Vec::new();
    if !rule.source.is_empty() {
        args.push("-s".to_string());
        args.push(rule.source.clone());
    }
    args.push("-p".to_string());
    args.push(rule.protocol.clone());
    if !all_ports(&rule.port) {
        let (from, to) = match_port(&rule.port);
        if from == to {
            args.push("--dport".to_string());
            args.push(from.to_string());
        } else {
            args.push("-m".to_string());
            args.push("multiport".to_string());
            args.push("--dports".to_string());
            args.push(format!("{from}:{to}"));
        }
    }
    let mark = plus_rule_mark(rule);
    if !mark.is_empty() {
        args.push("-m".to_string());
        args.push("comment".to_string());
        args.push("--comment".to_string());
        args.push(mark);
    }
    args.push("-j".to_string());
    if rule.action == FIREWALL_ACTION_DENY {
        args.push("DROP".to_string());
    } else {
        args.push("ACCEPT".to_string());
    }
    args
}

pub fn ufw_drop_all(stack: &str) -> Vec<String> {
    let (from, id) = if stack == FIREWALL_STACK_V6 {
        ("::/0", "drop-v6")
    } else {
        ("0.0.0.0/0", "drop-v4")
    };
    vec![
        "deny".to_string(),
        "in".to_string(),
        "from".to_string(),
        from.to_string(),
        "to".to_string(),
        "any".to_string(),
        "comment".to_string(),
        plus_comment(id),
    ]
}

pub fn ufw_args(rule: &FirewallRule) -> Vec<String> {
    let action = if rule.action == FIREWALL_ACTION_DENY {
        "deny"
    } else {
        "allow"
    };
    let mut args = vec![action.to_string(), "proto".to_string(), rule.protocol.clone()];
    args.push("from".to_string());
    if !rule.source.is_empty() {
        args.push(rule.source.clone());
    } else if rule.stack == FIREWALL_STACK_V4 {
        args.push("0.0.0.0/0".to_string());
    } else {
        args.push("::/0".to_string());
    }
    args.push("to".to_string());
    args.push("any".to_string());
    if !all_ports(&rule.port) {
        args.push("port".to_string());
        args.push(rule.port.replace('-', ":"));
    }
    args.push("comment".to_string());
    args.push(plus_comment(&rule.id));
    args
}

#[cfg(target_os = "linux")]
pub mod imp {
    use super::*;
    use crate::firewall::engine::{
        enabled_rules, intent_idle, live_holes, load_persist, stack_allowed, state_path, Backend,
        ERR_UNSUPPORTED,
    };
    use crate::firewall::exec::{look_path, run_cmd, run_cmd_stdin, CMD_TIMEOUT, DUMP_TIMEOUT};
    use crate::firewall::install::can_install_nftables;
    use crate::firewall::keep::{
        each_keep_rule, each_stacked_rule, hole_applies_to_stack, hole_safe, keep_rules,
        persist_wants_marked_allows, rule_applies_to_stack,
    };
    use crate::firewall::nft::attach::{
        attach_plus_to_foreign_inet, detach_plus_from_foreign_inet, inet_plus_jump_live,
        leftover_inet_plus_table, list_plus_inet_table, live_foreign_inet_input_hooks,
    };
    use crate::firewall::nft::{
        iptables_filter_owned_by_host, iptables_input_jumps_to_plus, nft_table_looks_live,
        nft_table_looks_present, plus_rules_stale_decision,
    };
    use crate::firewall::parse::{
        cap_effective_has_net_admin, parse_firewalld_host_dump, parse_firewalld_ports,
        parse_firewalld_service, parse_iptables_save, parse_nft_ruleset, parse_ufw_app_info,
        parse_ufw_line, parse_ufw_status_apps, split_port_proto, ufw_app_name, ufw_conf_enabled,
        FIREWALLD_HOST_MARK, PLUS_COMMENT_MARK, PLUS_IPTABLES_CHAIN, PLUS_NFT_TABLE,
    };
    use crate::firewall::ssh::detected_ssh_port;
    use crate::protocol::v2::{
        FirewallHostRule, FirewallResultParams, FIREWALL_BACKEND_IPTABLES, FIREWALL_BACKEND_NFT,
        FIREWALL_BACKEND_NONE, FIREWALL_KIND_SNAPSHOT, FIREWALL_STATUS_OK,
        FIREWALL_STATUS_UNSUPPORTED,
    };
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::Path;

    const IPT_DUMP_SEP: &str = "#####LITEPLUS_IP6#####";
    const NFT_HOST_MARK: &str = "NFT_HOST_V1\n";
    const UFW_DUMP_MARK: &str = "UFW_FILES_V1\n";
    const UFW_USER_RULES: &str = "/etc/ufw/user.rules";
    const UFW_USER6_RULES: &str = "/etc/ufw/user6.rules";

    pub struct LinuxBackend {
        pub kind: String,
    }

    pub fn current_linux_backend() -> Box<dyn Backend> {
        Box::new(LinuxBackend {
            kind: detect_linux_backend(),
        })
    }

    pub fn detect_linux_backend() -> String {
        if ufw_active() {
            return FIREWALL_BACKEND_UFW.to_string();
        }
        if firewalld_active() {
            return FIREWALL_BACKEND_FIREWALLD.to_string();
        }
        if look_path("iptables") && host_owns_iptables_filter() {
            return FIREWALL_BACKEND_IPTABLES.to_string();
        }
        if look_path("nft") {
            return FIREWALL_BACKEND_NFT.to_string();
        }
        if look_path("iptables") {
            return FIREWALL_BACKEND_IPTABLES.to_string();
        }
        FIREWALL_BACKEND_NONE.to_string()
    }

    pub fn watch_ready() -> bool {
        privileged()
    }

    pub fn host_owns_iptables_filter() -> bool {
        let (mut nft_filter, mut nft6) = (String::new(), String::new());
        if look_path("nft") {
            nft_filter =
                run_cmd(CMD_TIMEOUT, "nft", &["list", "chain", "ip", "filter", "INPUT"])
                    .unwrap_or_default();
            nft6 = run_cmd(CMD_TIMEOUT, "nft", &["list", "chain", "ip6", "filter", "INPUT"])
                .unwrap_or_default();
        }
        let save = if look_path("iptables") {
            run_cmd(CMD_TIMEOUT, "iptables", &["-S", "INPUT"]).unwrap_or_default()
        } else {
            String::new()
        };
        let save6 = if look_path("ip6tables") {
            run_cmd(CMD_TIMEOUT, "ip6tables", &["-S", "INPUT"]).unwrap_or_default()
        } else {
            String::new()
        };
        iptables_filter_owned_by_host(
            &format!("{nft_filter}\n{nft6}"),
            &format!("{save}\n{save6}"),
        )
    }

    pub fn ufw_active() -> bool {
        if !look_path("ufw") || ufw_inactive_by_conf() {
            return false;
        }
        run_cmd(CMD_TIMEOUT, "ufw", &["status"])
            .map(|out| out.to_ascii_lowercase().contains("status: active"))
            .unwrap_or(false)
    }

    pub fn ufw_inactive_by_conf() -> bool {
        match fs::read_to_string("/etc/ufw/ufw.conf") {
            Ok(raw) => !ufw_conf_enabled(&raw),
            Err(_) => false,
        }
    }

    pub fn firewalld_active() -> bool {
        if !look_path("firewall-cmd") || !firewalld_runtime_present() {
            return false;
        }
        run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--state"])
            .map(|out| out.to_ascii_lowercase().contains("running"))
            .unwrap_or(false)
    }

    pub fn firewalld_runtime_present() -> bool {
        if Path::new("/run/firewalld/firewalld.pid").exists() {
            return true;
        }
        fs::metadata("/run/firewalld")
            .map(|m| m.is_dir())
            .unwrap_or(false)
    }

    pub fn privileged() -> bool {
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        fs::read_to_string("/proc/self/status")
            .map(|raw| cap_effective_has_net_admin(&raw))
            .unwrap_or(false)
    }

    pub fn delete_inet_plus_table() {
        for _ in 0..3 {
            let _ = run_cmd(CMD_TIMEOUT, "nft", &["flush", "table", "inet", PLUS_NFT_TABLE]);
            let res = run_cmd(
                CMD_TIMEOUT,
                "nft",
                &["delete", "table", "inet", PLUS_NFT_TABLE],
            );
            if res.is_ok() || !leftover_inet_plus_table() {
                return;
            }
        }
    }

    fn clear_other_backend(kind: &str) {
        if kind != FIREWALL_BACKEND_NFT {
            delete_inet_plus_table();
        }
        if kind != FIREWALL_BACKEND_IPTABLES && kind != FIREWALL_BACKEND_FIREWALLD {
            for bin in ["iptables", "ip6tables"] {
                let _ = run_cmd(CMD_TIMEOUT, bin, &["-D", "INPUT", "-j", PLUS_IPTABLES_CHAIN]);
                let _ = run_cmd(CMD_TIMEOUT, bin, &["-F", PLUS_IPTABLES_CHAIN]);
                let _ = run_cmd(CMD_TIMEOUT, bin, &["-X", PLUS_IPTABLES_CHAIN]);
            }
        }
    }

    fn docker_present() -> bool {
        match run_cmd(CMD_TIMEOUT, "iptables", &["-S"]) {
            Ok(out) => {
                let upper = out.to_ascii_uppercase();
                upper.contains("DOCKER") || upper.contains("BR-")
            }
            Err(_) => look_path("docker"),
        }
    }

    fn outer_managers(backend: &str) -> Vec<String> {
        let mut out = Vec::new();
        if backend != FIREWALL_BACKEND_UFW && ufw_active() {
            out.push(FIREWALL_BACKEND_UFW.to_string());
        }
        if backend != FIREWALL_BACKEND_FIREWALLD && firewalld_active() {
            out.push(FIREWALL_BACKEND_FIREWALLD.to_string());
        }
        if docker_present() {
            out.push("docker".to_string());
        }
        if matches!(
            backend,
            FIREWALL_BACKEND_IPTABLES | FIREWALL_BACKEND_UFW | FIREWALL_BACKEND_FIREWALLD
        ) && !live_foreign_inet_input_hooks().is_empty()
        {
            out.push("nftables".to_string());
        }
        out
    }

    pub fn ping_blocked(family: u8) -> bool {
        let path = if family == 6 {
            "/proc/sys/net/ipv6/icmp/echo_ignore_all"
        } else {
            "/proc/sys/net/ipv4/icmp_echo_ignore_all"
        };
        fs::read_to_string(path)
            .map(|raw| raw.trim() == "1")
            .unwrap_or(false)
    }

    pub fn apply_ping(v4: bool, v6: bool) -> Result<(), String> {
        if stack_allowed(FIREWALL_STACK_V4) {
            write_sysctl("/proc/sys/net/ipv4/icmp_echo_ignore_all", v4)?;
        }
        if stack_allowed(FIREWALL_STACK_V6) {
            if let Err(err) = fs::write(
                "/proc/sys/net/ipv6/icmp/echo_ignore_all",
                if v6 { "1\n" } else { "0\n" },
            ) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(err.to_string());
                }
            }
        }
        Ok(())
    }

    fn write_sysctl(path: &str, v: bool) -> Result<(), String> {
        fs::write(path, if v { "1\n" } else { "0\n" }).map_err(|e| e.to_string())
    }

    pub fn capture_aux() -> (bool, bool) {
        (ping_blocked(4), ping_blocked(6))
    }

    pub fn restore_aux(v4: bool, v6: bool) {
        let _ = apply_ping(v4, v6);
    }

    impl Backend for LinuxBackend {
        fn name(&self) -> &str {
            &self.kind
        }

        fn snapshot(&self) -> FirewallResultParams {
            let outer = outer_managers(&self.kind);
            let priv_ok = privileged();
            let deny_blocked = default_deny_blocked(&self.kind, &outer);
            let mut result = FirewallResultParams {
                kind: FIREWALL_KIND_SNAPSHOT.to_string(),
                status: FIREWALL_STATUS_OK.to_string(),
                backend: self.kind.clone(),
                privileged: priv_ok,
                supported: self.kind != FIREWALL_BACKEND_NONE && priv_ok,
                outer_filter: !outer.is_empty(),
                outer_managers: outer.clone(),
                block_ping4: ping_blocked(4),
                block_ping6: ping_blocked(6),
                default_deny_blocked: deny_blocked,
                keep_rules: keep_rules(&FirewallIntent::default()),
                ssh_port: detected_ssh_port(),
                can_install_nftables: can_install_nftables(),
                ..Default::default()
            };
            if deny_blocked {
                result.default_deny_block_reason =
                    "default deny conflicts with ufw or firewalld".to_string();
            }
            if self.kind == FIREWALL_BACKEND_NONE {
                result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
                result.error = "未找到 nft / iptables / ufw / firewalld".to_string();
                return result;
            }
            if !result.privileged {
                result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
                result.error = "Agent 需要 root 或 CAP_NET_ADMIN 才能改防火墙".to_string();
            }
            if !outer.is_empty() {
                result.outer_hint = format!("本机还有另一层过滤：{}", outer.join(", "));
            }
            result.host_rules = scan_linux(&self.kind);
            result
        }

        fn apply(&self, intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
            if !privileged() {
                return Err(ERR_UNSUPPORTED.to_string());
            }
            let holes = live_holes(intent, holes);
            apply_ping(intent.block_ping4, intent.block_ping6)?;
            clear_other_backend(&self.kind);
            match self.kind.as_str() {
                FIREWALL_BACKEND_UFW => {
                    apply_ufw(intent, &holes)?;
                    attach_plus_to_foreign_inet(intent, &holes)
                }
                FIREWALL_BACKEND_FIREWALLD => {
                    apply_firewalld(intent, &holes)?;
                    attach_plus_to_foreign_inet(intent, &holes)
                }
                FIREWALL_BACKEND_NFT => apply_nft(intent, &holes),
                FIREWALL_BACKEND_IPTABLES => {
                    apply_iptables(intent, &holes)?;
                    attach_plus_to_foreign_inet(intent, &holes)
                }
                _ => Err(ERR_UNSUPPORTED.to_string()),
            }
        }

        fn adopt(&self, keys: &[String]) -> Result<(), String> {
            let wanted: HashSet<&str> = keys.iter().map(String::as_str).collect();
            let mut removed = Vec::new();
            for rule in scan_linux(&self.kind) {
                if !wanted.contains(rule.key.as_str()) || !rule.adoptable {
                    continue;
                }
                delete_host_rule(&self.kind, &rule)?;
                removed.push(rule);
            }
            if self.kind != FIREWALL_BACKEND_FIREWALLD {
                return Ok(());
            }
            let mut perm_done = Vec::new();
            for rule in removed {
                if let Err(err) = delete_firewalld_permanent(&rule) {
                    for prev in perm_done.iter().rev() {
                        let _ = add_firewalld_permanent(prev);
                    }
                    return Err(err);
                }
                perm_done.push(rule);
            }
            Ok(())
        }

        fn dump(&self) -> Result<Vec<u8>, String> {
            match self.kind.as_str() {
                FIREWALL_BACKEND_NFT => Ok(run_cmd(
                    DUMP_TIMEOUT,
                    "nft",
                    &["list", "table", "inet", PLUS_NFT_TABLE],
                )
                .map(|s| s.into_bytes())
                .unwrap_or_default()),
                FIREWALL_BACKEND_FIREWALLD => Ok(b"firewalld-runtime".to_vec()),
                _ => self.dump_host(),
            }
        }

        fn dump_host(&self) -> Result<Vec<u8>, String> {
            match self.kind.as_str() {
                FIREWALL_BACKEND_NFT => Ok(run_cmd(DUMP_TIMEOUT, "nft", &["list", "ruleset"])
                    .map(|out| format!("{NFT_HOST_MARK}{out}").into_bytes())
                    .unwrap_or_default()),
                FIREWALL_BACKEND_IPTABLES => Ok(iptables_dump()),
                FIREWALL_BACKEND_FIREWALLD => Ok(firewalld_dump()),
                FIREWALL_BACKEND_UFW => Ok(ufw_dump()),
                _ => Ok(Vec::new()),
            }
        }

        fn restore(&self, raw: &[u8]) -> Result<(), String> {
            let text = String::from_utf8_lossy(raw);
            if self.kind == FIREWALL_BACKEND_NFT && text.trim().is_empty() {
                let _ = run_cmd(
                    CMD_TIMEOUT,
                    "nft",
                    &["delete", "table", "inet", PLUS_NFT_TABLE],
                );
                return Ok(());
            }
            if raw.is_empty() {
                return Ok(());
            }
            match self.kind.as_str() {
                FIREWALL_BACKEND_NFT => {
                    let body = if let Some(rest) = text.strip_prefix(NFT_HOST_MARK) {
                        if rest.contains("flush ruleset") {
                            rest.to_string()
                        } else {
                            format!("flush ruleset\n{rest}")
                        }
                    } else {
                        let _ = run_cmd(
                            CMD_TIMEOUT,
                            "nft",
                            &["delete", "table", "inet", PLUS_NFT_TABLE],
                        );
                        text.into_owned()
                    };
                    let tmp = std::env::temp_dir()
                        .join(format!("liteplus-nft-{:016x}.nft", rand::random::<u64>()));
                    fs::write(&tmp, body).map_err(|e| e.to_string())?;
                    let tmp_s = tmp.to_string_lossy().into_owned();
                    let res = run_cmd(DUMP_TIMEOUT, "nft", &["-f", &tmp_s]).map(|_| ());
                    let _ = fs::remove_file(&tmp);
                    res
                }
                FIREWALL_BACKEND_IPTABLES => iptables_restore(&text),
                FIREWALL_BACKEND_FIREWALLD => firewalld_restore(&text),
                FIREWALL_BACKEND_UFW => ufw_restore(&text),
                _ => Ok(()),
            }
        }

        fn reset_owned(&self) -> Result<(), String> {
            match self.kind.as_str() {
                FIREWALL_BACKEND_NFT => {
                    let _ = run_cmd(
                        CMD_TIMEOUT,
                        "nft",
                        &["delete", "table", "inet", PLUS_NFT_TABLE],
                    );
                }
                FIREWALL_BACKEND_UFW => clear_ufw_plus_rules(),
                FIREWALL_BACKEND_FIREWALLD => {
                    let _ = run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--reload"]);
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn iptables_dump() -> Vec<u8> {
        let v4 = run_cmd(CMD_TIMEOUT, "iptables-save", &[]).unwrap_or_default();
        let v6 = if look_path("ip6tables-save") {
            run_cmd(CMD_TIMEOUT, "ip6tables-save", &[]).unwrap_or_default()
        } else {
            String::new()
        };
        format!("{v4}\n{IPT_DUMP_SEP}\n{v6}").into_bytes()
    }

    fn iptables_restore(raw: &str) -> Result<(), String> {
        let (v4, v6) = match raw.split_once(IPT_DUMP_SEP) {
            Some((a, b)) => (a, Some(b)),
            None => (raw, None),
        };
        let restore_one = |bin: &str, table: &str| -> Result<(), String> {
            let trimmed = table.trim();
            if trimmed.is_empty() || !look_path(bin) {
                return Ok(());
            }
            run_cmd_stdin(CMD_TIMEOUT, &format!("{trimmed}\n"), bin, &[]).map(|_| ())
        };
        restore_one("iptables-restore", v4)?;
        if let Some(t6) = v6 {
            restore_one("ip6tables-restore", t6)?;
        }
        Ok(())
    }

    fn ufw_dump() -> Vec<u8> {
        let mut b = String::new();
        b.push_str(UFW_DUMP_MARK);
        b.push_str(&format!("INCOMING {}\n", ufw_incoming_policy()));
        b.push_str("----- user.rules -----\n");
        if let Ok(raw) = fs::read_to_string(UFW_USER_RULES) {
            b.push_str(&raw);
            if !raw.ends_with('\n') {
                b.push('\n');
            }
        }
        b.push_str("----- user6.rules -----\n");
        if let Ok(raw) = fs::read_to_string(UFW_USER6_RULES) {
            b.push_str(&raw);
        }
        b.into_bytes()
    }

    fn ufw_restore(text: &str) -> Result<(), String> {
        if let Some(rest) = text.strip_prefix(UFW_DUMP_MARK) {
            let (first, rest) = rest.split_once('\n').unwrap_or((rest, ""));
            if let Some((user_part, user6)) = rest.split_once("\n----- user6.rules -----\n") {
                let user_part = user_part
                    .strip_prefix("----- user.rules -----\n")
                    .unwrap_or(user_part);
                let _ = fs::write(UFW_USER_RULES, user_part);
                let _ = fs::write(UFW_USER6_RULES, user6);
                let _ = run_cmd(DUMP_TIMEOUT, "ufw", &["reload"]);
            }
            return restore_ufw_incoming_policy(
                first.strip_prefix("INCOMING ").unwrap_or("").trim(),
            );
        }
        let first = text.lines().next().unwrap_or("");
        restore_ufw_incoming_policy(first.strip_prefix("INCOMING ").unwrap_or("").trim())
    }

    fn restore_ufw_incoming_policy(policy: &str) -> Result<(), String> {
        if policy.is_empty() {
            return Ok(());
        }
        run_cmd(CMD_TIMEOUT, "ufw", &["default", policy, "incoming"]).map(|_| ())
    }

    fn ufw_incoming_policy() -> &'static str {
        let out = run_cmd(CMD_TIMEOUT, "ufw", &["status", "verbose"]).unwrap_or_default();
        let lower = out.to_ascii_lowercase();
        let Some(idx) = lower.find("(incoming)") else {
            return "allow";
        };
        let last = lower[..idx].split_whitespace().last().unwrap_or("");
        match last {
            "deny" => "deny",
            "reject" => "reject",
            _ => "allow",
        }
    }

    fn scan_linux(kind: &str) -> Vec<FirewallHostRule> {
        let mut rules = Vec::new();
        match kind {
            FIREWALL_BACKEND_UFW => {
                let out = run_cmd(CMD_TIMEOUT, "ufw", &["status", "numbered"]).unwrap_or_default();
                let apps = ufw_app_ports(&out);
                rules.extend(parse_ufw_status_apps(&out, FIREWALL_STACK_V4, &apps));
                rules.extend(parse_ufw_status_apps(&out, FIREWALL_STACK_V6, &apps));
            }
            FIREWALL_BACKEND_NFT => {
                let out =
                    run_cmd(CMD_TIMEOUT, "nft", &["-a", "list", "ruleset"]).unwrap_or_default();
                rules.extend(parse_nft_ruleset(&out));
            }
            FIREWALL_BACKEND_FIREWALLD => {
                let v4 =
                    run_cmd(CMD_TIMEOUT, "iptables-save", &["-t", "filter"]).unwrap_or_default();
                let v6 =
                    run_cmd(CMD_TIMEOUT, "ip6tables-save", &["-t", "filter"]).unwrap_or_default();
                rules.extend(parse_iptables_save(&v4, FIREWALL_STACK_V4, "INPUT"));
                rules.extend(parse_iptables_save(&v6, FIREWALL_STACK_V6, "INPUT"));
                rules.extend(scan_firewalld_zone());
            }
            _ => {
                let v4 =
                    run_cmd(CMD_TIMEOUT, "iptables-save", &["-t", "filter"]).unwrap_or_default();
                let v6 =
                    run_cmd(CMD_TIMEOUT, "ip6tables-save", &["-t", "filter"]).unwrap_or_default();
                rules.extend(parse_iptables_save(&v4, FIREWALL_STACK_V4, "INPUT"));
                rules.extend(parse_iptables_save(&v6, FIREWALL_STACK_V6, "INPUT"));
            }
        }
        rules
    }

    fn ufw_app_ports(numbered: &str) -> HashMap<String, String> {
        let mut apps = HashMap::new();
        for line in numbered.lines() {
            let Some(m) = parse_ufw_line(line) else {
                continue;
            };
            let name = ufw_app_name(&m.to);
            if name.is_empty() || apps.contains_key(&name) {
                continue;
            }
            let (proto, _) = split_port_proto(&name);
            if !proto.is_empty() {
                continue;
            }
            if let Ok(info) = run_cmd(CMD_TIMEOUT, "ufw", &["app", "info", &name]) {
                let spec = parse_ufw_app_info(&info);
                if !spec.is_empty() {
                    apps.insert(name, spec);
                }
            }
        }
        apps
    }

    fn scan_firewalld_zone() -> Vec<FirewallHostRule> {
        let mut rules = Vec::new();
        let mut seen = HashSet::new();
        let mut add = |list: Vec<FirewallHostRule>| {
            for rule in list {
                if rule.adoptable {
                    let key = format!("{}|{}|{}", rule.stack, rule.protocol, rule.port);
                    if !seen.insert(key) {
                        continue;
                    }
                }
                rules.push(rule);
            }
        };
        let services =
            run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--list-services"]).unwrap_or_default();
        for name in services.split_whitespace() {
            let arg = format!("--info-service={name}");
            if let Ok(info) = run_cmd(CMD_TIMEOUT, "firewall-cmd", &[&arg]) {
                add(parse_firewalld_service(name, &info));
            }
        }
        let ports = run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--list-ports"]).unwrap_or_default();
        add(parse_firewalld_ports(&ports));
        rules
    }

    fn delete_host_rule(kind: &str, rule: &FirewallHostRule) -> Result<(), String> {
        match kind {
            FIREWALL_BACKEND_UFW => {
                if let Some(idx) = rule.comment.strip_prefix("ufw #") {
                    run_cmd(CMD_TIMEOUT, "ufw", &["--force", "delete", idx])?;
                }
            }
            FIREWALL_BACKEND_NFT => {
                let fields: Vec<&str> = rule.comment.split_whitespace().collect();
                if fields.len() == 5 && fields[0] == "nft" {
                    run_cmd(
                        CMD_TIMEOUT,
                        "nft",
                        &["delete", "rule", fields[1], fields[2], fields[3], "handle", fields[4]],
                    )?;
                }
            }
            FIREWALL_BACKEND_IPTABLES | FIREWALL_BACKEND_FIREWALLD => {
                if let Some(name) = rule.comment.strip_prefix("firewalld-service ") {
                    if !name.is_empty() {
                        let arg = format!("--remove-service={name}");
                        run_cmd(CMD_TIMEOUT, "firewall-cmd", &[&arg])?;
                        return Ok(());
                    }
                }
                if rule.comment.starts_with("firewalld-port ") {
                    let arg = format!("--remove-port={}/{}", rule.port, rule.protocol);
                    run_cmd(CMD_TIMEOUT, "firewall-cmd", &[&arg])?;
                    return Ok(());
                }
                let raw = rule.raw.strip_prefix("-A ").unwrap_or(&rule.raw);
                let mut del: Vec<&str> = vec!["-D"];
                del.extend(raw.split_whitespace());
                if del.len() <= 1 {
                    return Ok(());
                }
                let bin = if rule.stack == FIREWALL_STACK_V6 {
                    "ip6tables"
                } else {
                    "iptables"
                };
                run_cmd(CMD_TIMEOUT, bin, &del)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn delete_firewalld_permanent(rule: &FirewallHostRule) -> Result<(), String> {
        if let Some(name) = rule.comment.strip_prefix("firewalld-service ") {
            if !name.is_empty() {
                let arg = format!("--remove-service={name}");
                return run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", &arg]).map(|_| ());
            }
        }
        if rule.comment.starts_with("firewalld-port ") {
            let arg = format!("--remove-port={}/{}", rule.port, rule.protocol);
            return run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", &arg]).map(|_| ());
        }
        Ok(())
    }

    fn add_firewalld_permanent(rule: &FirewallHostRule) -> Result<(), String> {
        if let Some(name) = rule.comment.strip_prefix("firewalld-service ") {
            if !name.is_empty() {
                let arg = format!("--add-service={name}");
                return run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", &arg]).map(|_| ());
            }
        }
        if rule.comment.starts_with("firewalld-port ") {
            let arg = format!("--add-port={}/{}", rule.port, rule.protocol);
            return run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", &arg]).map(|_| ());
        }
        Ok(())
    }

    fn firewalld_dump() -> Vec<u8> {
        let services =
            run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", "--list-services"])
                .unwrap_or_default();
        let ports = run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", "--list-ports"])
            .unwrap_or_default();
        format!(
            "{FIREWALLD_HOST_MARK}SERVICES {}\nPORTS {}\n",
            services.trim(),
            ports.trim()
        )
        .into_bytes()
    }

    fn firewalld_restore(raw: &str) -> Result<(), String> {
        let mut first = run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--reload"]).err();
        let (services, ports) = parse_firewalld_host_dump(raw);
        for name in services {
            if let Err(e) = firewalld_add("service", &name, true) {
                if first.is_none() {
                    first = Some(e);
                }
            }
            let _ = firewalld_add("service", &name, false);
        }
        for spec in ports {
            if let Err(e) = firewalld_add("port", &spec, true) {
                if first.is_none() {
                    first = Some(e);
                }
            }
            let _ = firewalld_add("port", &spec, false);
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn firewalld_add(kind: &str, value: &str, permanent: bool) -> Result<(), String> {
        if value.is_empty() {
            return Ok(());
        }
        let flag = if kind == "service" {
            format!("--add-service={value}")
        } else {
            format!("--add-port={value}")
        };
        if permanent {
            run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--permanent", &flag]).map(|_| ())
        } else {
            run_cmd(CMD_TIMEOUT, "firewall-cmd", &[&flag]).map(|_| ())
        }
    }

    fn apply_nft(intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
        delete_inet_plus_table();
        if intent_idle(intent) {
            detach_plus_from_foreign_inet();
            return Ok(());
        }
        if !live_foreign_inet_input_hooks().is_empty() {
            return attach_plus_to_foreign_inet(intent, holes);
        }
        let tmp = std::env::temp_dir()
            .join(format!("liteplus-nft-{:016x}.nft", rand::random::<u64>()));
        fs::write(&tmp, nft_table_script(intent, holes)).map_err(|e| e.to_string())?;
        let tmp_s = tmp.to_string_lossy().into_owned();
        let res = run_cmd(CMD_TIMEOUT, "nft", &["-f", &tmp_s]).map(|_| ());
        let _ = fs::remove_file(&tmp);
        res
    }

    fn apply_iptables(intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
        let res = (|| -> Result<(), String> {
            if stack_allowed(FIREWALL_STACK_V4) {
                apply_iptables_family("iptables", FIREWALL_STACK_V4, intent, holes)?;
            }
            if stack_allowed(FIREWALL_STACK_V6) && look_path("ip6tables") {
                apply_iptables_family("ip6tables", FIREWALL_STACK_V6, intent, holes)?;
            }
            Ok(())
        })();
        delete_inet_plus_table();
        res
    }

    fn apply_iptables_family(
        bin: &str,
        stack: &str,
        intent: &FirewallIntent,
        holes: &[FirewallHole],
    ) -> Result<(), String> {
        let chain = PLUS_IPTABLES_CHAIN;
        let _ = run_cmd(CMD_TIMEOUT, bin, &["-D", "INPUT", "-j", chain]);
        let _ = run_cmd(CMD_TIMEOUT, bin, &["-F", chain]);
        let _ = run_cmd(CMD_TIMEOUT, bin, &["-X", chain]);
        if intent_idle(intent) {
            return Ok(());
        }
        if let Err(err) = run_cmd(CMD_TIMEOUT, bin, &["-N", chain]) {
            if run_cmd(CMD_TIMEOUT, bin, &["-F", chain]).is_err() {
                return Err(err);
            }
        }
        run_cmd(CMD_TIMEOUT, bin, &["-I", "INPUT", "1", "-j", chain])?;
        let add = |extra: &[&str]| -> Result<(), String> {
            let mut full = vec!["-A", chain];
            full.extend_from_slice(extra);
            run_cmd(CMD_TIMEOUT, bin, &full).map(|_| ())
        };
        let add_owned = |extra: Vec<String>| -> Result<(), String> {
            let refs: Vec<&str> = extra.iter().map(String::as_str).collect();
            add(&refs)
        };
        add(&["-i", "lo", "-j", "ACCEPT"])?;
        if add(&["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]).is_err() {
            add(&["-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"])?;
        }
        if stack == FIREWALL_STACK_V4 {
            let _ = add(&["-p", "icmp", "--icmp-type", "destination-unreachable", "-j", "ACCEPT"]);
            let _ = add(&["-p", "icmp", "--icmp-type", "time-exceeded", "-j", "ACCEPT"]);
            if intent.block_ping4 {
                let _ = add(&["-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"]);
            }
        } else {
            for t in [
                "neighbour-solicitation",
                "neighbour-advertisement",
                "router-solicitation",
                "router-advertisement",
                "packet-too-big",
                "destination-unreachable",
                "time-exceeded",
                "parameter-problem",
            ] {
                let _ = add(&["-p", "ipv6-icmp", "--icmpv6-type", t, "-j", "ACCEPT"]);
            }
            if intent.block_ping6 {
                let _ = add(&["-p", "ipv6-icmp", "--icmpv6-type", "echo-request", "-j", "DROP"]);
            }
        }
        for rule in enabled_rules(intent) {
            if !rule_applies_to_stack(&rule, stack) {
                continue;
            }
            let mut next = rule;
            next.stack = stack.to_string();
            add_owned(iptables_args(&next))?;
        }
        let deny = (stack == FIREWALL_STACK_V4 && intent.default_deny4)
            || (stack == FIREWALL_STACK_V6 && intent.default_deny6);
        if deny {
            for hole in holes {
                if !hole_safe(hole) || !hole_applies_to_stack(hole, stack) {
                    continue;
                }
                add_owned(iptables_args(&FirewallRule {
                    action: FIREWALL_ACTION_ALLOW.to_string(),
                    protocol: hole.protocol.clone(),
                    port: hole.port.clone(),
                    stack: stack.to_string(),
                    ..Default::default()
                }))?;
            }
            let mut keep_err = None;
            each_keep_rule(intent, |rule| {
                if keep_err.is_some() || rule.stack != stack {
                    return;
                }
                if let Err(e) = add_owned(iptables_args(&rule)) {
                    keep_err = Some(e);
                }
            });
            if let Some(e) = keep_err {
                return Err(e);
            }
            add(&["-j", "DROP"])?;
        }
        Ok(())
    }

    fn clear_ufw_plus_rules() {
        let out = run_cmd(CMD_TIMEOUT, "ufw", &["status", "numbered"]).unwrap_or_default();
        let mut indexes: Vec<i32> = Vec::new();
        for line in out.lines() {
            if !line.contains(PLUS_COMMENT_MARK) {
                continue;
            }
            if let Some(m) = parse_ufw_line(line) {
                if let Ok(n) = m.num.parse::<i32>() {
                    indexes.push(n);
                }
            }
        }
        for n in indexes.into_iter().rev() {
            let s = n.to_string();
            let _ = run_cmd(CMD_TIMEOUT, "ufw", &["--force", "delete", &s]);
        }
    }

    fn apply_ufw(intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
        clear_ufw_plus_rules();
        if intent_idle(intent) {
            return Ok(());
        }
        let run_ufw = |args: Vec<String>| -> Result<(), String> {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_cmd(CMD_TIMEOUT, "ufw", &refs).map(|_| ())
        };
        for rule in enabled_rules(intent) {
            let mut ufw_err = None;
            each_stacked_rule(&rule, |next| {
                if ufw_err.is_some() {
                    return;
                }
                if let Err(e) = run_ufw(ufw_args(&next)) {
                    ufw_err = Some(e);
                }
            });
            if let Some(e) = ufw_err {
                return Err(e);
            }
        }
        if intent.default_deny4 || intent.default_deny6 {
            for hole in holes {
                if !hole_safe(hole) {
                    continue;
                }
                let mut hole_err = None;
                let r = FirewallRule {
                    action: FIREWALL_ACTION_ALLOW.to_string(),
                    protocol: hole.protocol.clone(),
                    port: hole.port.clone(),
                    stack: hole.stack.clone(),
                    comment: hole.comment.clone(),
                    id: "hole".to_string(),
                    ..Default::default()
                };
                each_stacked_rule(&r, |next| {
                    if hole_err.is_some() {
                        return;
                    }
                    if let Err(e) = run_ufw(ufw_args(&next)) {
                        hole_err = Some(e);
                    }
                });
                if let Some(e) = hole_err {
                    return Err(e);
                }
            }
            let mut keep_err = None;
            each_keep_rule(intent, |rule| {
                if keep_err.is_some() {
                    return;
                }
                if let Err(e) = run_ufw(ufw_args(&rule)) {
                    keep_err = Some(e);
                }
            });
            if let Some(e) = keep_err {
                return Err(e);
            }
            if intent.default_deny4 && stack_allowed(FIREWALL_STACK_V4) {
                run_ufw(ufw_drop_all(FIREWALL_STACK_V4))?;
            }
            if intent.default_deny6 && stack_allowed(FIREWALL_STACK_V6) {
                run_ufw(ufw_drop_all(FIREWALL_STACK_V6))?;
            }
        }
        Ok(())
    }

    fn apply_firewalld(intent: &FirewallIntent, holes: &[FirewallHole]) -> Result<(), String> {
        remove_firewalld_chain("ipv4");
        remove_firewalld_chain("ipv6");
        if intent_idle(intent) {
            return Ok(());
        }
        for perm in [false, true] {
            let _ = firewalld_direct(perm, &["--add-chain", "ipv4", "filter", PLUS_IPTABLES_CHAIN]);
            let _ = firewalld_direct(perm, &["--add-chain", "ipv6", "filter", PLUS_IPTABLES_CHAIN]);
            let _ = firewalld_direct(
                perm,
                &["--add-rule", "ipv4", "filter", "INPUT", "0", "-j", PLUS_IPTABLES_CHAIN],
            );
            let _ = firewalld_direct(
                perm,
                &["--add-rule", "ipv6", "filter", "INPUT", "0", "-j", PLUS_IPTABLES_CHAIN],
            );
        }
        let mut prio: i32 = 1;
        let mut add = |family: &str, args: &[&str]| -> Result<(), String> {
            let p_str = prio.to_string();
            prio += 1;
            let mut cmd = vec!["--add-rule", family, "filter", PLUS_IPTABLES_CHAIN, &p_str];
            cmd.extend_from_slice(args);
            firewalld_direct(false, &cmd)?;
            let _ = firewalld_direct(true, &cmd);
            Ok(())
        };
        if stack_allowed(FIREWALL_STACK_V4) {
            let _ = add("ipv4", &["-i", "lo", "-j", "ACCEPT"]);
            if add("ipv4", &["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
                .is_err()
            {
                let _ = add("ipv4", &["-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
            }
            let _ = add("ipv4", &["-p", "icmp", "--icmp-type", "destination-unreachable", "-j", "ACCEPT"]);
            let _ = add("ipv4", &["-p", "icmp", "--icmp-type", "time-exceeded", "-j", "ACCEPT"]);
            if intent.block_ping4 {
                let _ = add("ipv4", &["-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"]);
            }
        }
        if stack_allowed(FIREWALL_STACK_V6) {
            let _ = add("ipv6", &["-i", "lo", "-j", "ACCEPT"]);
            if add("ipv6", &["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
                .is_err()
            {
                let _ = add("ipv6", &["-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
            }
            for t in [
                "neighbour-solicitation",
                "neighbour-advertisement",
                "router-solicitation",
                "router-advertisement",
                "packet-too-big",
                "destination-unreachable",
                "time-exceeded",
            ] {
                let _ = add("ipv6", &["-p", "ipv6-icmp", "--icmpv6-type", t, "-j", "ACCEPT"]);
            }
            if intent.block_ping6 {
                let _ = add("ipv6", &["-p", "ipv6-icmp", "--icmpv6-type", "echo-request", "-j", "DROP"]);
            }
        }
        for rule in enabled_rules(intent) {
            let mut add_err = None;
            each_stacked_rule(&rule, |next| {
                if add_err.is_some() {
                    return;
                }
                let fam = if next.stack == FIREWALL_STACK_V6 { "ipv6" } else { "ipv4" };
                let owned = iptables_args(&next);
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                if let Err(e) = add(fam, &refs) {
                    add_err = Some(e);
                }
            });
            if let Some(e) = add_err {
                return Err(e);
            }
        }
        if intent.default_deny4 || intent.default_deny6 {
            for hole in holes {
                if !hole_safe(hole) {
                    continue;
                }
                let mut hole_err = None;
                let r = FirewallRule {
                    action: FIREWALL_ACTION_ALLOW.to_string(),
                    protocol: hole.protocol.clone(),
                    port: hole.port.clone(),
                    stack: hole.stack.clone(),
                    ..Default::default()
                };
                each_stacked_rule(&r, |next| {
                    if hole_err.is_some() {
                        return;
                    }
                    let fam = if next.stack == FIREWALL_STACK_V6 { "ipv6" } else { "ipv4" };
                    let owned = iptables_args(&next);
                    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                    if let Err(e) = add(fam, &refs) {
                        hole_err = Some(e);
                    }
                });
                if let Some(e) = hole_err {
                    return Err(e);
                }
            }
            let mut keep_err = None;
            each_keep_rule(intent, |rule| {
                if keep_err.is_some() {
                    return;
                }
                let fam = if rule.stack == FIREWALL_STACK_V6 { "ipv6" } else { "ipv4" };
                let owned = iptables_args(&rule);
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                if let Err(e) = add(fam, &refs) {
                    keep_err = Some(e);
                }
            });
            if let Some(e) = keep_err {
                return Err(e);
            }
            if intent.default_deny4 && stack_allowed(FIREWALL_STACK_V4) {
                add("ipv4", &["-j", "DROP"])?;
            }
            if intent.default_deny6 && stack_allowed(FIREWALL_STACK_V6) {
                add("ipv6", &["-j", "DROP"])?;
            }
        }
        Ok(())
    }

    fn remove_firewalld_chain(family: &str) {
        for perm in [false, true] {
            let _ = firewalld_direct(
                perm,
                &["--remove-rule", family, "filter", "INPUT", "0", "-j", PLUS_IPTABLES_CHAIN],
            );
            let _ = firewalld_direct(
                perm,
                &["--remove-chain", family, "filter", PLUS_IPTABLES_CHAIN],
            );
        }
    }

    fn firewalld_direct(permanent: bool, args: &[&str]) -> Result<(), String> {
        let mut cmd = Vec::with_capacity(args.len() + 2);
        if permanent {
            cmd.push("--permanent");
        }
        cmd.push("--direct");
        cmd.extend_from_slice(args);
        run_cmd(CMD_TIMEOUT, "firewall-cmd", &cmd).map(|_| ())
    }

    fn iptables_plus_input_live(bin: &str) -> bool {
        let Ok(input) = run_cmd(CMD_TIMEOUT, bin, &["-S", "INPUT"]) else {
            return false;
        };
        if !iptables_input_jumps_to_plus(&input) {
            return false;
        }
        let Ok(out) = run_cmd(CMD_TIMEOUT, bin, &["-S", PLUS_IPTABLES_CHAIN]) else {
            return false;
        };
        let stack = if bin == "ip6tables" {
            FIREWALL_STACK_V6
        } else {
            FIREWALL_STACK_V4
        };
        if persist_wants_marked_allows(stack) && !out.contains(PLUS_COMMENT_MARK) {
            return false;
        }
        true
    }

    fn iptables_plus_live() -> bool {
        if stack_allowed(FIREWALL_STACK_V4) && !iptables_plus_input_live("iptables") {
            return false;
        }
        if stack_allowed(FIREWALL_STACK_V6)
            && look_path("ip6tables")
            && !iptables_plus_input_live("ip6tables")
        {
            return false;
        }
        true
    }

    fn firewalld_direct_live() -> bool {
        if stack_allowed(FIREWALL_STACK_V4) {
            let Ok(out) =
                run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--direct", "--get-chains", "ipv4", "filter"])
            else {
                return false;
            };
            if !out.contains(PLUS_IPTABLES_CHAIN) {
                return false;
            }
            if persist_wants_marked_allows(FIREWALL_STACK_V4) {
                if let Ok(marked) = run_cmd(CMD_TIMEOUT, "iptables", &["-S", PLUS_IPTABLES_CHAIN]) {
                    if !marked.contains(PLUS_COMMENT_MARK) {
                        return false;
                    }
                }
            }
        }
        if stack_allowed(FIREWALL_STACK_V6) {
            let Ok(out) =
                run_cmd(CMD_TIMEOUT, "firewall-cmd", &["--direct", "--get-chains", "ipv6", "filter"])
            else {
                return false;
            };
            if !out.contains(PLUS_IPTABLES_CHAIN) {
                return false;
            }
            if persist_wants_marked_allows(FIREWALL_STACK_V6) && look_path("ip6tables") {
                if let Ok(marked) = run_cmd(CMD_TIMEOUT, "ip6tables", &["-S", PLUS_IPTABLES_CHAIN]) {
                    if !marked.contains(PLUS_COMMENT_MARK) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn ufw_plus_live() -> bool {
        for path in [UFW_USER_RULES, UFW_USER6_RULES] {
            if let Ok(raw) = fs::read_to_string(path) {
                if raw.contains(PLUS_COMMENT_MARK) {
                    return true;
                }
            }
        }
        run_cmd(CMD_TIMEOUT, "ufw", &["status", "numbered"])
            .map(|out| out.contains(PLUS_COMMENT_MARK))
            .unwrap_or(false)
    }

    fn persisted_backend() -> String {
        load_persist().map(|s| s.applied_backend).unwrap_or_default()
    }

    fn remember_applied_backend(kind: &str) {
        if kind.is_empty() || kind == FIREWALL_BACKEND_NONE {
            return;
        }
        let Some(mut state) = load_persist() else {
            return;
        };
        if state.applied_backend == kind {
            return;
        }
        state.applied_backend = kind.to_string();
        if let Ok(raw) = serde_json::to_vec(&state) {
            let _ = fs::write(state_path(), raw);
        }
    }

    fn watch_backend_kind() -> String {
        let mut persisted = persisted_backend();
        if persisted != FIREWALL_BACKEND_UFW && ufw_active() {
            remember_applied_backend(FIREWALL_BACKEND_UFW);
            return FIREWALL_BACKEND_UFW.to_string();
        }
        if persisted == FIREWALL_BACKEND_UFW {
            if ufw_inactive_by_conf() {
                persisted.clear();
            } else {
                return FIREWALL_BACKEND_UFW.to_string();
            }
        }
        if persisted != FIREWALL_BACKEND_FIREWALLD && firewalld_active() {
            remember_applied_backend(FIREWALL_BACKEND_FIREWALLD);
            return FIREWALL_BACKEND_FIREWALLD.to_string();
        }
        if persisted == FIREWALL_BACKEND_FIREWALLD {
            if !firewalld_runtime_present() {
                persisted.clear();
            } else {
                return FIREWALL_BACKEND_FIREWALLD.to_string();
            }
        }
        if !persisted.is_empty() && persisted != FIREWALL_BACKEND_NONE {
            return persisted;
        }
        let kind = detect_linux_backend();
        remember_applied_backend(&kind);
        kind
    }

    fn watch_host_owns(kind: &str, leftover: bool) -> bool {
        match kind {
            FIREWALL_BACKEND_UFW => false,
            FIREWALL_BACKEND_IPTABLES => true,
            FIREWALL_BACKEND_FIREWALLD => leftover,
            FIREWALL_BACKEND_NFT => leftover && host_owns_iptables_filter(),
            _ => false,
        }
    }

    pub fn probe_owned_watch() -> (bool, bool) {
        let prev = persisted_backend();
        let kind = watch_backend_kind();
        let plus_res = list_plus_inet_table();
        let leftover = plus_res
            .as_ref()
            .map(|out| nft_table_looks_present(out))
            .unwrap_or(false);
        let hooks = live_foreign_inet_input_hooks();
        let inet_jump_live = inet_plus_jump_live(&hooks);
        let iptables_live = if kind == FIREWALL_BACKEND_IPTABLES || kind == FIREWALL_BACKEND_FIREWALLD
        {
            iptables_plus_live()
        } else {
            false
        };
        let host_owns = watch_host_owns(&kind, leftover);
        if plus_rules_stale_decision(
            &kind,
            leftover,
            host_owns,
            iptables_live,
            !hooks.is_empty(),
            inet_jump_live,
        ) {
            return (true, false);
        }
        if !prev.is_empty() && prev != kind {
            return (false, false);
        }
        match kind.as_str() {
            FIREWALL_BACKEND_UFW => (false, ufw_plus_live()),
            FIREWALL_BACKEND_FIREWALLD => {
                if iptables_live {
                    (false, true)
                } else {
                    (false, firewalld_direct_live())
                }
            }
            FIREWALL_BACKEND_IPTABLES => (false, iptables_live),
            FIREWALL_BACKEND_NFT => {
                if hooks.is_empty() {
                    let live = plus_res
                        .map(|out| {
                            nft_table_looks_live(
                                &out,
                                crate::firewall::nft::attach::nft_persist_wants_base_allows(),
                            )
                        })
                        .unwrap_or(false);
                    (false, live)
                } else {
                    (false, inet_jump_live)
                }
            }
            _ => (false, true),
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    capture_aux, current_linux_backend, delete_inet_plus_table, detect_linux_backend,
    firewalld_active, privileged, probe_owned_watch, restore_aux, ufw_active, watch_ready,
};
