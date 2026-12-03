use std::collections::HashSet;

use crate::protocol::v2::FIREWALL_BACKEND_UFW;

use super::parse::{PLUS_COMMENT_MARK, PLUS_IPTABLES_CHAIN, PLUS_NFT_TABLE};
use super::protection::skip_protection_inet_table;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftInputHook {
    pub family: String,
    pub table: String,
    pub chain: String,
}

pub fn parse_nft_input_hooks(raw: &str) -> Vec<NftInputHook> {
    let expanded = raw.replace('{', "{\n").replace('}', "\n}");
    let mut hooks = Vec::new();
    let mut seen = HashSet::new();
    let (mut fam, mut table, mut chain) = (String::new(), String::new(), String::new());
    for line in expanded.lines() {
        let trim = line.trim_end_matches('\r').trim();
        if trim.starts_with("table ") {
            let (f, t) = parse_nft_table_header(trim);
            fam = f;
            table = t;
            chain.clear();
            continue;
        }
        if trim.starts_with("chain ") {
            chain = nft_chain_name(trim);
            continue;
        }
        if !trim.contains("hook input") {
            continue;
        }
        if fam.is_empty() || table.is_empty() || chain.is_empty() {
            continue;
        }
        if table == PLUS_NFT_TABLE || skip_protection_inet_table(&table) {
            continue;
        }
        let key = format!("{fam}|{table}|{chain}");
        if seen.insert(key) {
            hooks.push(NftInputHook {
                family: fam.clone(),
                table: table.clone(),
                chain: chain.clone(),
            });
        }
    }
    hooks
}

pub fn parse_nft_table_header(line: &str) -> (String, String) {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 3 {
        return (String::new(), String::new());
    }
    (
        fields[1].to_string(),
        fields[2].trim_end_matches('{').to_string(),
    )
}

pub fn parse_nft_listed_tables(raw: &str) -> Vec<NftInputHook> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let (fam, table) = parse_nft_table_header(line.trim());
        if !fam.is_empty() && !table.is_empty() {
            out.push(NftInputHook {
                family: fam,
                table,
                chain: String::new(),
            });
        }
    }
    out
}

pub fn inet_tables_for_watch(tables: &[NftInputHook]) -> Vec<NftInputHook> {
    tables
        .iter()
        .filter(|t| {
            t.family == "inet"
                && t.table != PLUS_NFT_TABLE
                && !skip_protection_inet_table(&t.table)
                && !skip_managed_inet_table(&t.table)
        })
        .cloned()
        .collect()
}

pub fn foreign_inet_input_hooks(raw: &str) -> Vec<NftInputHook> {
    parse_nft_input_hooks(raw)
        .into_iter()
        .filter(|h| h.family == "inet")
        .collect()
}

pub fn skip_managed_inet_table(table: &str) -> bool {
    let name = table.trim().to_ascii_lowercase();
    name.contains("ufw") || name.contains("firewalld")
}

pub fn attachable_inet_hooks(hooks: Vec<NftInputHook>) -> Vec<NftInputHook> {
    hooks
        .into_iter()
        .filter(|h| !skip_managed_inet_table(&h.table))
        .collect()
}

pub fn nft_chain_jumps_to_plus(listed: &str) -> bool {
    let needle = format!("jump {PLUS_IPTABLES_CHAIN}");
    listed.lines().any(|l| l.contains(&needle))
}

pub fn nft_attach_live(host_listed: &str, plus_listed: &str, want_allows: bool) -> bool {
    if !nft_chain_jumps_to_plus(host_listed) {
        return false;
    }
    if nft_plus_comments_live(host_listed) {
        return false;
    }
    if want_allows && !nft_plus_comments_live(plus_listed) {
        return false;
    }
    true
}

pub fn nft_plus_comments_live(listed: &str) -> bool {
    listed.lines().any(|l| l.contains(PLUS_COMMENT_MARK))
}

pub fn nft_table_looks_present(out: &str) -> bool {
    out.contains("chain")
}

pub fn nft_table_looks_live(out: &str, want_marks: bool) -> bool {
    if !nft_table_looks_present(out) {
        return false;
    }
    if want_marks && !out.contains(PLUS_COMMENT_MARK) {
        return false;
    }
    true
}

pub fn nft_jump_handles(listed: &str) -> Vec<String> {
    let needle = format!("jump {PLUS_IPTABLES_CHAIN}");
    nft_line_handles(listed, |line| line.contains(&needle))
}

pub fn nft_plus_comment_handles(listed: &str) -> Vec<String> {
    nft_line_handles(listed, |line| line.contains(PLUS_COMMENT_MARK))
}

fn nft_line_handles<F>(listed: &str, keep: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    let mut handles = Vec::new();
    for line in listed.lines() {
        if !keep(line) {
            continue;
        }
        const MARK: &str = "# handle ";
        if let Some(i) = line.rfind(MARK) {
            let handle = line[i + MARK.len()..].trim();
            if !handle.is_empty() {
                handles.push(handle.to_string());
            }
        }
    }
    handles
}

pub fn encode_nft_hooks(hooks: &[NftInputHook]) -> String {
    let mut out = String::new();
    for h in hooks {
        out.push_str(&format!("{} {} {}\n", h.family, h.table, h.chain));
    }
    out
}

pub fn nft_quoted_tokens(tokens: &[String]) -> Vec<String> {
    let mut out = tokens.to_vec();
    let n = out.len();
    if n >= 2 && out[n - 2] == "comment" {
        let mark = out[n - 1].replace('"', "");
        out[n - 1] = format!("\"{mark}\"");
    }
    out
}

pub fn nft_argv_join(args: &[String]) -> String {
    args.join(" ")
}

pub fn iptables_filter_owned_by_host(nft_filter: &str, iptables_save: &str) -> bool {
    iptables_input_has_foreign_rules(iptables_save) || nft_input_has_foreign_rules(nft_filter)
}

pub fn iptables_input_has_foreign_rules(save: &str) -> bool {
    for line in save.lines() {
        let trim = line.trim_end_matches('\r').trim();
        if input_policy_drop(trim) {
            return true;
        }
        if !trim.starts_with("-A INPUT") {
            continue;
        }
        if iptables_input_jump_is_plus(trim) {
            continue;
        }
        return true;
    }
    false
}

fn input_policy_drop(line: &str) -> bool {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if line.starts_with(":INPUT ") {
        return fields.get(1).is_some_and(|v| v.eq_ignore_ascii_case("DROP"));
    }
    if line.starts_with("-P INPUT ") {
        return fields.get(2).is_some_and(|v| v.eq_ignore_ascii_case("DROP"));
    }
    false
}

fn iptables_input_jump_is_plus(line: &str) -> bool {
    let needle = format!(" -j {PLUS_IPTABLES_CHAIN}");
    line.starts_with("-A INPUT") && (line.contains(&needle) || line.ends_with(&needle))
}

pub fn iptables_input_jumps_to_plus(save: &str) -> bool {
    save.lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .any(iptables_input_jump_is_plus)
}

pub fn nft_input_has_foreign_rules(raw: &str) -> bool {
    let expanded = raw.replace('{', "{\n").replace('}', "\n}");
    let mut in_filter = false;
    let mut in_input = false;
    let mut depth: i32 = 0;
    for line in expanded.lines() {
        let trim = line.trim_end_matches('\r').trim();
        if trim.starts_with("table ") {
            in_filter = nft_is_ip_filter_table(trim);
            in_input = false;
            depth = 0;
            continue;
        }
        if !in_filter {
            continue;
        }
        if trim.starts_with("chain ") {
            in_input = nft_chain_name(trim) == "INPUT";
            depth = trim.matches('{').count() as i32 - trim.matches('}').count() as i32;
            if !in_input {
                continue;
            }
            if nft_input_line_is_foreign(trim) {
                return true;
            }
            if depth <= 0 {
                in_input = false;
            }
            continue;
        }
        if !in_input {
            continue;
        }
        depth += trim.matches('{').count() as i32 - trim.matches('}').count() as i32;
        if nft_input_line_is_foreign(trim) {
            return true;
        }
        if depth <= 0 {
            in_input = false;
        }
    }
    false
}

fn nft_is_ip_filter_table(line: &str) -> bool {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 3 {
        return false;
    }
    let name = fields[2].trim_end_matches('{');
    (fields[1] == "ip" || fields[1] == "ip6") && name == "filter"
}

pub fn nft_chain_name(line: &str) -> String {
    let rest = line.strip_prefix("chain ").unwrap_or(line).trim();
    match rest.find([' ', '\t', '{']) {
        Some(i) => rest[..i].to_string(),
        None => rest.to_string(),
    }
}

fn nft_input_line_is_foreign(trim: &str) -> bool {
    let lower = trim.to_ascii_lowercase();
    if lower.contains("policy drop") {
        return true;
    }
    if trim.starts_with("chain ")
        || trim.starts_with("type ")
        || trim.starts_with("policy ")
        || trim.starts_with("comment ")
    {
        return false;
    }
    if nft_counter_only(trim) || trim.is_empty() || trim == "{" || trim == "}" {
        return false;
    }
    if trim.contains(&format!("jump {PLUS_IPTABLES_CHAIN}")) {
        return false;
    }
    true
}

fn nft_counter_only(trim: &str) -> bool {
    let fields: Vec<&str> = trim.split_whitespace().collect();
    if fields.first().copied() != Some("counter") {
        return false;
    }
    if fields.len() == 1 {
        return true;
    }
    fields.len() >= 5 && fields[1] == "packets" && fields[3] == "bytes"
}

pub fn plus_rules_stale_decision(
    kind: &str,
    leftover_plus: bool,
    host_owns: bool,
    iptables_live: bool,
    has_inet_hooks: bool,
    inet_jump_live: bool,
) -> bool {
    if kind == FIREWALL_BACKEND_UFW {
        if leftover_plus {
            return true;
        }
        if has_inet_hooks && !inet_jump_live {
            return true;
        }
        return false;
    }
    if has_inet_hooks && (leftover_plus || !inet_jump_live) {
        return true;
    }
    if leftover_plus && host_owns {
        return true;
    }
    if host_owns && !iptables_live {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
pub mod attach {
    use super::*;
    use crate::firewall::exec::{run_cmd, CMD_TIMEOUT};
    use crate::firewall::keep::persist_wants_marked_allows;
    use crate::firewall::linux::{delete_inet_plus_table, nft_attach_script};
    use crate::protocol::v2::{FirewallHole, FirewallIntent, FIREWALL_STACK_V4, FIREWALL_STACK_V6};
    use std::fs;

    pub fn list_plus_inet_table() -> Result<String, String> {
        run_cmd(CMD_TIMEOUT, "nft", &["list", "table", "inet", PLUS_NFT_TABLE])
    }

    pub fn leftover_inet_plus_table() -> bool {
        list_plus_inet_table()
            .map(|out| nft_table_looks_present(&out))
            .unwrap_or(false)
    }

    pub fn live_foreign_inet_input_hooks() -> Vec<NftInputHook> {
        let Ok(listed) = run_cmd(CMD_TIMEOUT, "nft", &["list", "tables"]) else {
            return Vec::new();
        };
        let mut hooks = Vec::new();
        for table in inet_tables_for_watch(&parse_nft_listed_tables(&listed)) {
            if let Ok(out) = run_cmd(
                CMD_TIMEOUT,
                "nft",
                &["list", "table", &table.family, &table.table],
            ) {
                hooks.extend(attachable_inet_hooks(foreign_inet_input_hooks(&out)));
            }
        }
        hooks
    }

    pub fn nft_list_chain(hook: &NftInputHook) -> Result<String, String> {
        run_cmd(
            CMD_TIMEOUT,
            "nft",
            &["-a", "list", "chain", &hook.family, &hook.table, &hook.chain],
        )
    }

    pub fn nft_list_plus_chain(hook: &NftInputHook) -> Result<String, String> {
        run_cmd(
            CMD_TIMEOUT,
            "nft",
            &[
                "-a",
                "list",
                "chain",
                &hook.family,
                &hook.table,
                PLUS_IPTABLES_CHAIN,
            ],
        )
    }

    pub fn detach_plus_from_foreign_inet() {
        for hook in live_foreign_inet_input_hooks() {
            let listed = nft_list_chain(&hook).unwrap_or_default();
            for handle in nft_jump_handles(&listed) {
                let _ = run_cmd(
                    CMD_TIMEOUT,
                    "nft",
                    &[
                        "delete",
                        "rule",
                        &hook.family,
                        &hook.table,
                        &hook.chain,
                        "handle",
                        &handle,
                    ],
                );
            }
            for handle in nft_plus_comment_handles(&listed) {
                let _ = run_cmd(
                    CMD_TIMEOUT,
                    "nft",
                    &[
                        "delete",
                        "rule",
                        &hook.family,
                        &hook.table,
                        &hook.chain,
                        "handle",
                        &handle,
                    ],
                );
            }
        }
    }

    pub fn attach_plus_to_foreign_inet(
        intent: &FirewallIntent,
        holes: &[FirewallHole],
    ) -> Result<(), String> {
        let hooks = live_foreign_inet_input_hooks();
        if hooks.is_empty() {
            return Ok(());
        }
        delete_inet_plus_table();
        if crate::firewall::engine::intent_idle(intent) {
            detach_plus_from_foreign_inet();
            return Ok(());
        }
        let tmp = std::env::temp_dir()
            .join(format!("liteplus-nft-attach-{:016x}.nft", rand::random::<u64>()));
        fs::write(&tmp, nft_attach_script(&hooks, intent, holes)).map_err(|e| e.to_string())?;
        let tmp_s = tmp.to_string_lossy().into_owned();
        let res = run_cmd(CMD_TIMEOUT, "nft", &["-f", &tmp_s]);
        let _ = fs::remove_file(&tmp);
        res?;
        for hook in &hooks {
            ensure_nft_plus_head(hook)?;
        }
        Ok(())
    }

    fn ensure_nft_plus_head(hook: &NftInputHook) -> Result<(), String> {
        let listed = nft_list_chain(hook).unwrap_or_default();
        for handle in nft_jump_handles(&listed) {
            let _ = run_cmd(
                CMD_TIMEOUT,
                "nft",
                &[
                    "delete",
                    "rule",
                    &hook.family,
                    &hook.table,
                    &hook.chain,
                    "handle",
                    &handle,
                ],
            );
        }
        for handle in nft_plus_comment_handles(&listed) {
            let _ = run_cmd(
                CMD_TIMEOUT,
                "nft",
                &[
                    "delete",
                    "rule",
                    &hook.family,
                    &hook.table,
                    &hook.chain,
                    "handle",
                    &handle,
                ],
            );
        }
        run_cmd(
            CMD_TIMEOUT,
            "nft",
            &[
                "insert",
                "rule",
                &hook.family,
                &hook.table,
                &hook.chain,
                "jump",
                PLUS_IPTABLES_CHAIN,
            ],
        )
        .map(|_| ())
    }

    pub fn nft_persist_wants_base_allows() -> bool {
        persist_wants_marked_allows(FIREWALL_STACK_V4)
            || persist_wants_marked_allows(FIREWALL_STACK_V6)
    }

    pub fn inet_plus_jump_live(hooks: &[NftInputHook]) -> bool {
        if hooks.is_empty() {
            return true;
        }
        let want_allows = nft_persist_wants_base_allows();
        for hook in hooks {
            let Ok(host_listed) = nft_list_chain(hook) else {
                return false;
            };
            let Ok(plus_listed) = nft_list_plus_chain(hook) else {
                return false;
            };
            if !nft_attach_live(&host_listed, &plus_listed, want_allows) {
                return false;
            }
        }
        true
    }
}
