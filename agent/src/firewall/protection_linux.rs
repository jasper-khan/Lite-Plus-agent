use chrono::Utc;

use crate::protocol::v2::{
    normalize_protection_ip, protection_ip_family, ProtectionPolicy, PROTECTION_MODE_ENFORCE,
};

use super::protection::{
    active_ips, sorted_ips, PersistedProtection, PROTECTION_HOOK_PRIO, PROTECTION_NFLOG_GROUP,
    PROTECTION_NFT_TABLE, PROTECTION_SET_V4, PROTECTION_SET_V6,
};

pub fn protection_ensure_input_chain() -> String {
    format!(
        "table inet {PROTECTION_NFT_TABLE} {{\n  chain input {{\n    type filter hook input priority {PROTECTION_HOOK_PRIO}; policy accept;\n  }}\n}}\n"
    )
}

pub fn protection_probe_script(kind: &str) -> String {
    match kind {
        "meter" => "table inet liteplus_protection_probe {\n  chain input {\n    type filter hook input priority -201; policy accept;\n    tcp dport 9 ct state new meter p { ip saddr timeout 60s limit rate over 8/second burst 8 packets }\n  }\n}\n".to_string(),
        "connlimit" => "table inet liteplus_protection_probe {\n  chain input {\n    type filter hook input priority -201; policy accept;\n    tcp dport 9 meter p { ip saddr ct count over 8 }\n  }\n}\n".to_string(),
        "nflog" => "table inet liteplus_protection_probe {\n  chain input {\n    type filter hook input priority -201; policy accept;\n    tcp dport 9 limit rate 1/second nflog group 4242 nflog-snaplen 64\n  }\n}\n".to_string(),
        _ => protection_base_script(false, false, false, None),
    }
}

pub fn protection_base_script(
    meter: bool,
    connlimit: bool,
    _nflog: bool,
    state: Option<&PersistedProtection>,
) -> String {
    let (policies, enabled): (&[ProtectionPolicy], bool) = match state {
        Some(st) => (&st.config.policies, st.config.enabled),
        None => (&[], false),
    };
    let mut b = String::new();
    b.push_str(&format!("table inet {PROTECTION_NFT_TABLE} {{\n"));
    b.push_str(&protection_set_block(
        PROTECTION_SET_V4,
        "ipv4_addr",
        &protection_set_elements(state, "v4"),
    ));
    b.push_str(&protection_set_block(
        PROTECTION_SET_V6,
        "ipv6_addr",
        &protection_set_elements(state, "v6"),
    ));
    b.push_str(&protection_whitelist_block(
        "wl4",
        "ipv4_addr",
        &protection_whitelist_ips(state, "v4"),
    ));
    b.push_str(&protection_whitelist_block(
        "wl6",
        "ipv6_addr",
        &protection_whitelist_ips(state, "v6"),
    ));
    b.push_str("  chain input {\n");
    b.push_str(&format!(
        "    type filter hook input priority {PROTECTION_HOOK_PRIO}; policy accept;\n"
    ));
    b.push_str("    iif lo return\n");
    b.push_str("    ct state established,related ct direction reply return\n");
    b.push_str("    ip saddr @wl4 return\n");
    b.push_str("    ip6 saddr @wl6 return\n");
    if enabled {
        b.push_str(&format!("    ip saddr @{PROTECTION_SET_V4} drop\n"));
        b.push_str(&format!("    ip6 saddr @{PROTECTION_SET_V6} drop\n"));
        for policy in policies {
            if !policy.enabled || !policy.protocol.eq_ignore_ascii_case("tcp") {
                continue;
            }
            let Some(port) = nft_tcp_port(&policy.port) else {
                continue;
            };
            let enforce = policy.mode == PROTECTION_MODE_ENFORCE;
            let (v4_match, v6_match) = protection_dest_match(&policy.bind_addr);
            if meter && policy.syn_rate > 0 {
                let burst = if policy.syn_burst <= 0 {
                    policy.syn_rate
                } else {
                    policy.syn_burst
                };
                let name = sanitize_nft_name(&policy.id);
                if v4_match != "skip" {
                    b.push_str(&protection_meter_line(
                        &port,
                        &format!("syn4_{name}"),
                        "ip saddr",
                        policy.syn_rate,
                        burst,
                        false,
                        enforce,
                        &v4_match,
                    ));
                }
                if v6_match != "skip" {
                    b.push_str(&protection_meter_line(
                        &port,
                        &format!("syn6_{name}"),
                        "ip6 saddr",
                        policy.syn_rate,
                        burst,
                        false,
                        enforce,
                        &v6_match,
                    ));
                }
            }
            if connlimit && policy.conn_limit > 0 {
                let name = sanitize_nft_name(&policy.id);
                if v4_match != "skip" {
                    b.push_str(&protection_connlimit_line(
                        &port,
                        &format!("cl4_{name}"),
                        "ip saddr",
                        policy.conn_limit,
                        enforce,
                        &v4_match,
                    ));
                }
                if v6_match != "skip" {
                    b.push_str(&protection_connlimit_line(
                        &port,
                        &format!("cl6_{name}"),
                        "ip6 saddr",
                        policy.conn_limit,
                        enforce,
                        &v6_match,
                    ));
                }
            }
        }
    }
    b.push_str("  }\n}\n");
    b
}

fn protection_set_block(name: &str, typ: &str, elems: &[String]) -> String {
    let mut b = format!("  set {name} {{\n    type {typ}\n    flags timeout\n");
    if !elems.is_empty() {
        b.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
    }
    b.push_str("  }\n");
    b
}

fn protection_set_elements(state: Option<&PersistedProtection>, family: &str) -> Vec<String> {
    let Some(state) = state else {
        return Vec::new();
    };
    let desired = active_ips(state, Utc::now());
    let mut out = Vec::new();
    for ip in sorted_ips(&desired) {
        if protection_ip_family(&ip) != family {
            continue;
        }
        let sec = desired[&ip].nft_timeout_sec();
        if sec == 0 {
            continue;
        }
        if sec < 0 {
            out.push(ip);
        } else {
            out.push(format!("{ip} timeout {sec}s"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn protection_meter_line(
    port: &str,
    name: &str,
    key: &str,
    rate: i32,
    burst: i32,
    nflog: bool,
    enforce: bool,
    dest: &str,
) -> String {
    let mut line = String::from("    ");
    if !dest.is_empty() {
        line.push_str(dest);
        line.push(' ');
    }
    line.push_str(&format!(
        "tcp dport {port} ct state new meter {name} {{ {key} timeout 60s limit rate over {rate}/second burst {burst} packets }} counter"
    ));
    if nflog {
        line.push_str(&format!(
            " limit rate 2/second burst 4 packets nflog group {PROTECTION_NFLOG_GROUP} nflog-prefix \"lp-prot\" nflog-snaplen 64"
        ));
    }
    if enforce {
        line.push_str(" drop");
    }
    line.push('\n');
    line
}

fn protection_connlimit_line(
    port: &str,
    name: &str,
    key: &str,
    limit: i32,
    enforce: bool,
    dest: &str,
) -> String {
    let mut line = String::from("    ");
    if !dest.is_empty() {
        line.push_str(dest);
        line.push(' ');
    }
    line.push_str(&format!(
        "tcp dport {port} meter {name} {{ {key} ct count over {limit} }} counter"
    ));
    if enforce {
        line.push_str(" drop");
    }
    line.push('\n');
    line
}

fn protection_whitelist_block(name: &str, typ: &str, elems: &[String]) -> String {
    let mut b = format!("  set {name} {{\n    type {typ}\n");
    if !elems.is_empty() {
        b.push_str(&format!("    elements = {{ {} }}\n", elems.join(", ")));
    }
    b.push_str("  }\n");
    b
}

fn protection_whitelist_ips(state: Option<&PersistedProtection>, family: &str) -> Vec<String> {
    let Some(state) = state else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in &state.config.whitelist {
        if let Some(ip) = normalize_protection_ip(item) {
            if protection_ip_family(&ip) == family {
                out.push(ip);
            }
        }
    }
    out
}

pub fn protection_dest_match(bind: &str) -> (String, String) {
    let bind = bind.trim();
    if bind.is_empty() {
        return (String::new(), String::new());
    }
    let Some(ip) = normalize_protection_ip(bind) else {
        return ("skip".to_string(), "skip".to_string());
    };
    if protection_ip_family(&ip) == "v6" {
        ("skip".to_string(), format!("ip6 daddr {ip}"))
    } else {
        (format!("ip daddr {ip}"), "skip".to_string())
    }
}

pub fn sanitize_nft_name(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for ch in id.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "p".to_string()
    } else {
        out
    }
}

pub fn nft_tcp_port(port: &str) -> Option<String> {
    let n = port.trim().parse::<i32>().ok()?;
    if (1..=65535).contains(&n) {
        Some(n.to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::firewall::boot::boot_path;
    use crate::firewall::engine::{current_backend, stack_present, state_path};
    use crate::firewall::exec::{look_path, run_cmd, run_cmd_env, run_cmd_stdin, CMD_TIMEOUT};
    use crate::firewall::install::{
        disable_nftables_service, nftables_install_plan, suppress_service_start, NFT_INSTALL_TIMEOUT,
    };
    use crate::firewall::linux::privileged;
    use crate::firewall::protection::{
        get_last_protection_boot_fp, load_protection, note_protection_enable_ok,
        parse_nft_set_timeouts, parse_protection_counters, protection_ban_fingerprint,
        protection_preview_path_allowed, prune_reasons, save_protection,
        set_last_protection_boot_fp, timeout_needs_update, PROTECTION_BOOT_FILE, PROTECTION_DROPIN,
        PROTECTION_NFT_TABLE, PROTECTION_SET_V4, PROTECTION_SET_V6,
    };
    use crate::protection::{detect_sshd_log_path, is_skip, parse_line, read_journal_tail};
    use crate::protocol::v2::{
        is_protection_journal_path, valid_protection_log_format, ProtectionCapability,
        ProtectionNflogSample, ProtectionPreviewParams, ProtectionPreviewRecord,
        ProtectionResultParams, FIREWALL_BACKEND_NFT, FIREWALL_BACKEND_NONE,
        PROTECTION_KIND_PRECHECK, PROTECTION_KIND_PREVIEW, PROTECTION_KIND_UPGRADE,
        PROTECTION_LOG_SSHD, PROTECTION_STATUS_ERROR, PROTECTION_STATUS_OK,
        PROTECTION_STATUS_UNSUPPORTED, PROTECTION_UPGRADE_PHASE_ENABLE,
        PROTECTION_UPGRADE_PHASE_FAILED, PROTECTION_UPGRADE_PHASE_PRECHECK,
        PROTECTION_UPGRADE_PHASE_READY, PROTECTION_UPGRADE_PHASE_VERIFY,
    };
    use std::collections::HashMap;
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    pub fn probe_protection_capability_locked() -> ProtectionCapability {
        let state = load_protection();
        let priv_ok = privileged();
        let nft_present = look_path("nft");
        let static_backend = current_backend().name().to_string();
        let mut cap = ProtectionCapability {
            platform: "linux".to_string(),
            linux: true,
            privileged: priv_ok,
            static_backend: static_backend.clone(),
            nft_present,
            runtime_enabled: state.runtime_enabled,
            scope_note: "首版覆盖主机 INPUT。Docker / 桥接 DNAT 经 FORWARD 的流量不在范围内。封禁精确源 IP，切断该源全部入站（含已建立连接）；本机主动连出去的回包不封。".to_string(),
            ..Default::default()
        };
        if cap.nft_present {
            if let Ok(out) = run_cmd(CMD_TIMEOUT, "nft", &["--version"]) {
                cap.nft_version = out.trim().to_string();
            }
            warm_nft();
        }
        let (v4, v6) = stack_present();
        cap.features.ipv4 = v4;
        cap.features.ipv6 = v6;
        if !cap.privileged {
            cap.missing.push("需要 root 或 CAP_NET_ADMIN".to_string());
            cap.manual_hints
                .push("请用 root 运行 Agent，或授予 CAP_NET_ADMIN。".to_string());
        }
        let mut sets_err: Option<String> = None;
        if !cap.nft_present {
            cap.missing.push("缺少 nft 命令".to_string());
            let mgr = first_package_manager();
            if !mgr.is_empty() {
                cap.package_manager = mgr.to_string();
                cap.can_install = cap.privileged;
                cap.planned_steps
                    .push("使用发行版仓库安装 nftables".to_string());
            } else {
                cap.manual_hints
                    .push("未识别包管理器，请手动安装 nftables 后再检查。".to_string());
            }
        } else {
            sets_err = nft_syntax_err(&protection_base_script(false, false, false, None)).err();
            cap.features.sets_timeout = sets_err.is_none();
            cap.features.meter = nft_feature_supported(&protection_probe_script("meter"));
            cap.features.conn_limit = nft_feature_supported(&protection_probe_script("connlimit"));
            cap.features.nflog = nft_syntax_err(&protection_probe_script("nflog")).is_ok();
            if !cap.features.sets_timeout && !nft_command_timed_out(sets_err.as_deref()) {
                cap.missing
                    .push("内核或 nft 不支持带 timeout 的集合".to_string());
                let mgr = first_package_manager();
                if !mgr.is_empty() && cap.privileged {
                    cap.package_manager = mgr.to_string();
                    cap.can_update = true;
                    cap.planned_steps
                        .push("尝试更新发行版 nftables 软件包后复检".to_string());
                    cap.manual_hints.push(
                        "若更新后仍缺 timeout 集合，属于内核能力不足，不能把包装成功当成防护成功。"
                            .to_string(),
                    );
                }
            }
        }
        let table_live = cap.nft_present && protection_table_live();
        if cap.nft_present
            && cap.privileged
            && (cap.features.sets_timeout || table_live || nft_command_timed_out(sets_err.as_deref()))
        {
            cap.can_enable_runtime = true;
            if !protection_reload_safe() {
                cap.conflicts.push(
                    "检测到 nftables 规则可能在 reload 时 flush ruleset，将依赖 Agent 监视恢复自有表"
                        .to_string(),
                );
                cap.manual_hints.push(
                    "请确认 /etc/nftables.conf 在 flush 后仍 include /etc/nftables.d，或不要停用 Agent 监视。"
                        .to_string(),
                );
            }
        }
        cap.runtime_ready = cap.can_enable_runtime && (state.runtime_enabled || table_live);
        if cap.can_enable_runtime && !state.runtime_enabled {
            cap.planned_steps.push(format!(
                "提交独立表 inet {PROTECTION_NFT_TABLE}（不 flush 全机规则）"
            ));
        }
        if !static_backend.is_empty()
            && static_backend != FIREWALL_BACKEND_NFT
            && static_backend != FIREWALL_BACKEND_NONE
        {
            cap.manual_hints.push(format!(
                "静态后端仍是 {static_backend}。启用防护不会改全局静态后端，也不会卸载原管理器。"
            ));
        }
        cap.sshd_log_path = detect_sshd_log_path();
        cap
    }

    pub fn protection_precheck_locked() -> ProtectionResultParams {
        let cap = probe_protection_capability_locked();
        let mut result = ProtectionResultParams {
            kind: PROTECTION_KIND_PRECHECK.to_string(),
            capability: Some(cap.clone()),
            phase: PROTECTION_UPGRADE_PHASE_PRECHECK.to_string(),
            ..Default::default()
        };
        if !cap.linux {
            result.status = PROTECTION_STATUS_UNSUPPORTED.to_string();
            result.error = "此防护功能需要 Linux nftables".to_string();
            return result;
        }
        if !cap.privileged {
            result.status = PROTECTION_STATUS_UNSUPPORTED.to_string();
            result.error = cap.missing.join("；");
            return result;
        }
        if cap.runtime_ready && cap.runtime_enabled {
            result.status = PROTECTION_STATUS_OK.to_string();
            result.runtime_enabled = true;
            result.phase = PROTECTION_UPGRADE_PHASE_READY.to_string();
            return result;
        }
        if cap.can_enable_runtime || cap.can_install || cap.can_update {
            result.status = PROTECTION_STATUS_OK.to_string();
            return result;
        }
        result.status = PROTECTION_STATUS_UNSUPPORTED.to_string();
        if result.error.is_empty() && !cap.missing.is_empty() {
            result.error = cap.missing.join("；");
        }
        result
    }

    pub fn protection_upgrade_prepare_locked(
        op_id: &str,
    ) -> (ProtectionResultParams, bool, bool, bool) {
        let mut result = ProtectionResultParams {
            kind: PROTECTION_KIND_UPGRADE.to_string(),
            op_id: op_id.to_string(),
            phase: PROTECTION_UPGRADE_PHASE_PRECHECK.to_string(),
            ..Default::default()
        };
        let pre = protection_precheck_locked();
        let cap = probe_protection_capability_locked();
        result.capability = Some(cap.clone());
        if pre.status == PROTECTION_STATUS_UNSUPPORTED
            && !cap.can_install
            && !cap.can_update
            && !cap.can_enable_runtime
        {
            result.status = pre.status;
            result.error = pre.error;
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            return (result, false, false, false);
        }
        let (was_active, was_enabled) = nftables_service_state();
        let need_pkg = !look_path("nft") || (cap.can_update && !cap.features.sets_timeout);
        (result, need_pkg, was_active, was_enabled)
    }

    pub fn protection_upgrade_enable_locked(
        mut result: ProtectionResultParams,
    ) -> ProtectionResultParams {
        let cap = probe_protection_capability_locked();
        result.capability = Some(cap.clone());
        if !cap.can_enable_runtime {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            let mut msg = "nftables 已处理，但所需能力仍不满足，未启用防护运行时".to_string();
            if !cap.missing.is_empty() {
                msg.push('：');
                msg.push_str(&cap.missing.join("；"));
            }
            result.error = msg;
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            return result;
        }
        result.phase = PROTECTION_UPGRADE_PHASE_ENABLE.to_string();
        let mut state = load_protection();
        state.runtime_enabled = true;
        state.config.runtime_enabled = true;
        if let Err(err) = save_protection(&mut state) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            return result;
        }
        if let Err(err) = enable_protection_runtime_locked(&state, false) {
            state.runtime_enabled = false;
            let _ = save_protection(&mut state);
            let _ = remove_protection_table();
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = err;
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            result.restored = !protection_table_live();
            return result;
        }
        result.phase = PROTECTION_UPGRADE_PHASE_VERIFY.to_string();
        if !protection_table_live() {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "防护表提交后未出现，未标记就绪".to_string();
            result.phase = PROTECTION_UPGRADE_PHASE_FAILED.to_string();
            return result;
        }
        result.capability = Some(probe_protection_capability_locked());
        result.status = PROTECTION_STATUS_OK.to_string();
        result.phase = PROTECTION_UPGRADE_PHASE_READY.to_string();
        result.runtime_enabled = true;
        result.runtime_applied = true;
        result
    }

    pub fn install_or_update_nftables(was_active: bool, was_enabled: bool) -> Result<(), String> {
        if !privileged() {
            return Err("Agent 需要 root 或 CAP_NET_ADMIN".to_string());
        }
        let had_nft = look_path("nft");
        let steps = nftables_install_plan(look_path);
        if steps.is_empty() {
            return Err(
                "未找到 apt / dnf / yum / zypper / apk / opkg / pacman，请先手动安装 nftables"
                    .to_string(),
            );
        }
        let _guard = if steps[0].name == "apt-get" {
            Some(suppress_service_start())
        } else {
            None
        };
        for step in &steps {
            run_cmd_env(NFT_INSTALL_TIMEOUT, &step.env, step.name, &step.args)
                .map_err(|e| format!("安装或更新 nftables 失败: {e}"))?;
        }
        if !had_nft && !was_active && !was_enabled {
            disable_nftables_service();
        }
        if !look_path("nft") {
            return Err("已尝试安装 nftables，但仍找不到 nft 命令".to_string());
        }
        Ok(())
    }

    pub fn nftables_service_state() -> (bool, bool) {
        if look_path("systemctl") {
            let active = run_cmd(CMD_TIMEOUT, "systemctl", &["is-active", "nftables"])
                .map(|out| out.trim() == "active")
                .unwrap_or(false);
            let enabled = run_cmd(CMD_TIMEOUT, "systemctl", &["is-enabled", "nftables"])
                .map(|out| out.trim().contains("enabled"))
                .unwrap_or(false);
            return (active, enabled);
        }
        if look_path("rc-service") {
            let text = match run_cmd(CMD_TIMEOUT, "rc-service", &["nftables", "status"]) {
                Ok(out) => out.to_ascii_lowercase(),
                Err(e) => e.to_ascii_lowercase(),
            };
            let active = text.contains("started") || text.contains("running");
            let enabled = if look_path("rc-update") {
                run_cmd(CMD_TIMEOUT, "rc-update", &["show"])
                    .map(|s| s.contains("nftables"))
                    .unwrap_or(false)
            } else {
                false
            };
            return (active, enabled);
        }
        (true, true)
    }

    fn first_package_manager() -> &'static str {
        for name in ["apt-get", "dnf", "yum", "zypper", "apk", "opkg", "pacman"] {
            if look_path(name) {
                return name;
            }
        }
        ""
    }

    pub fn protection_apply_script(state: &PersistedProtection) -> String {
        let cap = probe_protection_capability_locked();
        let mut b = String::new();
        b.push_str(&protection_ensure_input_chain());
        b.push_str(&format!("delete table inet {PROTECTION_NFT_TABLE}\n"));
        b.push_str(&protection_base_script(
            cap.features.meter,
            cap.features.conn_limit,
            false,
            Some(state),
        ));
        b
    }

    pub fn enable_protection_runtime_locked(
        state: &PersistedProtection,
        _restore: bool,
    ) -> Result<(), String> {
        if !look_path("nft") || !privileged() {
            return Err("nft 运行时不可用".to_string());
        }
        let script = protection_apply_script(state);
        nft_syntax_err(&script).map_err(|e| format!("nft -c 检查失败: {e}"))?;
        run_cmd_stdin(CMD_TIMEOUT, &script, "nft", &["-f", "-"])
            .map_err(|e| format!("提交防护表失败: {e}"))?;
        let _ = persist_protection_boot_locked();
        Ok(())
    }

    fn warm_nft() {
        let t3 = Duration::from_secs(3);
        if run_cmd(t3, "nft", &["list", "tables"]).is_err() {
            thread::sleep(Duration::from_millis(400));
            let _ = run_cmd(t3, "nft", &["list", "tables"]);
        }
    }

    fn nft_feature_supported(script: &str) -> bool {
        match nft_syntax_err(script) {
            Ok(()) => true,
            Err(e) => nft_command_timed_out(Some(&e)),
        }
    }

    fn nft_syntax_err(script: &str) -> Result<(), String> {
        let res = run_cmd_stdin(CMD_TIMEOUT, script, "nft", &["-c", "-f", "-"]).map(|_| ());
        if let Err(ref e) = res {
            if nft_command_timed_out(Some(e)) {
                thread::sleep(Duration::from_millis(300));
                return run_cmd_stdin(CMD_TIMEOUT, script, "nft", &["-c", "-f", "-"]).map(|_| ());
            }
        }
        res
    }

    fn nft_command_timed_out(err: Option<&str>) -> bool {
        err.is_some_and(|e| e.contains("timed out"))
    }

    pub fn protection_table_live() -> bool {
        if !look_path("nft") {
            return false;
        }
        run_cmd(
            CMD_TIMEOUT,
            "nft",
            &["list", "table", "inet", PROTECTION_NFT_TABLE],
        )
        .map(|out| out.contains(&format!("table inet {PROTECTION_NFT_TABLE}")))
        .unwrap_or(false)
    }

    fn remove_protection_table() -> Result<(), String> {
        run_cmd(
            CMD_TIMEOUT,
            "nft",
            &["delete", "table", "inet", PROTECTION_NFT_TABLE],
        )
        .map(|_| ())
    }

    pub fn sync_protection_bans_locked(state: &mut PersistedProtection) -> Result<(), String> {
        if !state.runtime_enabled {
            return Ok(());
        }
        if !look_path("nft") {
            note_protection_enable_ok();
            return Ok(());
        }
        let now = Utc::now();
        if prune_reasons(state, now) {
            let _ = save_protection(state);
        }
        if !protection_table_live() {
            enable_protection_runtime_locked(state, true)?;
        }
        let desired = active_ips(state, now);
        let (live, listed) = live_protection_set_timeouts();
        if !listed && protection_table_live() {
            return Ok(());
        }
        let mut b = String::new();
        for ip in live.keys() {
            if desired.contains_key(ip) {
                continue;
            }
            let set = if protection_ip_family(ip) == "v6" {
                PROTECTION_SET_V6
            } else {
                PROTECTION_SET_V4
            };
            b.push_str(&format!(
                "delete element inet {PROTECTION_NFT_TABLE} {set} {{ {ip} }}\n"
            ));
        }
        for ip in sorted_ips(&desired) {
            let sec = desired[&ip].nft_timeout_sec();
            if sec == 0 {
                continue;
            }
            if let Some(&live_sec) = live.get(&ip) {
                if !timeout_needs_update(live_sec, sec) {
                    continue;
                }
            }
            let set = if protection_ip_family(&ip) == "v6" {
                PROTECTION_SET_V6
            } else {
                PROTECTION_SET_V4
            };
            if live.contains_key(&ip) {
                b.push_str(&format!(
                    "delete element inet {PROTECTION_NFT_TABLE} {set} {{ {ip} }}\n"
                ));
            }
            if sec < 0 {
                b.push_str(&format!(
                    "add element inet {PROTECTION_NFT_TABLE} {set} {{ {ip} }}\n"
                ));
            } else {
                b.push_str(&format!(
                    "add element inet {PROTECTION_NFT_TABLE} {set} {{ {ip} timeout {sec}s }}\n"
                ));
            }
        }
        if !b.is_empty() {
            run_cmd_stdin(CMD_TIMEOUT, &b, "nft", &["-f", "-"])
                .map_err(|e| format!("同步防护集合失败: {e}"))?;
        }
        let fp = protection_ban_fingerprint(&desired, now);
        if fp != get_last_protection_boot_fp() {
            if let Err(err) = persist_protection_boot_locked() {
                eprintln!("protection: boot persist: {err}");
            } else {
                set_last_protection_boot_fp(fp);
            }
        }
        note_protection_enable_ok();
        Ok(())
    }

    fn live_protection_set_timeouts() -> (HashMap<String, i64>, bool) {
        let mut out = HashMap::new();
        let mut listed = false;
        for set in [PROTECTION_SET_V4, PROTECTION_SET_V6] {
            if let Ok(raw) = run_cmd(
                CMD_TIMEOUT,
                "nft",
                &["list", "set", "inet", PROTECTION_NFT_TABLE, set],
            ) {
                listed = true;
                for (ip, sec) in parse_nft_set_timeouts(&raw) {
                    out.insert(ip, sec);
                }
            }
        }
        (out, listed)
    }

    fn protection_reload_safe() -> bool {
        let Ok(text) = fs::read_to_string("/etc/nftables.conf") else {
            return true;
        };
        if !text.contains("flush ruleset") {
            return true;
        }
        text.contains("nftables.d")
    }

    pub fn disable_protection_runtime_locked(_state: &PersistedProtection) -> Result<(), String> {
        if look_path("nft") && protection_table_live() {
            let _ = remove_protection_table();
        }
        set_last_protection_boot_fp(String::new());
        persist_protection_boot_locked()
    }

    pub fn persist_protection_boot_locked() -> Result<(), String> {
        let state = load_protection();
        if !state.runtime_enabled {
            let _ = fs::remove_file(boot_path(PROTECTION_BOOT_FILE));
            let _ = fs::remove_file(PROTECTION_DROPIN);
            return Ok(());
        }
        let body = protection_apply_script(&state);
        if let Some(parent) = state_path().parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let p = boot_path(PROTECTION_BOOT_FILE);
        fs::write(&p, &body).map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        if fs::metadata("/etc/nftables.d").map(|m| m.is_dir()).unwrap_or(false) {
            let _ = fs::write(PROTECTION_DROPIN, &body);
            let _ = fs::set_permissions(PROTECTION_DROPIN, fs::Permissions::from_mode(0o644));
        }
        Ok(())
    }

    pub fn protection_preview_locked(p: &ProtectionPreviewParams) -> ProtectionResultParams {
        let mut result = ProtectionResultParams {
            kind: PROTECTION_KIND_PREVIEW.to_string(),
            ..Default::default()
        };
        let state = load_protection();
        let mut path = p.path.trim().to_string();
        let mut format = p.format.trim().to_string();
        if !p.source_id.is_empty() {
            if let Some(src) = state.config.sources.iter().find(|s| s.id == p.source_id) {
                path = src.path.clone();
                format = src.format.clone();
            }
        }
        if path.is_empty() || format.is_empty() {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "缺少日志路径或格式".to_string();
            return result;
        }
        if !valid_protection_log_format(&format) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "不支持的日志格式".to_string();
            return result;
        }
        if !protection_preview_path_allowed(&state, &p.source_id, &path) {
            result.status = PROTECTION_STATUS_ERROR.to_string();
            result.error = "只能预览已配置的日志源，或 /var/log 下的访问日志".to_string();
            return result;
        }
        let limit = if p.limit <= 0 || p.limit > 20 {
            8usize
        } else {
            p.limit as usize
        };
        let lines: Vec<String> = if is_protection_journal_path(&path) {
            if format != PROTECTION_LOG_SSHD {
                result.status = PROTECTION_STATUS_ERROR.to_string();
                result.error = "journal:sshd 只能用于 SSH 日志".to_string();
                return result;
            }
            match read_journal_tail(200) {
                Ok(tail) => tail,
                Err(_) => {
                    result.status = PROTECTION_STATUS_ERROR.to_string();
                    result.error = "无法读取 SSH 日志".to_string();
                    return result;
                }
            }
        } else {
            match read_file_tail(Path::new(&path), 256 * 1024) {
                Ok(raw) => String::from_utf8_lossy(&raw)
                    .lines()
                    .map(String::from)
                    .collect(),
                Err(_) => {
                    result.status = PROTECTION_STATUS_ERROR.to_string();
                    result.error = "无法读取日志文件".to_string();
                    return result;
                }
            }
        };

        let mut preview = Vec::new();
        for raw_line in lines.iter().rev() {
            if preview.len() >= limit {
                break;
            }
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            match parse_line(&format, line) {
                Ok(rec) => {
                    preview.push(ProtectionPreviewRecord {
                        ts: rec.time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        ip: rec.ip,
                        method: rec.method,
                        path: rec.path,
                        host: rec.host,
                        status: rec.status,
                        transport: rec.transport,
                        port: rec.server_port,
                        error: String::new(),
                    });
                }
                Err(err) if is_skip(&err) => continue,
                Err(_) => {
                    if format == PROTECTION_LOG_SSHD {
                        continue;
                    }
                    preview.push(ProtectionPreviewRecord {
                        error: "parse".to_string(),
                        ..Default::default()
                    });
                }
            }
        }
        preview.reverse();
        result.status = PROTECTION_STATUS_OK.to_string();
        result.preview = preview;
        result
    }

    fn read_file_tail(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
        let mut f = File::open(path)?;
        let size = f.metadata()?.len();
        let start = size.saturating_sub(max);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::with_capacity((size - start) as usize);
        std::io::Read::take(f, max).read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn sample_protection_counters() -> Vec<ProtectionNflogSample> {
        if !look_path("nft") || !protection_table_live() {
            return Vec::new();
        }
        let Ok(raw) = run_cmd(
            CMD_TIMEOUT,
            "nft",
            &["list", "chain", "inet", PROTECTION_NFT_TABLE, "input"],
        ) else {
            return Vec::new();
        };
        parse_protection_counters(&raw)
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;
    use crate::firewall::protection::note_protection_enable_ok;
    use crate::protocol::v2::{
        ProtectionCapability, ProtectionNflogSample, ProtectionPreviewParams,
        ProtectionResultParams, PROTECTION_KIND_PRECHECK, PROTECTION_KIND_PREVIEW,
        PROTECTION_KIND_UPGRADE, PROTECTION_STATUS_UNSUPPORTED, PROTECTION_UPGRADE_PHASE_FAILED,
    };

    pub fn probe_protection_capability_locked() -> ProtectionCapability {
        ProtectionCapability {
            platform: crate::utils::go_os().to_string(),
            linux: false,
            privileged: false,
            nft_present: false,
            manual_hints: vec!["此防护功能需要 Linux nftables".to_string()],
            scope_note: "Windows 和其他非 Linux 节点不能加入可执行联动组。".to_string(),
            ..Default::default()
        }
    }

    pub fn protection_precheck_locked() -> ProtectionResultParams {
        ProtectionResultParams {
            kind: PROTECTION_KIND_PRECHECK.to_string(),
            status: PROTECTION_STATUS_UNSUPPORTED.to_string(),
            error: "此防护功能需要 Linux nftables".to_string(),
            capability: Some(probe_protection_capability_locked()),
            phase: PROTECTION_UPGRADE_PHASE_FAILED.to_string(),
            ..Default::default()
        }
    }

    pub fn protection_upgrade_prepare_locked(
        op_id: &str,
    ) -> (ProtectionResultParams, bool, bool, bool) {
        let mut result = protection_precheck_locked();
        result.kind = PROTECTION_KIND_UPGRADE.to_string();
        result.op_id = op_id.to_string();
        (result, false, false, false)
    }

    pub fn protection_upgrade_enable_locked(
        result: ProtectionResultParams,
    ) -> ProtectionResultParams {
        result
    }

    pub fn install_or_update_nftables(_was_active: bool, _was_enabled: bool) -> Result<(), String> {
        Ok(())
    }

    pub fn enable_protection_runtime_locked(
        _state: &PersistedProtection,
        _restore: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    pub fn sync_protection_bans_locked(_state: &mut PersistedProtection) -> Result<(), String> {
        note_protection_enable_ok();
        Ok(())
    }

    pub fn protection_preview_locked(_p: &ProtectionPreviewParams) -> ProtectionResultParams {
        ProtectionResultParams {
            kind: PROTECTION_KIND_PREVIEW.to_string(),
            status: PROTECTION_STATUS_UNSUPPORTED.to_string(),
            error: "此防护功能需要 Linux nftables".to_string(),
            ..Default::default()
        }
    }

    pub fn disable_protection_runtime_locked(_state: &PersistedProtection) -> Result<(), String> {
        Ok(())
    }

    pub fn protection_table_live() -> bool {
        false
    }

    pub fn sample_protection_counters() -> Vec<ProtectionNflogSample> {
        Vec::new()
    }
}

pub use platform::{
    disable_protection_runtime_locked, enable_protection_runtime_locked,
    install_or_update_nftables, probe_protection_capability_locked, protection_precheck_locked,
    protection_preview_locked, protection_table_live, protection_upgrade_enable_locked,
    protection_upgrade_prepare_locked, sample_protection_counters, sync_protection_bans_locked,
};
#[cfg(target_os = "linux")]
pub use platform::{
    nftables_service_state, persist_protection_boot_locked, protection_apply_script,
};
