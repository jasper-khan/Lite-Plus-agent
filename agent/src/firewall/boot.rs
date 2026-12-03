use std::fs;
use std::path::{Path, PathBuf};

use super::engine::state_path;

pub const BOOT_UNIT_NAME: &str = "lite-plus-firewall.service";
pub const BOOT_AGENT_DROPIN: &str = "firewall.conf";
pub const BOOT_NFT_FILE: &str = "firewall-boot.nft";
pub const BOOT_NFT_HOOKS_FILE: &str = "firewall-boot.hooks";
pub const BOOT_IPTABLES_FILE: &str = "firewall-boot.v4";
pub const BOOT_IP6TABLES_FILE: &str = "firewall-boot.v6";
pub const BOOT_SCRIPT_FILE: &str = "firewall-boot.sh";
pub const NFTABLES_DROPIN: &str = "/etc/nftables.d/lite-plus-agent.nft";
pub const BOOT_UNIT_PATH: &str = "/etc/systemd/system/lite-plus-firewall.service";
pub const AGENT_UNIT_DIR: &str = "/etc/systemd/system/lite-plus-agent.service.d";

pub fn boot_path(name: &str) -> PathBuf {
    let sp = state_path();
    sp.parent().unwrap_or_else(|| Path::new(".")).join(name)
}

pub fn write_file_if_changed(path: &Path, content: &str, mode: u32) -> Result<bool, String> {
    if let Ok(existing) = fs::read_to_string(path) {
        if existing == content {
            return Ok(false);
        }
    }
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(true)
}

pub fn owned_iptables_restore(raw: &str, chain: &str) -> String {
    let mut b = String::new();
    b.push_str("*filter\n");
    b.push_str(&format!(":{chain} - [0:0]\n"));
    let prefix = format!("-A {chain} ");
    let exact = format!("-A {chain}");
    for line in raw.lines() {
        let trim = line.trim();
        if !trim.starts_with(&prefix) && trim != exact {
            continue;
        }
        b.push_str(trim);
        b.push('\n');
    }
    b.push_str("COMMIT\n");
    b
}

pub fn firewall_boot_script() -> String {
    let nft = boot_path(BOOT_NFT_FILE).to_string_lossy().into_owned();
    let v4 = boot_path(BOOT_IPTABLES_FILE).to_string_lossy().into_owned();
    let v6 = boot_path(BOOT_IP6TABLES_FILE).to_string_lossy().into_owned();
    let hooks = boot_path(BOOT_NFT_HOOKS_FILE).to_string_lossy().into_owned();
    let prot = boot_path(super::protection::PROTECTION_BOOT_FILE)
        .to_string_lossy()
        .into_owned();
    let chain = super::parse::PLUS_IPTABLES_CHAIN;
    let table = super::parse::PLUS_NFT_TABLE;
    format!(
        r#"#!/bin/sh
NFT_FILE="{nft}"
HOOKS_FILE="{hooks}"
V4_FILE="{v4}"
V6_FILE="{v6}"
PROT_FILE="{prot}"
CHAIN="{chain}"
TABLE="{table}"
load_nft() {{
	nft delete table inet "$TABLE" >/dev/null 2>&1 || true
	if [ -f "$HOOKS_FILE" ]; then
		while read -r fam tab ch; do
			[ -z "$fam" ] && continue
			nft add chain "$fam" "$tab" "$CHAIN" >/dev/null 2>&1 || true
			nft flush chain "$fam" "$tab" "$CHAIN" >/dev/null 2>&1 || true
		done < "$HOOKS_FILE"
		while read -r fam tab ch; do
			[ -z "$fam" ] && continue
			nft -a list chain "$fam" "$tab" "$ch" 2>/dev/null | awk -v chain="$CHAIN" '
				/lite-plus:/ || $0 ~ "jump "chain {{ if (match($0, /# handle [0-9]+/)) print substr($0, RSTART+9) }}
			' | sort -nr | while read -r handle; do
				[ -z "$handle" ] && continue
				nft delete rule "$fam" "$tab" "$ch" handle "$handle" >/dev/null 2>&1 || true
			done
			nft insert rule "$fam" "$tab" "$ch" jump "$CHAIN" >/dev/null 2>&1 || true
		done < "$HOOKS_FILE"
		[ -f "$NFT_FILE" ] && nft -f "$NFT_FILE"
		return 0
	fi
	if [ -f "$V4_FILE" ] || [ -f "$V6_FILE" ]; then
		return 0
	fi
	[ -f "$NFT_FILE" ] || return 0
	nft -f "$NFT_FILE"
}}
load_ipt() {{
	bin="$1"
	file="$2"
	restore="$3"
	[ -f "$file" ] || return 0
	"$bin" -D INPUT -j "$CHAIN" >/dev/null 2>&1 || true
	"$bin" -F "$CHAIN" >/dev/null 2>&1 || true
	"$bin" -X "$CHAIN" >/dev/null 2>&1 || true
	"$restore" --noflush < "$file" || return 1
	"$bin" -D INPUT -j "$CHAIN" >/dev/null 2>&1 || true
	"$bin" -I INPUT 1 -j "$CHAIN"
}}
load_prot() {{
	[ -f "$PROT_FILE" ] || return 0
	n=0
	while [ "$n" -lt 5 ]; do
		nft -f "$PROT_FILE" && return 0
		n=$((n+1))
		sleep 1
	done
	return 1
}}
load_nft || exit 1
load_prot || true
load_ipt iptables "$V4_FILE" iptables-restore || exit 1
load_ipt ip6tables "$V6_FILE" ip6tables-restore || exit 1
exit 0
"#
    )
}

pub fn firewall_boot_unit() -> String {
    let script = boot_path(BOOT_SCRIPT_FILE).to_string_lossy().into_owned();
    format!(
        "[Unit]\nDescription=Lite Plus host firewall\nAfter=nftables.service iptables.service ip6tables.service netfilter-persistent.service iptables-persistent.service ufw.service firewalld.service fail2ban.service csf.service bt.service btpanel.service 1panel.service 1Panel.service network-pre.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={script}\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

pub fn agent_firewall_dropin() -> String {
    format!("[Unit]\nAfter={BOOT_UNIT_NAME}\n")
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::firewall::engine::{intent_idle, Backend};
    use crate::firewall::exec::{look_path, run_cmd, CMD_TIMEOUT, DUMP_TIMEOUT};
    use crate::firewall::linux::{nft_attach_script, nft_table_script};
    use crate::firewall::nft::attach::live_foreign_inet_input_hooks;
    use crate::firewall::nft::encode_nft_hooks;
    use crate::firewall::parse::PLUS_IPTABLES_CHAIN;
    use crate::firewall::protection::{
        protection_wanted_locked, PROTECTION_BOOT_FILE, PROTECTION_DROPIN,
    };
    use crate::firewall::protection_linux::persist_protection_boot_locked;
    use crate::protocol::v2::{
        FirewallHole, FirewallIntent, FIREWALL_BACKEND_IPTABLES, FIREWALL_BACKEND_NFT,
    };
    use std::os::unix::fs::PermissionsExt;

    pub fn persist_boot_locked(
        eng: &dyn Backend,
        intent: &FirewallIntent,
        holes: &[FirewallHole],
    ) -> Result<(), String> {
        if intent_idle(intent) && !protection_wanted_locked() {
            return clear_boot_persist();
        }
        if intent_idle(intent) {
            return persist_protection_only_boot_locked();
        }
        if let Some(parent) = state_path().parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let hooks = live_foreign_inet_input_hooks();
        let mut wrote_ipt = false;
        match eng.name() {
            FIREWALL_BACKEND_IPTABLES => {
                write_owned_iptables_boot()?;
                wrote_ipt = true;
            }
            FIREWALL_BACKEND_NFT => {}
            _ => return clear_boot_persist(),
        }
        if !hooks.is_empty() {
            let body = nft_attach_script(&hooks, intent, holes).trim().to_string();
            write_mode(&boot_path(BOOT_NFT_FILE), &format!("{body}\n"), 0o600)?;
            write_mode(&boot_path(BOOT_NFT_HOOKS_FILE), &encode_nft_hooks(&hooks), 0o600)?;
            if fs::metadata("/etc/nftables.d").map(|m| m.is_dir()).unwrap_or(false) {
                let _ = write_mode(Path::new(NFTABLES_DROPIN), &format!("{body}\n"), 0o644);
            }
        } else if eng.name() == FIREWALL_BACKEND_NFT {
            let dumped = eng
                .dump()
                .ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_default();
            let body = if dumped.is_empty() {
                nft_table_script(intent, holes).trim().to_string()
            } else {
                dumped
            };
            if body.is_empty() {
                return clear_boot_persist();
            }
            write_mode(&boot_path(BOOT_NFT_FILE), &format!("{body}\n"), 0o600)?;
            let _ = fs::remove_file(boot_path(BOOT_NFT_HOOKS_FILE));
            if fs::metadata("/etc/nftables.d").map(|m| m.is_dir()).unwrap_or(false) {
                let _ = write_mode(Path::new(NFTABLES_DROPIN), &format!("{body}\n"), 0o644);
            }
        } else {
            let _ = fs::remove_file(boot_path(BOOT_NFT_FILE));
            let _ = fs::remove_file(boot_path(BOOT_NFT_HOOKS_FILE));
            let _ = fs::remove_file(NFTABLES_DROPIN);
        }
        if !wrote_ipt {
            let _ = fs::remove_file(boot_path(BOOT_IPTABLES_FILE));
            let _ = fs::remove_file(boot_path(BOOT_IP6TABLES_FILE));
        }
        write_mode(&boot_path(BOOT_SCRIPT_FILE), &firewall_boot_script(), 0o700)?;
        if let Err(err) = persist_protection_boot_locked() {
            eprintln!("protection boot persist: {err}");
        }
        install_boot_unit()?;
        apply_boot_script_locked()
    }

    pub fn persist_protection_only_boot_locked() -> Result<(), String> {
        if let Some(parent) = state_path().parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let _ = fs::remove_file(boot_path(BOOT_NFT_FILE));
        let _ = fs::remove_file(boot_path(BOOT_NFT_HOOKS_FILE));
        let _ = fs::remove_file(boot_path(BOOT_IPTABLES_FILE));
        let _ = fs::remove_file(boot_path(BOOT_IP6TABLES_FILE));
        let _ = fs::remove_file(NFTABLES_DROPIN);
        persist_protection_boot_locked()?;
        write_mode(&boot_path(BOOT_SCRIPT_FILE), &firewall_boot_script(), 0o700)?;
        install_boot_unit()?;
        apply_boot_script_locked()
    }

    fn apply_boot_script_locked() -> Result<(), String> {
        let path = boot_path(BOOT_SCRIPT_FILE);
        if !path.exists() {
            return Ok(());
        }
        let s = path.to_string_lossy().into_owned();
        run_cmd(DUMP_TIMEOUT, &s, &[]).map(|_| ())
    }

    fn write_owned_iptables_boot() -> Result<(), String> {
        let v4 = run_cmd(CMD_TIMEOUT, "iptables-save", &["-t", "filter"]).unwrap_or_default();
        write_mode(
            &boot_path(BOOT_IPTABLES_FILE),
            &owned_iptables_restore(&v4, PLUS_IPTABLES_CHAIN),
            0o600,
        )?;
        if look_path("ip6tables-save") {
            let v6 = run_cmd(CMD_TIMEOUT, "ip6tables-save", &["-t", "filter"]).unwrap_or_default();
            write_mode(
                &boot_path(BOOT_IP6TABLES_FILE),
                &owned_iptables_restore(&v6, PLUS_IPTABLES_CHAIN),
                0o600,
            )?;
        }
        Ok(())
    }

    fn write_mode(path: &Path, content: &str, mode: u32) -> Result<(), String> {
        fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        Ok(())
    }

    fn install_boot_unit() -> Result<(), String> {
        if skip_boot_unit() {
            return Ok(());
        }
        let unit_changed =
            write_file_if_changed(Path::new(BOOT_UNIT_PATH), &firewall_boot_unit(), 0o644)?;
        let mut dropin_changed = false;
        if fs::create_dir_all(AGENT_UNIT_DIR).is_ok() {
            if let Ok(changed) = write_file_if_changed(
                &Path::new(AGENT_UNIT_DIR).join(BOOT_AGENT_DROPIN),
                &agent_firewall_dropin(),
                0o644,
            ) {
                dropin_changed = changed;
            }
        }
        if unit_changed || dropin_changed {
            let _ = run_cmd(CMD_TIMEOUT, "systemctl", &["daemon-reload"]);
        }
        if let Err(err) = run_cmd(CMD_TIMEOUT, "systemctl", &["enable", BOOT_UNIT_NAME]) {
            eprintln!("firewall boot unit enable: {err}");
            return Err(err);
        }
        Ok(())
    }

    pub fn clear_boot_persist() -> Result<(), String> {
        let _ = fs::remove_file(boot_path(BOOT_NFT_FILE));
        let _ = fs::remove_file(boot_path(BOOT_NFT_HOOKS_FILE));
        let _ = fs::remove_file(boot_path(BOOT_IPTABLES_FILE));
        let _ = fs::remove_file(boot_path(BOOT_IP6TABLES_FILE));
        let _ = fs::remove_file(boot_path(BOOT_SCRIPT_FILE));
        let _ = fs::remove_file(boot_path(PROTECTION_BOOT_FILE));
        let _ = fs::remove_file(NFTABLES_DROPIN);
        let _ = fs::remove_file(PROTECTION_DROPIN);
        if skip_boot_unit() {
            return Ok(());
        }
        let _ = run_cmd(CMD_TIMEOUT, "systemctl", &["disable", BOOT_UNIT_NAME]);
        let _ = fs::remove_file(BOOT_UNIT_PATH);
        let _ = fs::remove_file(Path::new(AGENT_UNIT_DIR).join(BOOT_AGENT_DROPIN));
        let _ = run_cmd(CMD_TIMEOUT, "systemctl", &["daemon-reload"]);
        Ok(())
    }

    pub fn skip_boot_unit() -> bool {
        Path::new("/.lite-plus-agent-container").exists()
            || Path::new("/.dockerenv").exists()
            || !Path::new("/run/systemd/system").exists()
            || !look_path("systemctl")
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use crate::firewall::engine::Backend;
    use crate::protocol::v2::{FirewallHole, FirewallIntent};

    pub fn persist_boot_locked(
        _eng: &dyn Backend,
        _intent: &FirewallIntent,
        _holes: &[FirewallHole],
    ) -> Result<(), String> {
        Ok(())
    }
}

pub use platform::persist_boot_locked;
#[cfg(target_os = "linux")]
pub use platform::{clear_boot_persist, persist_protection_only_boot_locked, skip_boot_unit};
