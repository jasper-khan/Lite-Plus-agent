#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftInstallStep {
    pub name: &'static str,
    pub args: Vec<&'static str>,
    pub env: Vec<&'static str>,
}

pub fn nftables_install_plan<F>(has: F) -> Vec<NftInstallStep>
where
    F: Fn(&str) -> bool,
{
    let debian_env = vec![
        "DEBIAN_FRONTEND=noninteractive",
        "APT_LISTCHANGES_FRONTEND=none",
        "NEEDRESTART_MODE=a",
        "NEEDRESTART_SUSPEND=1",
        "UCF_FORCE_CONFFOLD=1",
        "DEBIAN_PRIORITY=critical",
    ];
    if has("apt-get") {
        vec![
            NftInstallStep {
                name: "apt-get",
                args: vec!["update", "-y"],
                env: debian_env.clone(),
            },
            NftInstallStep {
                name: "apt-get",
                args: vec![
                    "install",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "nftables",
                ],
                env: debian_env,
            },
        ]
    } else if has("dnf") {
        vec![NftInstallStep {
            name: "dnf",
            args: vec!["install", "-y", "nftables"],
            env: Vec::new(),
        }]
    } else if has("yum") {
        vec![NftInstallStep {
            name: "yum",
            args: vec!["install", "-y", "nftables"],
            env: Vec::new(),
        }]
    } else if has("zypper") {
        vec![NftInstallStep {
            name: "zypper",
            args: vec![
                "--non-interactive",
                "install",
                "--auto-agree-with-licenses",
                "nftables",
            ],
            env: Vec::new(),
        }]
    } else if has("apk") {
        vec![
            NftInstallStep {
                name: "apk",
                args: vec!["update"],
                env: Vec::new(),
            },
            NftInstallStep {
                name: "apk",
                args: vec!["add", "nftables"],
                env: Vec::new(),
            },
        ]
    } else if has("opkg") {
        vec![
            NftInstallStep {
                name: "opkg",
                args: vec!["update"],
                env: Vec::new(),
            },
            NftInstallStep {
                name: "opkg",
                args: vec!["install", "nftables"],
                env: Vec::new(),
            },
        ]
    } else if has("pacman") {
        vec![NftInstallStep {
            name: "pacman",
            args: vec!["-Sy", "--noconfirm", "nftables"],
            env: Vec::new(),
        }]
    } else {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::firewall::engine::current_backend;
    use crate::firewall::exec::{look_path, run_cmd, run_cmd_env, CMD_TIMEOUT};
    use crate::firewall::linux::{firewalld_active, privileged, ufw_active};
    use crate::firewall::protection_linux::nftables_service_state;
    use crate::protocol::v2::{
        FirewallResultParams, FIREWALL_KIND_INSTALL, FIREWALL_STATUS_ERROR, FIREWALL_STATUS_OK,
        FIREWALL_STATUS_UNSUPPORTED,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::Duration;

    pub const NFT_INSTALL_TIMEOUT: Duration = Duration::from_secs(4 * 60);

    pub fn can_install_nftables() -> bool {
        if !privileged() || ufw_active() || firewalld_active() {
            return false;
        }
        !look_path("nft") && !look_path("iptables")
    }

    pub fn install_nftables() -> FirewallResultParams {
        let mut result = current_backend().snapshot();
        result.kind = FIREWALL_KIND_INSTALL.to_string();
        if !privileged() {
            result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
            result.error = "Agent 需要 root 或 CAP_NET_ADMIN 才能安装 nftables".to_string();
            return result;
        }
        if look_path("nft") {
            result.status = FIREWALL_STATUS_OK.to_string();
            result.can_install_nftables = false;
            return with_live_backend(result);
        }
        let steps = nftables_install_plan(look_path);
        if steps.is_empty() {
            result.status = FIREWALL_STATUS_ERROR.to_string();
            result.error =
                "未找到 apt / dnf / yum / zypper / apk / opkg / pacman，请先手动安装 nftables"
                    .to_string();
            return result;
        }
        let (was_active, was_enabled) = nftables_service_state();
        let _guard = if steps[0].name == "apt-get" {
            Some(suppress_service_start())
        } else {
            None
        };
        for step in &steps {
            if let Err(err) = run_cmd_env(NFT_INSTALL_TIMEOUT, &step.env, step.name, &step.args) {
                result.status = FIREWALL_STATUS_ERROR.to_string();
                result.error = format!("安装 nftables 失败: {err}");
                return result;
            }
        }
        if !was_active && !was_enabled {
            disable_nftables_service();
        }
        if !look_path("nft") {
            result.status = FIREWALL_STATUS_ERROR.to_string();
            result.error = "已尝试安装 nftables，但仍找不到 nft 命令".to_string();
            return result;
        }
        result.status = FIREWALL_STATUS_OK.to_string();
        result.error.clear();
        with_live_backend(result)
    }

    pub fn disable_nftables_service() {
        if look_path("systemctl") {
            let _ = run_cmd(CMD_TIMEOUT, "systemctl", &["disable", "--now", "nftables"]);
            return;
        }
        if look_path("rc-service") {
            let _ = run_cmd(CMD_TIMEOUT, "rc-service", &["nftables", "stop"]);
        }
    }

    pub struct PolicyRcGuard {
        created: bool,
    }

    impl Drop for PolicyRcGuard {
        fn drop(&mut self) {
            if self.created {
                let _ = fs::remove_file("/usr/sbin/policy-rc.d");
            }
        }
    }

    pub fn suppress_service_start() -> PolicyRcGuard {
        const POLICY_PATH: &str = "/usr/sbin/policy-rc.d";
        if Path::new(POLICY_PATH).exists() {
            return PolicyRcGuard { created: false };
        }
        if fs::write(POLICY_PATH, "#!/bin/sh\nexit 101\n").is_err() {
            return PolicyRcGuard { created: false };
        }
        let _ = fs::set_permissions(POLICY_PATH, fs::Permissions::from_mode(0o755));
        PolicyRcGuard { created: true }
    }

    fn with_live_backend(result: FirewallResultParams) -> FirewallResultParams {
        let mut live = current_backend().snapshot();
        live.kind = result.kind;
        live.request_id = result.request_id;
        live.can_install_nftables = can_install_nftables();
        if live.status.is_empty() {
            live.status = FIREWALL_STATUS_OK.to_string();
        }
        live
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use crate::firewall::engine::current_backend;
    use crate::protocol::v2::{
        FirewallResultParams, FIREWALL_KIND_INSTALL, FIREWALL_STATUS_UNSUPPORTED,
    };

    pub fn can_install_nftables() -> bool {
        false
    }

    pub fn install_nftables() -> FirewallResultParams {
        let mut result = current_backend().snapshot();
        result.kind = FIREWALL_KIND_INSTALL.to_string();
        result.status = FIREWALL_STATUS_UNSUPPORTED.to_string();
        result.error = "nftables 仅支持 Linux".to_string();
        result.can_install_nftables = false;
        result
    }
}

pub use platform::{can_install_nftables, install_nftables};
#[cfg(target_os = "linux")]
pub use platform::{disable_nftables_service, suppress_service_start, NFT_INSTALL_TIMEOUT};
