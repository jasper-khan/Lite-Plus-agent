use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::cmd::flags::Config;
use crate::relocate;

pub const AUTO_DISCOVERY_RETIRED_MESSAGE: &str = "auto-discovery registration is no longer available; open the original node in Lite and copy a normal -e -t install command";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedAgentIdentity {
    pub uuid: String,
    pub token: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedAgentTokenResult {
    pub used_saved_file: bool,
    pub uuid: String,
}

pub fn get_saved_agent_token_file_path() -> PathBuf {
    match std::env::current_exe() {
        Ok(exec_path) => exec_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("auto-discovery.json"),
        Err(err) => {
            eprintln!("Failed to get executable path: {err}");
            PathBuf::from("auto-discovery.json")
        }
    }
}

pub fn load_saved_agent_token(path: &Path) -> Result<Option<SavedAgentIdentity>, String> {
    match fs::metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("failed to read saved node token".to_string()),
    }
    let data = fs::read(path).map_err(|_| "failed to read saved node token".to_string())?;
    let identity = relocate::parse_saved_agent_identity(&data)?;
    Ok(Some(SavedAgentIdentity {
        uuid: identity.uuid,
        token: identity.token,
    }))
}

fn has_explicit_agent_token(config: &Config) -> bool {
    !config.token.trim().is_empty()
}

fn has_legacy_auto_discovery_marker(config: &Config) -> bool {
    !config.auto_discovery_key.trim().is_empty()
}

fn err_auto_discovery_identity(reason: &str) -> String {
    format!("{AUTO_DISCOVERY_RETIRED_MESSAGE} ({reason})")
}

/// Loads a previously issued node token from `auto-discovery.json` when a legacy
/// auto-discovery launch marker is present and no explicit token was given.
/// It never registers a new client.
pub fn apply_saved_agent_token(config: &mut Config) -> Result<SavedAgentTokenResult, String> {
    apply_saved_agent_token_from(config, &get_saved_agent_token_file_path())
}

pub fn apply_saved_agent_token_from(
    config: &mut Config,
    path: &Path,
) -> Result<SavedAgentTokenResult, String> {
    if has_explicit_agent_token(config) {
        return Ok(SavedAgentTokenResult::default());
    }
    if !has_legacy_auto_discovery_marker(config) {
        return Ok(SavedAgentTokenResult::default());
    }

    let saved = load_saved_agent_token(path).map_err(|e| err_auto_discovery_identity(&e))?;
    let Some(saved) = saved else {
        return Err(err_auto_discovery_identity(
            "auto-discovery.json is missing",
        ));
    };

    config.token = saved.token;
    eprintln!("using historical node identity for UUID: {}", saved.uuid);
    if relocate::looks_like_container() {
        eprintln!(
            "historical container keeps using auto-discovery.json; recreate with -e -t to match a normal install"
        );
    }
    Ok(SavedAgentTokenResult {
        used_saved_file: true,
        uuid: saved.uuid,
    })
}
