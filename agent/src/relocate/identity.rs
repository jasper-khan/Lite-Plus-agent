use serde::Deserialize;
use std::fs;
use std::io;
use std::path::Path;

pub const SAVED_IDENTITY_FILE_NAME: &str = "auto-discovery.json";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SavedAgentIdentity {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub token: String,
}

pub fn parse_saved_agent_identity(data: &[u8]) -> Result<SavedAgentIdentity, String> {
    if std::str::from_utf8(data)
        .map(|s| s.trim().is_empty())
        .unwrap_or(false)
        || data.is_empty()
    {
        return Err("saved node identity is empty".to_string());
    }
    let mut identity: SavedAgentIdentity =
        serde_json::from_slice(data).map_err(|_| "saved node identity is not valid JSON".to_string())?;
    identity.uuid = identity.uuid.trim().to_string();
    identity.token = identity.token.trim().to_string();
    if identity.uuid.is_empty() || identity.token.is_empty() {
        return Err("saved node identity is missing uuid or token".to_string());
    }
    Ok(identity)
}

pub fn validate_saved_identity_file(path: &Path) -> Result<(), String> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err("auto-discovery.json is missing".to_string());
        }
        Err(_) => return Err("failed to read saved node identity".to_string()),
    };
    let _ = parse_saved_agent_identity(&data)?;
    Ok(())
}

pub fn launch_has_explicit_token(args: &[String], env: &[String]) -> bool {
    if !named_flag_value(args, "token").trim().is_empty() {
        return true;
    }
    !env_value(env, "AGENT_TOKEN").trim().is_empty()
}

pub fn launch_has_legacy_auto_discovery(args: &[String], env: &[String]) -> bool {
    if has_named_flag(args, "auto-discovery") {
        return true;
    }
    !env_value(env, "AGENT_AUTO_DISCOVERY_KEY").trim().is_empty()
}

pub fn require_saved_identity_for_legacy_launch(
    args: &[String],
    environ: &[String],
    collected: &super::controller::Spec,
    from_dir: &str,
) -> Result<(), String> {
    let mut launch_args = args.to_vec();
    if !collected.args.is_empty() {
        let prefix = args
            .first()
            .cloned()
            .unwrap_or_else(|| "Lite-Plus-agent".to_string());
        launch_args = Vec::with_capacity(1 + collected.args.len());
        launch_args.push(prefix);
        launch_args.extend(collected.args.iter().cloned());
    }
    let env = if collected.environment.is_empty() {
        super::layout::process_agent_env(environ)
    } else {
        collected.environment.clone()
    };
    let process_env = super::layout::process_agent_env(environ);
    if launch_has_explicit_token(args, &process_env)
        || launch_has_explicit_token(&launch_args, &env)
    {
        return Ok(());
    }
    if !launch_has_legacy_auto_discovery(args, &process_env)
        && !launch_has_legacy_auto_discovery(&launch_args, &env)
    {
        return Ok(());
    }
    let id_path = Path::new(from_dir).join(SAVED_IDENTITY_FILE_NAME);
    validate_saved_identity_file(&id_path).map_err(|err| {
        format!(
            "auto-discovery registration is no longer available; open the original node in Lite and copy a normal -e -t install command ({err})"
        )
    })
}

pub fn named_flag_value(args: &[String], name: &str) -> String {
    let long = format!("--{name}");
    let short = match name {
        "token" => Some("-t"),
        "endpoint" => Some("-e"),
        _ => None,
    };
    for (i, arg) in args.iter().enumerate() {
        if let Some(s) = short {
            if arg == s {
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        return next.clone();
                    }
                }
                return String::new();
            }
            if let Some(val) = arg.strip_prefix(&format!("{s}=")) {
                return val.to_string();
            }
        }
        if arg == &long {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    return next.clone();
                }
            }
            return String::new();
        }
        if let Some(val) = arg.strip_prefix(&format!("{long}=")) {
            return val.to_string();
        }
    }
    String::new()
}

pub fn has_named_flag(args: &[String], name: &str) -> bool {
    let long = format!("--{name}");
    let short = match name {
        "token" => Some("-t"),
        "endpoint" => Some("-e"),
        _ => None,
    };
    for arg in args {
        if let Some(s) = short {
            if arg == s || arg.starts_with(&format!("{s}=")) {
                return true;
            }
        }
        if arg == &long || arg.starts_with(&format!("{long}=")) {
            return true;
        }
    }
    false
}

pub fn env_value(env: &[String], key: &str) -> String {
    for item in env {
        if let Some((name, value)) = item.split_once('=') {
            if name.trim().eq_ignore_ascii_case(key) {
                return value.to_string();
            }
        }
    }
    String::new()
}
