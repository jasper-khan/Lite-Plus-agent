use std::path::Path;
use std::process::Command;

pub const MOTD_PRELUDE_PREFIX: &str = r#"for f in /etc/update-motd.d/*; do [ -e "$f" ] && [ -x "$f" ] && "$f"; done; [ -r /etc/motd ] && cat /etc/motd; "#;

// bash only enables command-name completion with `-i`; load bash-completion explicitly
// without turning the session into a login shell.
pub const BASH_COMPLETION_EXEC: &str = r#"rc="$HOME/.cache/lite-agent/bashrc"
mkdir -p "$HOME/.cache/lite-agent" && cat > "$rc" << 'LITE_BASHRC'
if [ -f /etc/bash.bashrc ]; then
  . /etc/bash.bashrc
fi
if [ -f "$HOME/.bashrc" ]; then
  . "$HOME/.bashrc"
fi
if ! type _completion_loader >/dev/null 2>&1 && ! type __load_completion >/dev/null 2>&1; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  elif [ -f /etc/profile.d/bash_completion.sh ]; then
    . /etc/profile.d/bash_completion.sh
  fi
fi
LITE_BASHRC
# bash 先扫长选项，遇到 -i 就停。--rcfile 必须写在 -i 前面，否则会被当成非法短选项并退出。
if [ -f "$rc" ]; then
  exec "$1" --rcfile "$rc" -i
fi
exec "$1" -i"#;

// zsh needs compinit for subcommand completion; chain user's .zshrc via an isolated ZDOTDIR.
pub const ZSH_COMPLETION_EXEC: &str = r#"rcdir="$HOME/.cache/lite-agent/zsh"
mkdir -p "$rcdir" && cat > "$rcdir/.zshrc" << 'LITE_ZSHRC'
if [ -n "$LITE_AGENT_ZSHRC" ]; then
  return
fi
LITE_AGENT_ZSHRC=1
if [ -f "$HOME/.zshrc" ]; then
  . "$HOME/.zshrc"
fi
autoload -Uz compinit
compinit -u
LITE_ZSHRC
if [ -f "$rcdir/.zshrc" ]; then
  ZDOTDIR="$rcdir" exec "$1" -i
fi
exec "$1" -i"#;

pub fn shell_base_name(shell: &str) -> &str {
    let trimmed = shell.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return "";
    }
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
}

pub fn is_plain_sh(base: &str) -> bool {
    matches!(base, "sh" | "dash" | "ash")
}

pub fn shell_wants_interactive_flag(shell: &str) -> bool {
    matches!(
        shell_base_name(shell),
        "bash" | "zsh" | "fish" | "ksh" | "mksh" | "dash" | "ash" | "sh" | "csh" | "tcsh"
    )
}

/// Returns the shell field of the first `/etc/passwd` line mentioning `home`.
pub fn shell_from_passwd(content: &str, home: &str) -> String {
    if home.is_empty() {
        return String::new();
    }
    for line in content.split('\n') {
        let line = line.trim_end_matches('\r');
        if !line.contains(home) {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 7 && !parts[6].is_empty() {
            return parts[6].to_string();
        }
    }
    String::new()
}

/// Picks the shell to exec without starting a process.
/// `bash`, `zsh`, and `fish` are kept; `sh`, `dash`, and `ash` are upgraded to `zsh` or `bash`
/// when available.
pub fn select_terminal_shell<F>(passwd_shell: &str, lookup: F) -> Result<String, String>
where
    F: Fn(&str) -> bool,
{
    let mut shell = passwd_shell.trim().to_string();
    if !shell.is_empty() && !lookup(&shell) {
        shell.clear();
    }
    let fallback = ["zsh", "bash", "sh"];
    if !shell.is_empty() {
        if is_plain_sh(shell_base_name(&shell)) {
            for candidate in &fallback[..2] {
                if lookup(candidate) {
                    return Ok((*candidate).to_string());
                }
            }
        }
        return Ok(shell);
    }
    for candidate in fallback {
        if lookup(candidate) {
            return Ok(candidate.to_string());
        }
    }
    Err(format!("no supported shell found among {:?}", fallback))
}

pub fn motd_exec_script(shell: &str) -> &'static str {
    match shell_base_name(shell) {
        "bash" => BASH_COMPLETION_EXEC,
        "zsh" => ZSH_COMPLETION_EXEC,
        _ => {
            if shell_wants_interactive_flag(shell) {
                r#"exec "$1" -i"#
            } else {
                r#"exec "$1""#
            }
        }
    }
}

pub fn motd_shell_prelude_for(shell: &str) -> String {
    format!("{MOTD_PRELUDE_PREFIX}{}", motd_exec_script(shell))
}

pub fn motd_shell_command_args(shell: &str) -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        motd_shell_prelude_for(shell),
        "lite-motd".to_string(),
        shell.to_string(),
    ]
}

pub fn build_motd_shell_command(shell: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(motd_shell_prelude_for(shell))
        .arg("lite-motd")
        .arg(shell);
    cmd
}

/// Command line passed to ConPTY on Windows. PowerShell is used unchanged;
/// `cmd.exe /f:on` is used only when PowerShell is absent.
pub fn windows_terminal_command_line<F>(lookup: F) -> String
where
    F: Fn(&str) -> Result<String, String>,
{
    match lookup("powershell.exe") {
        Ok(shell) if !shell.trim().is_empty() => shell,
        _ => "cmd.exe /f:on".to_string(),
    }
}

pub fn look_path(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = Path::new(trimmed);
    if trimmed.contains('/') || trimmed.contains('\\') {
        if is_executable_file(candidate) {
            return Some(trimmed.to_string());
        }
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(trimmed);
        if is_executable_file(&full) {
            return Some(full.to_string_lossy().into_owned());
        }
        #[cfg(windows)]
        {
            if candidate.extension().is_none() {
                for ext in [".exe", ".cmd", ".bat", ".com"] {
                    let with_ext = dir.join(format!("{trimmed}{ext}"));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
