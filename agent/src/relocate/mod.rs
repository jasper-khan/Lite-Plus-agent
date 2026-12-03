pub mod controller;
pub mod copy;
pub mod execpath;
pub mod identity;
pub mod layout;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::remotecontrol;
use crate::utils::go_os;

pub use controller::{Controller, Spec};
pub use identity::{parse_saved_agent_identity, validate_saved_identity_file, SavedAgentIdentity};
pub use layout::{
    detect_plan, looks_like_container, looks_like_existing_install, looks_like_prior_host_install,
    Layout, Plan,
};

pub fn relocate_if_needed() -> Result<bool, String> {
    if std::env::var("LITE_AGENT_SKIP_RELOCATE").ok().as_deref() == Some("1") {
        return Ok(false);
    }
    let ctrl = controller::default_controller();
    let args: Vec<String> = std::env::args().collect();
    let environ: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    let executable = std::env::current_exe()
        .map_err(|e| format!("resolve executable: {e}"))?;
    let executable = fs::canonicalize(&executable).unwrap_or(executable);
    let exe_str = layout::strip_windows_verbatim_prefix(&executable.to_string_lossy());

    let relocated = do_relocate_with(
        go_os(),
        &exe_str,
        &args,
        &environ,
        ctrl.as_ref(),
        |p| p.exists(),
        detect_plan,
        Duration::from_secs(15),
    )?;
    if let Err(err) = retire_leftover_legacy_with(
        go_os(),
        &exe_str,
        ctrl.as_ref(),
        |p| p.exists(),
        detect_plan,
    ) {
        eprintln!("failed to retire leftover komari-agent or lite-agent: {err}");
    }
    Ok(relocated)
}

#[allow(clippy::too_many_arguments)]
pub fn do_relocate_with<FStat, FPlan>(
    goos: &str,
    executable: &str,
    args: &[String],
    environ: &[String],
    ctrl: &dyn Controller,
    stat: FStat,
    plan_fn: FPlan,
    wait_timeout: Duration,
) -> Result<bool, String>
where
    FStat: Fn(&Path) -> bool,
    FPlan: Fn(&str, &str, &str, &str) -> Option<Plan>,
{
    if layout::is_container(&stat) {
        eprintln!("container agent detected; skip layout relocation");
        return Ok(false);
    }

    let Some(planned) = plan_fn(
        goos,
        executable,
        &layout::current_home(),
        &layout::current_program_files(),
    ) else {
        return Ok(false);
    };

    if let Some(service_name) = ctrl.detect_service(executable) {
        if service_name != planned.from.service {
            eprintln!("custom service name {service_name}; skip default layout relocation");
            return Ok(false);
        }
    } else if !ctrl.legacy_service_exists(&planned.from.service) {
        return Ok(false);
    }

    let collected = ctrl.collect(&planned.from.service).unwrap_or_default();
    identity::require_saved_identity_for_legacy_launch(
        args,
        environ,
        &collected,
        &planned.from.dir,
    )?;

    let new_binary = Path::new(&planned.to.dir)
        .join(&planned.to.binary_name)
        .to_string_lossy()
        .into_owned();

    if ctrl.running(&planned.to.service) {
        eprintln!(
            "new service {} already running; handing off from {}",
            planned.to.service, planned.from.service
        );
        fs::create_dir_all(&planned.to.dir)
            .map_err(|e| format!("create {}: {e}", planned.to.dir))?;
        let extras = sidecar_extras(args, &collected);
        copy::copy_sidecars(&planned.from.dir, &planned.to.dir, goos, &extras)?;
        if let Err(err) =
            seed_remote_control_state(Path::new(&planned.to.dir), &[&collected.args, args])
        {
            eprintln!("persist remote-control state during relocate: {err}");
        }
        let _ = ctrl.prevent_restart(&planned.from.service);
        if let Err(err) = ctrl.disable_no_stop(&planned.from.service) {
            eprintln!("disable {}: {err}", planned.from.service);
        }
        return Ok(true);
    }

    fs::create_dir_all(&planned.to.dir)
        .map_err(|e| format!("create {}: {e}", planned.to.dir))?;
    copy::copy_file(Path::new(executable), Path::new(&new_binary))
        .map_err(|e| format!("copy binary: {e}"))?;
    #[cfg(unix)]
    if goos != "windows" {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&new_binary, fs::Permissions::from_mode(0o755));
    }
    let extras = sidecar_extras(args, &collected);
    copy::copy_sidecars(&planned.from.dir, &planned.to.dir, goos, &extras)?;

    let launch_args: Vec<String> = if !collected.args.is_empty() {
        let mut v = Vec::with_capacity(1 + collected.args.len());
        v.push(
            args.first()
                .cloned()
                .unwrap_or_else(|| executable.to_string()),
        );
        v.extend(collected.args.iter().cloned());
        v
    } else {
        args.to_vec()
    };

    let env = if collected.environment.is_empty() {
        layout::process_agent_env(environ)
    } else {
        collected.environment.clone()
    };

    let rewritten_launch = layout::rewrite_launch_args(
        &launch_args,
        &planned.from.dir,
        &planned.to.dir,
        &new_binary,
        goos,
    );
    let next = Spec {
        name: planned.to.service.clone(),
        binary: new_binary.clone(),
        args: rewritten_launch[1..].to_vec(),
        work_dir: planned.to.dir.clone(),
        environment: layout::rewrite_env(&env, &planned.from.dir, &planned.to.dir, goos),
        environment_files: rewrite_env_files(
            &collected.environment_files,
            &planned.from.dir,
            &planned.to.dir,
            goos,
        ),
        plist_label: planned.to.plist_label.clone(),
    };
    if let Err(err) =
        seed_remote_control_state(Path::new(&planned.to.dir), &[&next.args, &launch_args])
    {
        eprintln!("persist remote-control state during relocate: {err}");
    }
    ctrl.install(&next)
        .map_err(|e| format!("install {}: {e}", next.name))?;
    ctrl.start(&next.name)
        .map_err(|e| format!("start {}: {e}", next.name))?;
    if !wait_running(ctrl, &next.name, wait_timeout) {
        return Err(format!("new service {} did not become running", next.name));
    }
    if let Err(err) = ctrl.prevent_restart(&planned.from.service) {
        eprintln!("disable restart on {}: {err}", planned.from.service);
    }
    ctrl.disable_no_stop(&planned.from.service)
        .map_err(|e| format!("disable {}: {e}", planned.from.service))?;
    eprintln!(
        "relocated agent from {} to {} ({}); old process will exit so leftover cleanup can remove {}",
        planned.from.dir, planned.to.dir, new_binary, planned.from.service
    );
    Ok(true)
}

pub fn retire_leftover_legacy_with<FStat, FPlan>(
    goos: &str,
    executable: &str,
    ctrl: &dyn Controller,
    stat: FStat,
    plan_fn: FPlan,
) -> Result<(), String>
where
    FStat: Fn(&Path) -> bool,
    FPlan: Fn(&str, &str, &str, &str) -> Option<Plan>,
{
    if layout::is_container(&stat) {
        return Ok(());
    }
    let home = layout::current_home();
    let pf = layout::current_program_files();
    if plan_fn(goos, executable, &home, &pf).is_some() {
        return Ok(());
    }
    if let Some(service_name) = ctrl.detect_service(executable) {
        if service_name != layout::NEW_SERVICE_NAME {
            return Ok(());
        }
    } else if !layout::on_modern_layout(goos, executable, &home, &pf) {
        return Ok(());
    }

    let mut last_err: Option<String> = None;
    for &name in layout::leftover_service_names() {
        if name == layout::NEW_SERVICE_NAME || !ctrl.legacy_service_exists(name) {
            continue;
        }
        eprintln!("retiring leftover {name} now that Lite-Plus-agent is running");
        let _ = ctrl.prevent_restart(name);
        if let Err(err) = ctrl.stop_disable_remove(name) {
            last_err = Some(err);
        }
    }
    match last_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn sidecar_extras(args: &[String], collected: &Spec) -> Vec<String> {
    let mut extras = copy::config_paths_from_args(args);
    extras.extend(collected.environment_files.iter().cloned());
    extras
}

fn rewrite_env_files(files: &[String], old_dir: &str, new_dir: &str, goos: &str) -> Vec<String> {
    files
        .iter()
        .map(|f| layout::rewrite_path(f, old_dir, new_dir, goos))
        .collect()
}

fn wait_running(ctrl: &dyn Controller, name: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if ctrl.running(name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    ctrl.running(name)
}

pub fn seed_remote_control_state(new_dir: &Path, arg_sets: &[&[String]]) -> Result<(), String> {
    let path = new_dir.join(remotecontrol::STATE_FILE_NAME);
    if path.exists() {
        return Ok(());
    }
    let mut args = Vec::new();
    for set in arg_sets {
        args.extend(set.iter().cloned());
    }
    if args_have_named_flag(&args, "enable-remote-control") {
        return Ok(());
    }
    let mut enabled = true;
    if args_have_named_flag(&args, "disable-web-ssh") {
        enabled = !args_named_bool(&args, "disable-web-ssh");
    }
    remotecontrol::write_atomic(&path, enabled)
}

fn args_have_named_flag(args: &[String], name: &str) -> bool {
    let prefix = format!("--{name}");
    args.iter()
        .any(|a| a == &prefix || a.starts_with(&format!("{prefix}=")))
}

fn args_named_bool(args: &[String], name: &str) -> bool {
    let prefix = format!("--{name}");
    for (i, arg) in args.iter().enumerate() {
        if arg == &prefix {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    return bool_flag_is_true(next);
                }
            }
            return true;
        }
        if let Some(val) = arg.strip_prefix(&format!("{prefix}=")) {
            return bool_flag_is_true(val);
        }
    }
    true
}

fn bool_flag_is_true(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}
