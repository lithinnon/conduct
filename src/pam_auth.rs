use crate::proc::ElevationContext;
use crate::remote::{self, AuthRequest, AuthStatus, RemoteConfig, TriggerMode};
use crate::{watch, webauthn};
use std::ffi::{c_char, c_int, c_void, CString};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const PAM_SUCCESS: c_int = 0;

#[repr(C)]
struct PamConv {
    conv: unsafe extern "C" fn(
        num_msg: c_int,
        msg: *const *const c_void,
        resp: *mut *mut c_void,
        appdata_ptr: *mut c_void,
    ) -> c_int,
    appdata_ptr: *mut c_void,
}

unsafe extern "C" fn noop_pam_conv(
    num_msg: c_int,
    _msg: *const *const c_void,
    resp: *mut *mut c_void,
    _appdata_ptr: *mut c_void,
) -> c_int {
    if !resp.is_null() && num_msg > 0 {
        let size = (num_msg as usize).saturating_mul(std::mem::size_of::<*mut c_void>() * 2);
        let ptr = libc::calloc(1, size);
        *resp = ptr;
    }
    PAM_SUCCESS
}

#[link(name = "pam")]
extern "C" {
    fn pam_start(
        service_name: *const c_char,
        user: *const c_char,
        pam_conversation: *const PamConv,
        pamh: *mut *mut c_void,
    ) -> c_int;
    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut c_void, pam_status: c_int) -> c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthStrategy {
    pub run_local: bool,
    pub remote_delay: Option<Duration>,
}

pub fn decide_strategy(
    has_yubikey: bool,
    has_remote_keys: bool,
    session_away: bool,
    is_non_interactive: bool,
    trigger: TriggerMode,
    grace_delay_secs: u64,
) -> AuthStrategy {
    let remote_delay = if !has_remote_keys {
        None
    } else {
        match trigger {
            TriggerMode::AwayOnly => {
                if session_away {
                    Some(Duration::ZERO)
                } else {
                    None
                }
            }
            TriggerMode::Always => {
                if has_yubikey && !session_away {
                    Some(Duration::from_secs(grace_delay_secs))
                } else {
                    Some(Duration::ZERO)
                }
            }
            TriggerMode::Auto => {
                if session_away {
                    Some(Duration::ZERO)
                } else if has_yubikey {
                    Some(Duration::from_secs(grace_delay_secs))
                } else if is_non_interactive {
                    Some(Duration::ZERO)
                } else {
                    None
                }
            }
        }
    };

    AuthStrategy {
        run_local: has_yubikey,
        remote_delay,
    }
}

fn is_session_away(username: &str) -> bool {
    if std::env::var("CONDUCT_REMOTE").as_deref() == Ok("1") {
        return true;
    }
    if Path::new("/run/conduct/force-remote").exists() {
        return true;
    }

    let Ok(output) = Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut found_user_session = false;
    let mut any_unlocked_active = false;

    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 || cols[2] != username {
            continue;
        }
        found_user_session = true;
        let session_id = cols[0];
        if let Ok(show) = Command::new("loginctl")
            .args([
                "show-session",
                session_id,
                "-p",
                "LockedHint",
                "-p",
                "IdleHint",
                "-p",
                "Active",
            ])
            .output()
        {
            let info = String::from_utf8_lossy(&show.stdout);
            let locked = info.lines().any(|l| l.trim() == "LockedHint=yes");
            let idle = info.lines().any(|l| l.trim() == "IdleHint=yes");
            let active = info.lines().any(|l| l.trim() == "Active=yes");
            if active && !locked && !idle {
                any_unlocked_active = true;
            }
        }
    }

    // Away if no active unlocked non-idle graphical/local session exists for the user
    !found_user_session || !any_unlocked_active
}

fn spawn_local_u2f_child(username: &str) -> io::Result<libc::pid_t> {
    let c_service = CString::new("conduct-u2f").map_err(io::Error::other)?;
    let c_user = CString::new(username).map_err(io::Error::other)?;

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        let conv = PamConv {
            conv: noop_pam_conv,
            appdata_ptr: std::ptr::null_mut(),
        };
        let mut pamh: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { pam_start(c_service.as_ptr(), c_user.as_ptr(), &conv, &mut pamh) };
        if rc != PAM_SUCCESS || pamh.is_null() {
            unsafe { libc::_exit(1) };
        }
        let auth_rc = unsafe { pam_authenticate(pamh, 0) };
        unsafe {
            pam_end(pamh, auth_rc);
            libc::_exit(if auth_rc == PAM_SUCCESS { 0 } else { 1 });
        }
    }

    Ok(pid)
}

fn build_auth_request(username: &str, service: &str, timeout_secs: u64) -> AuthRequest {
    match ElevationContext::inspect_current_caller() {
        Ok(ctx) => {
            let req = ctx.primary_requester();
            let ancestry = if ctx.ancestry.len() > 1 {
                Some(
                    ctx.ancestry
                        .iter()
                        .map(|p| format!("{}({})", p.comm, p.pid))
                        .collect::<Vec<_>>()
                        .join(" -> "),
                )
            } else {
                None
            };
            let cwd = req
                .cwd
                .as_ref()
                .or(ctx.direct_caller.cwd.as_ref())
                .map(|p| p.display().to_string());
            AuthRequest {
                username: username.to_string(),
                service: service.to_string(),
                requester: format!("{} (PID {})", req.comm, req.pid),
                target_command: ctx.target_command,
                cwd,
                ancestry,
                timeout_secs,
            }
        }
        Err(_) => AuthRequest {
            username: username.to_string(),
            service: service.to_string(),
            requester: "unknown".to_string(),
            target_command: None,
            cwd: None,
            ancestry: None,
            timeout_secs,
        },
    }
}

enum RaceEvent {
    Local(bool),
    Remote(bool),
}

pub fn run_pam_auth(config_path: &Path) -> io::Result<()> {
    let pam_user = std::env::var("PAM_USER")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PAM_USER not set"))?;
    let pam_service = std::env::var("PAM_SERVICE").unwrap_or_else(|_| "sudo".to_string());
    let pam_tty = std::env::var("PAM_TTY").unwrap_or_default();

    let cfg = RemoteConfig::load(config_path)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;

    let has_remote_keys = Path::new(&cfg.keys_file).exists()
        && fs::read_to_string(&cfg.keys_file)
            .ok()
            .and_then(|c| webauthn::parse_authorized_keys(&c).ok())
            .map(|keys| keys.iter().any(|k| k.username == pam_user))
            .unwrap_or(false);

    let has_yubikey = !watch::find_hidraw_devices().is_empty();
    let session_away = is_session_away(&pam_user);
    let is_non_interactive = pam_tty.is_empty() || std::env::var_os("SUDO_ASKPASS").is_some();

    let strategy = decide_strategy(
        has_yubikey,
        has_remote_keys,
        session_away,
        is_non_interactive,
        cfg.trigger,
        cfg.grace_delay_secs,
    );

    if !strategy.run_local && strategy.remote_delay.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Neither local YubiKey nor remote WebAuthn applicable",
        ));
    }

    let (tx, rx) = mpsc::channel::<RaceEvent>();
    let mut local_pid: Option<libc::pid_t> = None;

    if strategy.run_local {
        let pid = spawn_local_u2f_child(&pam_user)?;
        local_pid = Some(pid);
        let local_tx = tx.clone();
        thread::spawn(move || {
            let mut status: c_int = 0;
            let res = unsafe { libc::waitpid(pid, &mut status, 0) };
            let ok = res == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
            let _ = local_tx.send(RaceEvent::Local(ok));
        });
    }

    // If there is a grace delay before pinging the phone, wait for local YubiKey first
    let mut remote_started = false;
    if let Some(delay) = strategy.remote_delay {
        if delay > Duration::ZERO && local_pid.is_some() {
            match rx.recv_timeout(delay) {
                Ok(RaceEvent::Local(true)) => return Ok(()),
                Ok(RaceEvent::Local(false)) | Err(mpsc::RecvTimeoutError::Timeout) => {
                    // Grace period expired or local failed: start remote WebAuthn push
                }
                _ => {}
            }
        }

        remote_started = true;
        let remote_tx = tx.clone();
        let socket_path = cfg.socket_path.clone();
        let req = build_auth_request(&pam_user, &pam_service, cfg.timeout_secs);
        thread::spawn(move || {
            let ok = match remote::request_remote_auth(Path::new(&socket_path), &req) {
                Ok(resp) => resp.status == AuthStatus::Approved,
                Err(_) => false,
            };
            let _ = remote_tx.send(RaceEvent::Remote(ok));
        });
    }

    let mut local_done = !strategy.run_local;
    let mut remote_done = !remote_started;

    while !(local_done && remote_done) {
        match rx.recv() {
            Ok(RaceEvent::Local(true)) => return Ok(()),
            Ok(RaceEvent::Local(false)) => local_done = true,
            Ok(RaceEvent::Remote(true)) => {
                if let Some(pid) = local_pid {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        let mut st = 0;
                        libc::waitpid(pid, &mut st, 0);
                    }
                }
                return Ok(());
            }
            Ok(RaceEvent::Remote(false)) => remote_done = true,
            Err(_) => break,
        }
    }

    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Authentication failed or timed out",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decide_strategy_matrix() {
        // 1. At desk, YubiKey plugged in, Auto -> local + 3s grace delay
        let s = decide_strategy(true, true, false, false, TriggerMode::Auto, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: true,
                remote_delay: Some(Duration::from_secs(3)),
            }
        );

        // 2. Away from desk (locked/idle), YubiKey left at home -> local + immediate remote (0s)
        let s = decide_strategy(true, true, true, false, TriggerMode::Auto, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: true,
                remote_delay: Some(Duration::ZERO),
            }
        );

        // 3. At desk, no YubiKey, interactive terminal, Auto -> fall straight through to password
        let s = decide_strategy(false, true, false, false, TriggerMode::Auto, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: false,
                remote_delay: None,
            }
        );

        // 4. Non-interactive (Antigravity sudo -A), no YubiKey, Auto -> immediate remote
        let s = decide_strategy(false, true, false, true, TriggerMode::Auto, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: false,
                remote_delay: Some(Duration::ZERO),
            }
        );

        // 5. AwayOnly when at desk -> no remote
        let s = decide_strategy(true, true, false, true, TriggerMode::AwayOnly, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: true,
                remote_delay: None,
            }
        );

        // 6. No remote keys registered -> never trigger remote
        let s = decide_strategy(false, false, true, true, TriggerMode::Always, 3);
        assert_eq!(
            s,
            AuthStrategy {
                run_local: false,
                remote_delay: None,
            }
        );
    }
}
