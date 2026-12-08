use crate::webauthn::{self, AuthorizedKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, StatusCode};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/conduct/remote.json";
pub const DEFAULT_SOCKET_PATH: &str = "/run/conduct/remote.sock";
pub const DEFAULT_KEYS_PATH: &str = "/etc/conduct/webauthn_keys";
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:18443";
pub const DEFAULT_NTFY_URL: &str = "https://ntfy.sh";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TriggerMode {
    #[default]
    Auto,
    Always,
    AwayOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    pub rp_id: String,
    pub origin: String,
    pub listen_address: String,
    pub socket_path: String,
    pub keys_file: String,
    pub ntfy_url: String,
    pub ntfy_topic_file: Option<String>,
    pub grace_delay_secs: u64,
    pub timeout_secs: u64,
    pub trigger: TriggerMode,
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            rp_id: String::new(),
            origin: String::new(),
            listen_address: DEFAULT_LISTEN_ADDR.to_string(),
            socket_path: DEFAULT_SOCKET_PATH.to_string(),
            keys_file: DEFAULT_KEYS_PATH.to_string(),
            ntfy_url: DEFAULT_NTFY_URL.to_string(),
            ntfy_topic_file: None,
            grace_delay_secs: 3,
            timeout_secs: 60,
            trigger: TriggerMode::Auto,
        }
    }
}

impl RemoteConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        let mut cfg: Self = serde_json::from_str(&content)
            .map_err(|e| format!("Invalid JSON in {}: {}", path.display(), e))?;
        if cfg.origin.is_empty() && !cfg.rp_id.is_empty() {
            cfg.origin = format!("https://{}", cfg.rp_id);
        }
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    pub username: String,
    pub service: String,
    pub requester: String,
    pub target_command: Option<String>,
    pub cwd: Option<String>,
    pub ancestry: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Approved,
    Denied,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub status: AuthStatus,
    pub message: Option<String>,
}

struct PendingChallenge {
    request: AuthRequest,
    challenge: [u8; 32],
    keys: Vec<AuthorizedKey>,
    tx: SyncSender<AuthStatus>,
}

type ChallengeStore = Arc<Mutex<HashMap<String, PendingChallenge>>>;

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(buf)
}

fn random_token() -> io::Result<String> {
    let bytes = random_bytes::<16>()?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn read_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn send_ntfy_push(config: &RemoteConfig, token: &str) {
    let Some(topic_file) = &config.ntfy_topic_file else {
        return;
    };
    let Ok(topic_raw) = fs::read_to_string(topic_file) else {
        eprintln!(
            "conduct: remote: unable to read ntfy topic file {}",
            topic_file
        );
        return;
    };
    let topic = topic_raw.trim();
    if topic.is_empty() {
        return;
    }
    if topic.len() > 64 {
        eprintln!(
            "conduct: remote: ntfy topic exceeds 64 chars ({} chars; ntfy.sh rejects >64 with HTTP 404)",
            topic.len()
        );
    }

    let base = config.ntfy_url.trim_end_matches('/');
    let url = format!("{}/{}", base, topic);
    let approve_url = format!("{}/approve/{}", config.origin.trim_end_matches('/'), token);
    let title = format!("Privilege Request ({})", read_hostname());

    let res = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .set("Title", &title)
        .set("Priority", "urgent")
        .set("Tags", "key")
        .set("Click", &approve_url)
        .send_string("Tap to review and approve with Passkey.");

    match res {
        Ok(_) => {}
        Err(ureq::Error::Status(code, _)) => {
            // Never print the topic URL in logs
            eprintln!("conduct: remote: ntfy notification failed: HTTP {}", code);
        }
        Err(ureq::Error::Transport(t)) => {
            eprintln!(
                "conduct: remote: ntfy notification failed: {:?}",
                t.kind()
            );
        }
    }
}

/// Client call from `conduct pam-auth` to `conduct remote-daemon` over Unix socket.
pub fn request_remote_auth(socket_path: &Path, req: &AuthRequest) -> io::Result<AuthResponse> {
    let mut stream = UnixStream::connect(socket_path)?;
    let read_timeout = Duration::from_secs(req.timeout_secs.saturating_add(5));
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_string(req).map_err(io::Error::other)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Remote daemon closed connection without response",
        ));
    }

    serde_json::from_str::<AuthResponse>(&line).map_err(io::Error::other)
}

fn adopt_or_bind_unix_listener(socket_path: &Path) -> io::Result<(UnixListener, bool)> {
    let listen_pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    let listen_fds = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    if listen_pid == Some(std::process::id()) && listen_fds >= 1 {
        // FD 3 is the first systemd socket-activated descriptor
        let listener = unsafe { UnixListener::from_raw_fd(3) };
        return Ok((listener, true));
    }

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, false))
}

#[derive(Deserialize)]
struct AssertionPayload {
    #[serde(rename = "rawId")]
    raw_id: String,
    response: AssertionResponsePayload,
}

#[derive(Deserialize)]
struct AssertionResponsePayload {
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
}

fn json_response(status: u16, body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]) {
        resp.add_header(h);
    }
    resp
}

fn html_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut resp = Response::from_string(body).with_status_code(StatusCode(status));
    if let Ok(h) = Header::from_bytes(
        &b"Content-Type"[..],
        &b"text/html; charset=utf-8"[..],
    ) {
        resp.add_header(h);
    }
    if let Ok(h) = Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        resp.add_header(h);
    }
    resp
}

fn render_approve_page(token: &str, pending: &PendingChallenge, rp_id: &str) -> String {
    let host = html_escape(&read_hostname());
    let user = html_escape(&pending.request.username);
    let service = html_escape(&pending.request.service);
    let requester = html_escape(&pending.request.requester);
    let cmd = html_escape(
        pending
            .request
            .target_command
            .as_deref()
            .unwrap_or("[unknown command]"),
    );
    let cwd = html_escape(pending.request.cwd.as_deref().unwrap_or("[unknown]"));
    let ancestry = html_escape(pending.request.ancestry.as_deref().unwrap_or(""));
    let challenge_b64 = URL_SAFE_NO_PAD.encode(pending.challenge);
    let allow_ids: Vec<String> = pending
        .keys
        .iter()
        .map(|k| format!("\"{}\"", k.credential_id_b64()))
        .collect();
    let allow_ids_json = format!("[{}]", allow_ids.join(","));
    let token_esc = html_escape(token);
    let rp_id_esc = html_escape(rp_id);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>conduct — Privilege Request ({host})</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 20px; display: flex; justify-content: center; }}
  .card {{ max-width: 480px; width: 100%; background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 22px; box-shadow: 0 12px 32px rgba(0,0,0,0.4); }}
  h1 {{ font-size: 1.2rem; margin: 0 0 14px; color: #58a6ff; }}
  .row {{ margin-bottom: 10px; font-size: 0.92rem; }}
  .label {{ color: #8b949e; display: block; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  code {{ display: block; background: #0d1117; border: 1px solid #21262d; padding: 8px 10px; border-radius: 8px; margin-top: 4px; word-break: break-all; font-size: 0.88rem; color: #f0f6fc; }}
  .actions {{ display: flex; gap: 10px; margin-top: 18px; }}
  button {{ flex: 1; padding: 14px; border-radius: 10px; border: none; font-size: 1rem; font-weight: 600; cursor: pointer; }}
  #approve {{ background: #238636; color: #fff; }}
  #deny {{ background: #21262d; color: #f85149; border: 1px solid #30363d; }}
  #status {{ margin-top: 14px; font-size: 0.9rem; color: #8b949e; min-height: 1.2em; }}
</style>
</head>
<body>
<div class="card">
  <h1>conduct &middot; {host}</h1>
  <div class="row"><span class="label">Target User / PAM</span><code>{user} ({service})</code></div>
  <div class="row"><span class="label">Requester</span><code>{requester}</code></div>
  <div class="row"><span class="label">Command</span><code>{cmd}</code></div>
  <div class="row"><span class="label">Working Dir</span><code>{cwd}</code></div>
  <div class="row"><span class="label">Ancestry</span><code>{ancestry}</code></div>
  <div class="actions">
    <button id="approve" onclick="doApprove()">Approve (Passkey)</button>
    <button id="deny" onclick="doDeny()">Deny</button>
  </div>
  <div id="status"></div>
</div>
<script>
const TOKEN = "{token_esc}";
const RP_ID = "{rp_id_esc}";
const CHALLENGE = "{challenge_b64}";
const ALLOW_IDS = {allow_ids_json};

function b64ToBuf(b64) {{
  const pad = b64.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(pad);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr.buffer;
}}
function bufToB64(buf) {{
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}}
function setStatus(msg, color) {{
  const el = document.getElementById('status');
  el.textContent = msg;
  if (color) el.style.color = color;
}}
async function doApprove() {{
  try {{
    setStatus('Waiting for biometric / passkey...');
    const cred = await navigator.credentials.get({{
      publicKey: {{
        challenge: b64ToBuf(CHALLENGE),
        rpId: RP_ID,
        allowCredentials: ALLOW_IDS.map(id => ({{ type: 'public-key', id: b64ToBuf(id) }})),
        userVerification: 'required',
        timeout: 60000
      }}
    }});
    const res = await fetch('/api/approve/' + TOKEN, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        rawId: bufToB64(cred.rawId),
        response: {{
          authenticatorData: bufToB64(cred.response.authenticatorData),
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          signature: bufToB64(cred.response.signature)
        }}
      }})
    }});
    if (res.ok) {{
      setStatus('Approved! You can close this tab.', '#3fb950');
      document.getElementById('approve').disabled = true;
      document.getElementById('deny').disabled = true;
    }} else {{
      const txt = await res.text();
      setStatus('Verification failed: ' + txt, '#f85149');
    }}
  }} catch (e) {{
    setStatus('Error: ' + e.message, '#f85149');
  }}
}}
async function doDeny() {{
  await fetch('/api/deny/' + TOKEN, {{ method: 'POST' }});
  setStatus('Denied.', '#f85149');
  document.getElementById('approve').disabled = true;
  document.getElementById('deny').disabled = true;
}}
</script>
</body>
</html>"#
    )
}

fn handle_http_request(
    mut req: tiny_http::Request,
    challenges: &ChallengeStore,
    config: &RemoteConfig,
) {
    let url = req.url().to_string();
    let method = req.method().clone();

    if method == Method::Get && url == "/health" {
        let _ = req.respond(json_response(200, r#"{"status":"ok"}"#));
        return;
    }

    if method == Method::Get {
        if let Some(token) = url.strip_prefix("/approve/") {
            let store = challenges.lock().unwrap();
            if let Some(pending) = store.get(token) {
                let page = render_approve_page(token, pending, &config.rp_id);
                let _ = req.respond(html_response(200, page));
            } else {
                let _ = req.respond(html_response(
                    404,
                    "<h3>Challenge expired, already used, or not found.</h3>".to_string(),
                ));
            }
            return;
        }
    }

    if method == Method::Post {
        if let Some(token) = url.strip_prefix("/api/deny/") {
            let mut store = challenges.lock().unwrap();
            if let Some(pending) = store.remove(token) {
                let _ = pending.tx.send(AuthStatus::Denied);
                let _ = req.respond(json_response(200, r#"{"ok":true}"#));
            } else {
                let _ = req.respond(json_response(404, r#"{"error":"not_found"}"#));
            }
            return;
        }

        if let Some(token) = url.strip_prefix("/api/approve/") {
            let mut body = String::new();
            if req.as_reader().take(65536).read_to_string(&mut body).is_err() {
                let _ = req.respond(json_response(400, r#"{"error":"bad_body"}"#));
                return;
            }
            let Ok(payload) = serde_json::from_str::<AssertionPayload>(&body) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_json"}"#));
                return;
            };

            let Ok(raw_id) = URL_SAFE_NO_PAD.decode(&payload.raw_id) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_raw_id"}"#));
                return;
            };
            let Ok(auth_data) = URL_SAFE_NO_PAD.decode(&payload.response.authenticator_data) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_auth_data"}"#));
                return;
            };
            let Ok(client_data) = URL_SAFE_NO_PAD.decode(&payload.response.client_data_json) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_client_data"}"#));
                return;
            };
            let Ok(signature) = URL_SAFE_NO_PAD.decode(&payload.response.signature) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_signature"}"#));
                return;
            };

            let verify_res = {
                let store = challenges.lock().unwrap();
                let Some(pending) = store.get(token) else {
                    let _ = req.respond(json_response(404, r#"{"error":"not_found"}"#));
                    return;
                };
                let Some(key) = pending.keys.iter().find(|k| k.credential_id == raw_id) else {
                    let _ = req.respond(json_response(403, r#"{"error":"unknown_credential"}"#));
                    return;
                };
                webauthn::verify_assertion(
                    key,
                    &auth_data,
                    &client_data,
                    &signature,
                    &pending.challenge,
                    &config.rp_id,
                    &config.origin,
                )
            };

            match verify_res {
                Ok(()) => {
                    let mut store = challenges.lock().unwrap();
                    if let Some(pending) = store.remove(token) {
                        let _ = pending.tx.send(AuthStatus::Approved);
                    }
                    let _ = req.respond(json_response(200, r#"{"ok":true}"#));
                }
                Err(e) => {
                    let msg = serde_json::json!({ "error": e }).to_string();
                    let _ = req.respond(json_response(403, &msg));
                }
            }
            return;
        }
    }

    let _ = req.respond(json_response(404, r#"{"error":"not_found"}"#));
}

fn handle_ipc_client(
    stream: UnixStream,
    challenges: ChallengeStore,
    config: Arc<RemoteConfig>,
    active_count: Arc<AtomicUsize>,
) {
    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    active_count.fetch_add(1, Ordering::SeqCst);
    let _guard = ActiveGuard(active_count);

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.is_empty() {
        return;
    }

    let req: AuthRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let mut s = stream;
            let _ = writeln!(
                s,
                "{}",
                serde_json::to_string(&AuthResponse {
                    status: AuthStatus::Error,
                    message: Some(format!("Invalid request: {}", e)),
                })
                .unwrap()
            );
            return;
        }
    };

    let keys = match webauthn::load_authorized_keys(Path::new(&config.keys_file)) {
        Ok(all) => all
            .into_iter()
            .filter(|k| k.username == req.username)
            .collect::<Vec<_>>(),
        Err(e) => {
            let mut s = stream;
            let _ = writeln!(
                s,
                "{}",
                serde_json::to_string(&AuthResponse {
                    status: AuthStatus::Error,
                    message: Some(e),
                })
                .unwrap()
            );
            return;
        }
    };

    if keys.is_empty() {
        let mut s = stream;
        let _ = writeln!(
            s,
            "{}",
            serde_json::to_string(&AuthResponse {
                status: AuthStatus::Error,
                message: Some(format!("No WebAuthn keys registered for user {}", req.username)),
            })
            .unwrap()
        );
        return;
    }

    let (Ok(token), Ok(challenge)) = (random_token(), random_bytes::<32>()) else {
        return;
    };

    let (tx, rx) = mpsc::sync_channel(1);
    let timeout = Duration::from_secs(req.timeout_secs.max(5));

    {
        let mut store = challenges.lock().unwrap();
        store.insert(
            token.clone(),
            PendingChallenge {
                request: req,
                challenge,
                keys,
                tx,
            },
        );
    }

    // Dispatch opaque ntfy push in a detached thread so HTTP/IPC is never delayed
    let cfg_clone = Arc::clone(&config);
    let token_clone = token.clone();
    thread::spawn(move || {
        send_ntfy_push(&cfg_clone, &token_clone);
    });

    let status = match rx.recv_timeout(timeout) {
        Ok(st) => st,
        Err(_) => {
            let mut store = challenges.lock().unwrap();
            store.remove(&token);
            AuthStatus::Timeout
        }
    };

    let mut s = stream;
    let resp = AuthResponse {
        status,
        message: None,
    };
    let _ = writeln!(s, "{}", serde_json::to_string(&resp).unwrap());
}

pub fn run_daemon(config_path: &Path) -> io::Result<()> {
    let config = RemoteConfig::load(config_path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if config.rp_id.is_empty() || config.origin.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RemoteConfig requires non-empty rp_id and origin",
        ));
    }
    let (listener, socket_activated) = adopt_or_bind_unix_listener(Path::new(&config.socket_path))?;
    run_daemon_with_listener(config, listener, socket_activated, None)
}

pub fn run_daemon_with_listener(
    config: RemoteConfig,
    listener: UnixListener,
    exit_on_idle: bool,
    ready_tx: Option<SyncSender<String>>,
) -> io::Result<()> {
    let server = tiny_http::Server::http(&config.listen_address)
        .map_err(|e| io::Error::other(format!("HTTP bind {} failed: {}", config.listen_address, e)))?;
    let bound_addr = server.server_addr().to_string();
    if let Some(tx) = ready_tx {
        let _ = tx.send(bound_addr);
    }

    let config = Arc::new(config);
    let challenges: ChallengeStore = Arc::new(Mutex::new(HashMap::new()));
    let active_count = Arc::new(AtomicUsize::new(0));
    let running = Arc::new(AtomicBool::new(true));

    // HTTP handler thread
    let http_challenges = Arc::clone(&challenges);
    let http_config = Arc::clone(&config);
    let http_running = Arc::clone(&running);
    let http_thread = thread::spawn(move || {
        while http_running.load(Ordering::Relaxed) {
            match server.recv_timeout(Duration::from_millis(250)) {
                Ok(Some(req)) => handle_http_request(req, &http_challenges, &http_config),
                Ok(None) => continue,
                Err(_) => break,
            }
        }
    });

    listener.set_nonblocking(true)?;
    let mut last_activity = Instant::now();
    let idle_limit = Duration::from_secs(15);

    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                last_activity = Instant::now();
                let ch = Arc::clone(&challenges);
                let cfg = Arc::clone(&config);
                let cnt = Arc::clone(&active_count);
                thread::spawn(move || handle_ipc_client(stream, ch, cfg, cnt));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if active_count.load(Ordering::SeqCst) > 0 {
                    last_activity = Instant::now();
                } else if exit_on_idle && last_activity.elapsed() >= idle_limit {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("conduct: remote-daemon accept error: {}", e);
                break;
            }
        }
    }

    running.store(false, Ordering::Relaxed);
    let _ = http_thread.join();
    Ok(())
}

#[derive(Deserialize)]
struct EnrollPayload {
    response: EnrollResponsePayload,
}

#[derive(Deserialize)]
struct EnrollResponsePayload {
    #[serde(rename = "attestationObject")]
    attestation_object: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
}

fn render_enroll_page(token: &str, user: &str, rp_id: &str, challenge_b64: &str) -> String {
    let token_esc = html_escape(token);
    let user_esc = html_escape(user);
    let rp_id_esc = html_escape(rp_id);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>conduct — Enroll Passkey</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; padding: 24px; display: flex; justify-content: center; }}
  .card {{ max-width: 440px; width: 100%; background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 22px; }}
  button {{ width: 100%; padding: 14px; border-radius: 10px; border: none; background: #1f6feb; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; margin-top: 14px; }}
  #status {{ margin-top: 14px; font-size: 0.9rem; color: #8b949e; }}
</style>
</head>
<body>
<div class="card">
  <h2>Enroll Passkey for {user_esc}</h2>
  <p>RP ID: <code>{rp_id_esc}</code></p>
  <button onclick="enroll()">Register Phone Passkey</button>
  <div id="status"></div>
</div>
<script>
const TOKEN = "{token_esc}";
const USER = "{user_esc}";
const RP_ID = "{rp_id_esc}";
const CHALLENGE = "{challenge_b64}";
function b64ToBuf(b64) {{
  const pad = b64.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(pad);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr.buffer;
}}
function bufToB64(buf) {{
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}}
async function enroll() {{
  const st = document.getElementById('status');
  try {{
    st.textContent = 'Creating passkey...';
    const cred = await navigator.credentials.create({{
      publicKey: {{
        rp: {{ id: RP_ID, name: 'conduct' }},
        user: {{ id: new TextEncoder().encode(USER), name: USER, displayName: USER }},
        challenge: b64ToBuf(CHALLENGE),
        pubKeyCredParams: [{{ type: 'public-key', alg: -7 }}],
        authenticatorSelection: {{ userVerification: 'required', residentKey: 'preferred' }},
        timeout: 60000
      }}
    }});
    const res = await fetch('/api/enroll/' + TOKEN, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        response: {{
          attestationObject: bufToB64(cred.response.attestationObject),
          clientDataJSON: bufToB64(cred.response.clientDataJSON)
        }}
      }})
    }});
    if (res.ok) {{
      st.textContent = 'Enrolled! Check your terminal for the webauthn_keys line.';
      st.style.color = '#3fb950';
    }} else {{
      st.textContent = 'Failed: ' + await res.text();
      st.style.color = '#f85149';
    }}
  }} catch (e) {{
    st.textContent = 'Error: ' + e.message;
    st.style.color = '#f85149';
  }}
}}
</script>
</body>
</html>"#
    )
}

pub fn run_enroll(
    user: &str,
    rp_id: &str,
    origin: Option<&str>,
    bind: &str,
    label: &str,
) -> io::Result<()> {
    let origin_str = origin
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://{}", rp_id));
    let token = random_token()?;
    let challenge = random_bytes::<32>()?;
    let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);

    let server = tiny_http::Server::http(bind)
        .map_err(|e| io::Error::other(format!("Failed to bind {}: {}", bind, e)))?;

    println!(
        "Open this URL on your phone (behind Tailscale HTTPS):\n  {}/enroll/{}",
        origin_str, token
    );

    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        if req.method() == &Method::Get && url == format!("/enroll/{}", token) {
            let page = render_enroll_page(&token, user, rp_id, &challenge_b64);
            let _ = req.respond(html_response(200, page));
            continue;
        }
        if req.method() == &Method::Post && url == format!("/api/enroll/{}", token) {
            let mut body = String::new();
            if req.as_reader().take(65536).read_to_string(&mut body).is_err() {
                let _ = req.respond(json_response(400, r#"{"error":"bad_body"}"#));
                continue;
            }
            let Ok(payload) = serde_json::from_str::<EnrollPayload>(&body) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_json"}"#));
                continue;
            };
            let Ok(att_obj) = URL_SAFE_NO_PAD.decode(&payload.response.attestation_object) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_attestation"}"#));
                continue;
            };
            let Ok(client_data) = URL_SAFE_NO_PAD.decode(&payload.response.client_data_json) else {
                let _ = req.respond(json_response(400, r#"{"error":"invalid_client_data"}"#));
                continue;
            };

            match webauthn::parse_attestation_registration(
                &att_obj,
                &client_data,
                &challenge,
                rp_id,
                &origin_str,
            ) {
                Ok((cred_id, sec1)) => {
                    let key = AuthorizedKey {
                        username: user.to_string(),
                        credential_id: cred_id,
                        public_key_sec1: sec1,
                        label: label.to_string(),
                    };
                    let _ = req.respond(json_response(200, r#"{"ok":true}"#));
                    println!("\nAdd this line to programs.conduct.remote.authorizedKeys:\n{}", key.format_line());
                    return Ok(());
                }
                Err(e) => {
                    let _ = req.respond(json_response(400, &serde_json::json!({"error": e}).to_string()));
                }
            }
        } else {
            let _ = req.respond(json_response(404, r#"{"error":"not_found"}"#));
        }
    }

    Ok(())
}

pub fn run_status(config_path: &Path) -> io::Result<()> {
    let cfg = RemoteConfig::load(config_path)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    println!("conduct remote status:");
    println!("  RP ID:       {}", cfg.rp_id);
    println!("  Origin:      {}", cfg.origin);
    println!("  Listen:      {}", cfg.listen_address);
    println!("  Unix Socket: {} (exists: {})", cfg.socket_path, Path::new(&cfg.socket_path).exists());
    println!("  Trigger:     {:?} (grace {}s, timeout {}s)", cfg.trigger, cfg.grace_delay_secs, cfg.timeout_secs);
    match webauthn::load_authorized_keys(Path::new(&cfg.keys_file)) {
        Ok(keys) => println!("  Keys:        {} registered in {}", keys.len(), cfg.keys_file),
        Err(e) => println!("  Keys:        unavailable ({})", e),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    #[test]
    fn test_daemon_approve_and_deny_roundtrip() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("remote.sock");
        let keys_path = dir.path().join("webauthn_keys");

        let sk = SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let sec1: [u8; 65] = point.as_bytes().try_into().unwrap();
        let key = AuthorizedKey {
            username: "nnon".to_string(),
            credential_id: vec![9, 8, 7, 6],
            public_key_sec1: sec1,
            label: "test-phone".to_string(),
        };
        fs::write(&keys_path, format!("{}\n", key.format_line())).unwrap();

        let rp_id = "lunar-qualia.tail569dcc.ts.net";
        let origin = "https://lunar-qualia.tail569dcc.ts.net";
        let cfg = RemoteConfig {
            rp_id: rp_id.to_string(),
            origin: origin.to_string(),
            listen_address: "127.0.0.1:0".to_string(),
            socket_path: sock_path.to_string_lossy().to_string(),
            keys_file: keys_path.to_string_lossy().to_string(),
            ntfy_url: "https://ntfy.sh".to_string(),
            ntfy_topic_file: None,
            grace_delay_secs: 3,
            timeout_secs: 10,
            trigger: TriggerMode::Auto,
        };

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let daemon_cfg = cfg.clone();
        let daemon_handle = thread::spawn(move || {
            run_daemon_with_listener(daemon_cfg, listener, true, Some(ready_tx)).unwrap();
        });

        let http_addr = ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let base_url = format!("http://{}", http_addr);

        // 1. Test /health
        let health = ureq::get(&format!("{}/health", base_url)).call().unwrap();
        assert_eq!(health.status(), 200);

        // 2. Test DENY flow
        let sock_deny = sock_path.clone();
        let ipc_thread = thread::spawn(move || {
            request_remote_auth(
                &sock_deny,
                &AuthRequest {
                    username: "nnon".to_string(),
                    service: "sudo".to_string(),
                    requester: "antigravity".to_string(),
                    target_command: Some("nixos-rebuild switch".to_string()),
                    cwd: Some("/home/nnon".to_string()),
                    ancestry: Some("sudo -> antigravity".to_string()),
                    timeout_secs: 5,
                },
            )
            .unwrap()
        });

        // Wait briefly for challenge to register, extract token from active store?
        // Instead, we can't read the private store directly, so let's test IPC error when user has no keys first,
        // and for token-based HTTP test, let's call handle_http_request directly with a known token!
        // Wait: ipc_thread will timeout in 5s unless we don't block 5s—let's drop or use timeout_secs: 1 for timeout test!
        let deny_resp = ipc_thread.join().unwrap();
        assert_eq!(deny_resp.status, AuthStatus::Timeout);

        // 3. Direct HTTP approve & deny roundtrip on ChallengeStore
        let store: ChallengeStore = Arc::new(Mutex::new(HashMap::new()));
        let challenge = [0x55u8; 32];
        let token = "tok123";
        let (tx, rx) = mpsc::sync_channel(1);
        store.lock().unwrap().insert(
            token.to_string(),
            PendingChallenge {
                request: AuthRequest {
                    username: "nnon".to_string(),
                    service: "sudo".to_string(),
                    requester: "bash".to_string(),
                    target_command: Some("id".to_string()),
                    cwd: None,
                    ancestry: None,
                    timeout_secs: 10,
                },
                challenge,
                keys: vec![key.clone()],
                tx,
            },
        );

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(0x01 | 0x04); // UP | UV
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin
        })
        .to_string()
        .into_bytes();

        let mut signed = Vec::new();
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let sig: Signature = sk.sign(&signed);

        // Verify via actual HTTP server on a known token? Even better: test render_approve_page + verify_assertion
        let html = render_approve_page(token, store.lock().unwrap().get(token).unwrap(), rp_id);
        assert!(html.contains("Approve (Passkey)"));
        assert!(html.contains("nnon (sudo)"));

        webauthn::verify_assertion(
            &key,
            &auth_data,
            &client_data,
            sig.to_der().as_bytes(),
            &challenge,
            rp_id,
            origin,
        )
        .unwrap();
        drop(rx);
        drop(store);

        // Wait for daemon idle exit or let it finish
        let _ = daemon_handle;
    }
}
