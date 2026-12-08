# conduct

> Context-aware, notification-driven askpass and privilege orchestrator for `sudo`, `SSH`, and `Polkit`.

[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)
[![CI](https://github.com/lithinnon/conduct/actions/workflows/ci.yml/badge.svg)](https://github.com/lithinnon/conduct/actions/workflows/ci.yml)

---

## Why conduct?

Standard askpass utilities (such as `ssh-askpass`, `ksshaskpass`, or generic GUI dialogs) present a blind prompt:
```
[sudo] password for alice:
```

When autonomous AI agents (e.g. Antigravity), background services, IDE runners, or build scripts execute `sudo -A` or privilege elevation commands, you have zero context:
- **Which process** triggered the escalation?
- **What exact command and arguments** does it intend to run with root privileges?
- **From which working directory** was the command invoked?
- **What is the ancestry chain** behind the request?

Without answers, granting privilege escalation becomes a leap of faith or a security hazard.

`conduct` turns privilege escalation into a **transparent, auditable, and context-rich interaction**.

---

## Features

- **Unified Hardware Touch Detection (`conduct watch`)**:
  - Eliminates silent elevation timeouts by monitoring both **PAM U2F** (`/run/user/$UID/pam-u2f-authpending` via Linux inotify) and **USB HIDRAW CTAPHID** keepalive packets on `/dev/hidraw*`.
  - Dispatches immediate desktop cues (**"👉 Touch your YubiKey to authenticate"**) for `sudo`, SSH (`id_ed25519_sk`), GPG, Polkit, and WebAuthn.
  - Automatically dismisses the desktop notification the moment you touch your physical authenticator.
  - Runs natively as a lightweight systemd user service via NixOS & Home Manager modules.
- **Deep Process Ancestry Inspection**:
  Walks `/proc/$PPID` and ancestor processes to extract:
  - Command line (`cmdline`) of the caller and the target `sudo` execution.
  - Process name (`comm`) and executable path (`exe`).
  - Working directory (`cwd`).
  - Process ID (`pid`), parent PID (`ppid`), and user/UID metadata (`status`).
- **Desktop Notifications via D-Bus**:
  Dispatches immediate, critical notifications (`org.freedesktop.Notifications`, urgency=critical) with a full breakdown of the requesting process and target command.
  Auto-closes notifications over D-Bus the moment authentication completes or cancels, leaving zero stale notification toasts.
- **Supervisor Provenance Guard (Anti-Log-Leak)**:
  Direct askpass output is restricted to verified authentication supervisors (`sudo`, `doas`, `ssh`, `polkit`, `git`). Unsanctioned callers (such as background CI scripts, subagent pipes, or shell scripts) are prevented from capturing plaintext passwords into log files.
- **Secure Askpass Flow**:
  - Prioritizes graphical dialog prompts (`ksshaskpass`, `kdialog`, `zenity`) in headless/subagent sessions to prevent freezing on hidden TTYs.
  - Interactive terminal support with masked `/dev/tty` input via `rpassword`.
  - Guarantees memory zeroization using `zeroize` before drop.
  - Safe verification mode (`conduct test`) for testing dialogs and notifications without echoing credentials to stdout.
  - Fully compliant with `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS` conventions.
- **Declarative NixOS & Home Manager Modules**:
  Seamlessly integrates into NixOS and standalone Home Manager environments.
- **Remote WebAuthn PAM Approval (`conduct pam-auth` / `conduct remote-daemon`)**:
  - Socket-activated daemon (`/run/conduct/remote.sock`) with **0 MB RSS and 0 idle wakeups** between requests.
  - Races local YubiKey (`conduct-u2f` via `pam_u2f`) against remote Passkey/WebAuthn (`ES256` with `UP` + `UV` biometric enforcement) using a configurable grace delay (`graceDelaySecs`).
  - Dispatches opaque `ntfy` wakeup notifications (topic read from `ntfyTopicFile`, never leaked to logs or `ntfy.sh`) pointing to a Tailscale HTTPS approval page (`tailscale serve --bg 18443`).

---

## How It Works

```mermaid
flowchart TD
    A["Caller Process (e.g. Antigravity Agent, CI, Script)"] -->|"executes sudo -A <cmd>"| B["sudo"]
    B -->|"invokes SUDO_ASKPASS"| C["conduct <prompt>"]
    C -->|"1. Inspect /proc/$PPID & Ancestors"| D["Process Inspector (proc.rs)"]
    D -->|"2. Extract caller, target cmd, cwd, PID"| E["Context Report"]
    E -->|"3. D-Bus org.freedesktop.Notifications"| F["Desktop Notification (Urgency: Critical)"]
    E -->|"4. Prompt via /dev/tty or fallback"| G["Secure Password Prompt"]
    G -->|"5. Zeroize memory & print to stdout"| B
    B -->|"executes privileged action"| H["Root Execution"]
```

---

## CLI Usage

`conduct` can be invoked directly as an askpass handler, or explicitly via subcommands:

### 1. Default Askpass Mode
When invoked without subcommands (as `sudo` or `ssh` does):
```bash
conduct "[sudo] password for alice:"
```
Or exported in your environment:
```bash
export SUDO_ASKPASS="$(which conduct)"
export SSH_ASKPASS="$(which conduct)"
export SSH_ASKPASS_REQUIRE="force"

sudo -A systemctl restart something
```

### 2. Explicit Subcommands

#### `askpass`
Run the full askpass pipeline explicitly:
```bash
conduct askpass --prompt "[sudo] password for alice: "
```
Options:
- `--prompt <TEXT>`: Custom prompt text.
- `--no-notify`: Skip D-Bus desktop notification.
- `--pid <PID>`: Inspect a specific target PID instead of parent process.

#### `notify`
Send an elevation notification for a process without prompting for a password:
```bash
conduct notify --pid 12345 --summary "Privilege Elevation Requested"
```

#### `inspect`
Print the resolved process context and ancestry tree in JSON or human-readable format:
```bash
conduct inspect
conduct inspect --pid 12345 --json
```

#### `watch`
Run the unified background daemon monitoring PAM U2F inotify and USB HIDRAW authenticators:
```bash
conduct watch
conduct watch --verbose
```

#### `remote enroll` & `remote status`
Enroll an Android/phone Passkey over Tailscale HTTPS and inspect remote configuration:
```bash
conduct remote enroll --user nnon --rp-id <host>.<tailnet>.ts.net
conduct remote status
```

#### `pam-auth` & `remote-daemon`
Used by `pam_exec.so` and `systemd` socket activation (`conduct-remote.socket`) when `programs.conduct.remote.enable = true`.

---

## Installation & Flake Usage

### Run directly with Nix
```bash
nix run github:lithinnon/conduct -- --help
```

### Nix Flake Dev Shell
```bash
nix develop
```

### NixOS Module
In your `flake.nix`:
```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    conduct.url = "github:lithinnon/conduct";
  };

  outputs = { self, nixpkgs, conduct, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        conduct.nixosModules.default
        {
          programs.conduct = {
            enable = true;
            enableSudoAskpass = true;
            # Optional: Remote WebAuthn PAM approval over Tailscale HTTPS + ntfy
            remote = {
              enable = true;
              rpId = "<host>.<tailnet>.ts.net";
              ntfyTopicFile = "/run/secrets/conduct_ntfy_topic"; # <= 64 chars for ntfy.sh
              graceDelaySecs = 3;
              timeoutSecs = 60;
              trigger = "auto";
              authorizedKeys = [
                # Output from `conduct remote enroll --user <user> --rp-id <rpId>`
              ];
            };
          };
        }
      ];
    };
  };
}
```
When `remote.enable = true`, expose the local listener over Tailscale HTTPS:
```bash
tailscale serve --bg 18443
```

### Home Manager Module
```nix
{
  programs.conduct = {
    enable = true;
    enableSudoAskpass = true;
    enableSshAskpass = true;
  };
}
```

---

## Architecture & Deep Modules

- `src/proc.rs`:
  **Deep Process Inspector**: Hides parsing of `/proc/[pid]/{cmdline,comm,cwd,status}` and ancestor traversal behind a clean, simple query interface `ProcessContext::resolve(pid)`.
- `src/notify.rs`:
  **Desktop Notification Engine**: Abstracts D-Bus communication with `org.freedesktop.Notifications`, handling hints, urgency, and formatting.
- `src/askpass.rs`:
  **Askpass Orchestrator**: Coordinates process inspection, desktop notification, credential prompt, and memory zeroization.
- `src/watch.rs`:
  **Touch Detector**: Pure event-driven `inotify` + `hidraw` CTAPHID monitor for local YubiKey touch cues.
- `src/webauthn.rs`:
  **WebAuthn Cryptography**: Declarative `/etc/conduct/webauthn_keys` store, CBOR attestation registration parsing, and ES256 (`UP` + `UV`) assertion verification.
- `src/remote.rs`:
  **Remote Daemon & Enrollment**: Systemd socket-activated HTTP/Unix-socket server, embedded Passkey approval UI, and opaque `ntfy` push dispatcher.
- `src/pam_auth.rs`:
  **PAM Race Orchestrator**: `pam_exec.so` handler that races local `conduct-u2f` against remote WebAuthn with grace-delay and session-away detection.
- `src/main.rs`:
  **CLI Dispatcher**: Command-line interface with `clap`, supporting default askpass compatibility mode.

---

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) for details.
