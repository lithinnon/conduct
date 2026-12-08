{
  description = "Context-aware, notification-driven askpass and privilege orchestrator for sudo, SSH, and Polkit";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
        in
        {
          conduct = pkgs.rustPlatform.buildRustPackage {
            pname = "conduct";
            version = "0.1.0";
            src = ./.;
            cargoLock = {
              lockFile = ./Cargo.lock;
            };
            nativeBuildInputs = with pkgs; [
              pkg-config
            ];
            buildInputs = with pkgs; [
              dbus
              linux-pam
            ];
            meta = with pkgs.lib; {
              description = "Context-aware, notification-driven askpass and privilege orchestrator";
              homepage = "https://github.com/lithinnon/conduct";
              license = licenses.gpl3Plus;
              maintainers = [ ];
              mainProgram = "conduct";
            };
          };
          default = self.packages.${system}.conduct;
        }
      );

      devShells = forAllSystems (system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = with pkgs; [
              pkg-config
            ];
            buildInputs = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              rust-analyzer
              dbus
              linux-pam
            ];
          };
        }
      );

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.programs.conduct;
        in
        {
          options.programs.conduct = {
            enable = lib.mkEnableOption "conduct askpass orchestrator";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.default;
              description = "The conduct package to install.";
            };
            enableSudoAskpass = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Whether to configure conduct as SUDO_ASKPASS.";
            };
            enableSshAskpass = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Whether to configure conduct as SSH_ASKPASS.";
            };
            enableTouchDetector = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Whether to run conduct watch daemon in user session for YubiKey touch detection.";
            };
            remote = {
              enable = lib.mkEnableOption "remote WebAuthn PAM approval over Tailscale";
              rpId = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "WebAuthn Relying Party ID (e.g. lunar-qualia.tail569dcc.ts.net or custom domain).";
              };
              origin = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "WebAuthn origin URL (defaults to https://<rpId>).";
              };
              listenAddress = lib.mkOption {
                type = lib.types.str;
                default = "127.0.0.1:18443";
                description = "Local HTTP listen address proxied by tailscale serve.";
              };
              ntfyUrl = lib.mkOption {
                type = lib.types.str;
                default = "https://ntfy.sh";
                description = "ntfy server base URL for Android Doze wakeup.";
              };
              ntfyTopicFile = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "Path to secret file containing the ntfy topic name (e.g. sops-nix secret).";
              };
              authorizedKeys = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = "Registered WebAuthn keys (<user>:<cred_id_b64>:<sec1_pubkey_b64>:<label>).";
              };
              graceDelaySecs = lib.mkOption {
                type = lib.types.int;
                default = 3;
                description = "Seconds to wait for local YubiKey touch before pushing to phone.";
              };
              timeoutSecs = lib.mkOption {
                type = lib.types.int;
                default = 60;
                description = "Timeout in seconds for remote WebAuthn approval.";
              };
              trigger = lib.mkOption {
                type = lib.types.enum [ "auto" "always" "away-only" ];
                default = "auto";
                description = "When to trigger remote WebAuthn approval.";
              };
              pamServices = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ "sudo" "polkit-1" ];
                description = "PAM services to wire with conduct pam-auth.";
              };
            };
          };

          config = lib.mkIf cfg.enable {
            environment.systemPackages = [ cfg.package ];
            environment.variables = lib.mkMerge [
              (lib.mkIf cfg.enableSudoAskpass {
                SUDO_ASKPASS = lib.mkDefault "/run/current-system/sw/bin/conduct";
              })
            ];

            programs.ssh = lib.mkIf cfg.enableSshAskpass {
              enableAskPassword = lib.mkDefault true;
              askPassword = "/run/current-system/sw/bin/conduct";
            };

            systemd.user.services.conduct-watch = lib.mkIf cfg.enableTouchDetector {
              description = "Conduct YubiKey and PAM U2F touch detection daemon";
              wantedBy = [ "graphical-session.target" ];
              partOf = [ "graphical-session.target" ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/conduct watch";
                Restart = "always";
                RestartSec = "2";
              };
            };

            environment.etc."conduct/remote.json" = lib.mkIf cfg.remote.enable {
              mode = "0644";
              text = builtins.toJSON {
                rp_id = cfg.remote.rpId;
                origin =
                  if cfg.remote.origin != null then
                    cfg.remote.origin
                  else
                    "https://${cfg.remote.rpId}";
                listen_address = cfg.remote.listenAddress;
                socket_path = "/run/conduct/remote.sock";
                keys_file = "/etc/conduct/webauthn_keys";
                ntfy_url = cfg.remote.ntfyUrl;
                ntfy_topic_file = cfg.remote.ntfyTopicFile;
                grace_delay_secs = cfg.remote.graceDelaySecs;
                timeout_secs = cfg.remote.timeoutSecs;
                trigger = cfg.remote.trigger;
              };
            };

            environment.etc."conduct/webauthn_keys" = lib.mkIf cfg.remote.enable {
              mode = "0644";
              text = lib.concatStringsSep "\n" cfg.remote.authorizedKeys + "\n";
            };

            systemd.sockets.conduct-remote = lib.mkIf cfg.remote.enable {
              description = "Conduct Remote WebAuthn Approval Socket";
              wantedBy = [ "sockets.target" ];
              socketConfig = {
                ListenStream = "/run/conduct/remote.sock";
                SocketMode = "0600";
                DirectoryMode = "0755";
              };
            };

            systemd.services.conduct-remote = lib.mkIf cfg.remote.enable {
              description = "Conduct Remote WebAuthn Approval Daemon";
              requires = [ "conduct-remote.socket" ];
              after = [ "network-online.target" ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/conduct remote-daemon";
                RuntimeDirectory = "conduct";
              };
            };

            security.pam.services = lib.mkIf cfg.remote.enable (
              {
                conduct-u2f = {
                  u2fAuth = lib.mkDefault true;
                  unixAuth = lib.mkDefault false;
                };
              }
              // lib.genAttrs cfg.remote.pamServices (_svc: {
                u2fAuth = lib.mkForce false;
                rules.auth.conduct-remote = {
                  order = 10900;
                  control = "sufficient";
                  modulePath = "${pkgs.pam}/lib/security/pam_exec.so";
                  args = [
                    "quiet"
                    "${cfg.package}/bin/conduct"
                    "pam-auth"
                  ];
                };
              })
            );
          };
        };

      homeManagerModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.programs.conduct;
        in
        {
          options.programs.conduct = {
            enable = lib.mkEnableOption "conduct askpass orchestrator";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.default;
              description = "The conduct package to install.";
            };
            enableSudoAskpass = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Whether to configure conduct as SUDO_ASKPASS.";
            };
            enableSshAskpass = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Whether to configure conduct as SSH_ASKPASS.";
            };
            enableTouchDetector = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Whether to run conduct watch daemon in user session for YubiKey touch detection.";
            };
            remote = {
              enable = lib.mkEnableOption "remote WebAuthn PAM approval over Tailscale";
              rpId = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "WebAuthn Relying Party ID (e.g. lunar-qualia.tail569dcc.ts.net or custom domain).";
              };
              origin = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "WebAuthn origin URL (defaults to https://<rpId>).";
              };
              listenAddress = lib.mkOption {
                type = lib.types.str;
                default = "127.0.0.1:18443";
                description = "Local HTTP listen address proxied by tailscale serve.";
              };
              ntfyUrl = lib.mkOption {
                type = lib.types.str;
                default = "https://ntfy.sh";
                description = "ntfy server base URL for Android Doze wakeup.";
              };
              ntfyTopicFile = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "Path to secret file containing the ntfy topic name (e.g. sops-nix secret).";
              };
              authorizedKeys = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = "Registered WebAuthn keys (<user>:<cred_id_b64>:<sec1_pubkey_b64>:<label>).";
              };
              graceDelaySecs = lib.mkOption {
                type = lib.types.int;
                default = 3;
                description = "Seconds to wait for local YubiKey touch before pushing to phone.";
              };
              timeoutSecs = lib.mkOption {
                type = lib.types.int;
                default = 60;
                description = "Timeout in seconds for remote WebAuthn approval.";
              };
              trigger = lib.mkOption {
                type = lib.types.enum [ "auto" "always" "away-only" ];
                default = "auto";
                description = "When to trigger remote WebAuthn approval.";
              };
              pamServices = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ "sudo" "polkit-1" ];
                description = "PAM services to wire with conduct pam-auth.";
              };
            };
          };

          config = lib.mkIf cfg.enable {
            home.packages = [ cfg.package ];
            home.sessionVariables = lib.mkMerge [
              (lib.mkIf cfg.enableSudoAskpass {
                SUDO_ASKPASS = lib.mkDefault "${config.home.profileDirectory}/bin/conduct";
              })
              (lib.mkIf cfg.enableSshAskpass {
                SSH_ASKPASS = lib.mkDefault "${config.home.profileDirectory}/bin/conduct";
              })
            ];

            systemd.user.services.conduct-watch = lib.mkIf cfg.enableTouchDetector {
              Unit = {
                Description = "Conduct YubiKey and PAM U2F touch detection daemon";
                PartOf = [ "graphical-session.target" ];
              };
              Install = {
                WantedBy = [ "graphical-session.target" ];
              };
              Service = {
                ExecStart = "${cfg.package}/bin/conduct watch";
                Restart = "always";
                RestartSec = "2";
              };
            };
          };
        };
    };
}
