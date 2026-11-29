#!/usr/bin/env bash
set -euo pipefail
export LANG=en_US.UTF-8
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

load_script() {
  local tmp
  tmp=$(mktemp)
  sed '/^# 执行主函数$/,$d' "$ROOT_DIR/$1" > "$tmp"
  source "$tmp"
  rm -f "$tmp"
}

test_agent_installation_identity() (
  load_script install.sh
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT
  AGENT_ETC_ROOT="$root"
  SERVER_ADDR="panel.example.com:6365"
  resolve_agent_installation
  [[ "$INSTALL_DIR" == "$root/flyx-agent" && "$AGENT_NAME" == flyx-agent ]]
  # flux-panel / FLVX use the same directory; another panel's agent is left alone.
  mkdir -p "$root/flux_agent"
  printf '{\n  "addr": "other.example.com:6365",\n  "secret": "theirs"\n}\n' > "$root/flux_agent/config.json"
  touch "$root/flux_agent/flux_agent"
  resolve_agent_installation
  [[ "$INSTALL_DIR" == "$root/flyx-agent" && "$AGENT_NAME" == flyx-agent ]]
  SERVER_ADDR=
  resolve_agent_installation
  [[ "$INSTALL_DIR" == "$root/flyx-agent" ]]
  # A pre-3.4.0 FLYX agent of this panel keeps its path and config.
  SERVER_ADDR="panel.example.com:6365"
  printf '{"addr":"panel.example.com:6365","secret":"preserved"}\n' > "$root/flux_agent/config.json"
  resolve_agent_installation
  [[ "$INSTALL_DIR" == "$root/flux_agent" && "$AGENT_NAME" == flux_agent ]]
  [[ "$AGENT_SYSTEMD_SERVICE_FILE" == "$root/systemd/system/flux_agent.service" ]]
  [[ $(cat "$root/flux_agent/config.json") == '{"addr":"panel.example.com:6365","secret":"preserved"}' ]]
  # Once the new installation exists it is the one managed.
  mkdir -p "$root/flyx-agent"
  touch "$root/flyx-agent/config.json"
  resolve_agent_installation
  [[ "$INSTALL_DIR" == "$root/flyx-agent" ]]
  # The menu cannot compare addresses and asks before using the old path.
  rm -rf "$root/flyx-agent"
  SERVER_ADDR=
  resolve_agent_installation
  confirm_legacy_agent <<<'n' >/dev/null
  [[ "$INSTALL_DIR" == "$root/flyx-agent" ]]
  confirm_legacy_agent <<<'y' >/dev/null
  [[ "$INSTALL_DIR" == "$root/flux_agent" && "$AGENT_NAME" == flux_agent ]]
  # The original flux-panel gost service is not removed any more.
  ! declare -F cleanup_legacy_gost_installation >/dev/null
)

test_version_precedence() (
  for script in install.sh panel_install.sh; do
    load_script "$script"
    VERSION= FLYX_VERSION=new FLUX_VERSION=old
    [[ $(resolve_version) == new ]]
    unset FLYX_VERSION
    [[ $(resolve_version) == old ]]
  done
)

test_panel_service_unit_template() (
  load_script panel_install.sh
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT
  FLYX_SYSTEMD_DIR="$root"
  PANEL_SERVICE="flyx-panel"
  DEPLOY_DIR="/opt/flyx-panel"
  systemctl() { [[ "$1" == daemon-reload ]]; }
  write_systemd_unit
  unit="$root/flyx-panel.service"
  [[ -f "$unit" ]]
  grep -Fq "ExecStart=/opt/flyx-panel/bin/paneld" "$unit"
  grep -Fq "EnvironmentFile=/opt/flyx-panel/.env" "$unit"
  grep -Fq "Restart=on-failure" "$unit"
  grep -Fq "WantedBy=multi-user.target" "$unit"
)

test_panel_nginx_site() (
  load_script panel_install.sh
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT
  FLYX_NGINX_DIR="$root"
  DEPLOY_DIR="/opt/flyx-panel"
  write_nginx_site 6365 6366
  conf="$root/flyx-panel"
  [[ -f "$conf" ]]
  grep -Fq "listen 6366" "$conf"
  grep -Fq "root /opt/flyx-panel/web" "$conf"
  grep -Fq "proxy_pass http://127.0.0.1:6365/api/v1/" "$conf"
  grep -Fq "proxy_pass http://127.0.0.1:6365/system-info" "$conf"
  grep -Fq "location = /status" "$conf"
  grep -Fq "client_max_body_size 33m" "$conf"
  # Proxy directives must survive the heredoc intact (no shell expansion).
  grep -Fq 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;' "$conf"
)

test_panel_env_postgres() (
  load_script panel_install.sh
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT
  DEPLOY_DIR="$root"
  DATABASE_URL="postgres://flyx_panel:secret@127.0.0.1:5432/flyx_panel?sslmode=disable"
  write_panel_env postgres 6365 6366 v-test
  [[ $(get_env_var "$root/.env" DB_TYPE) == postgres ]]
  [[ $(get_env_var "$root/.env" DATABASE_URL) == "$DATABASE_URL" ]]
  [[ $(get_env_var "$root/.env" SERVER_ADDR) == ":6365" ]]
  [[ $(get_env_var "$root/.env" FLYX_VERSION) == v-test ]]
  [[ -n $(get_env_var "$root/.env" JWT_SECRET) ]]
  [[ $(get_env_var "$root/.env" DB_PATH) == "$root/data/gost.db" ]]
  # A second write keeps the generated secret.
  secret=$(get_env_var "$root/.env" JWT_SECRET)
  write_panel_env postgres 6365 6366 v-test2
  [[ $(get_env_var "$root/.env" JWT_SECRET) == "$secret" ]]
  [[ $(get_env_var "$root/.env" FLYX_VERSION) == v-test2 ]]
)

test_panel_https_domains_and_caddyfile() (
  load_script panel_install.sh
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT

  is_valid_https_domain panel.example.com
  is_valid_https_domain sub-1.panel.example.co.uk
  ! is_valid_https_domain ""
  ! is_valid_https_domain localhost
  ! is_valid_https_domain 1.2.3.4
  ! is_valid_https_domain https://panel.example.com
  ! is_valid_https_domain panel.example.com:443
  ! is_valid_https_domain panel.example.com/path

  FLYX_CADDYFILE="$root/Caddyfile"
  PANEL_CADDYFILE="$FLYX_CADDYFILE"
  write_caddyfile panel.example.com 6366 "" ""
  grep -Fq "panel.example.com {" "$root/Caddyfile"
  grep -Fq "reverse_proxy 127.0.0.1:6366" "$root/Caddyfile"
  ! grep -q "tls " "$root/Caddyfile"

  write_caddyfile panel.example.com 6366 "tls /etc/ssl/cert.pem /etc/ssl/key.pem" ":8443"
  grep -Fq "panel.example.com:8443 {" "$root/Caddyfile"
  grep -Fq "tls /etc/ssl/cert.pem /etc/ssl/key.pem" "$root/Caddyfile"
)

test_runtime_scripts_are_docker_free() (
  # The runtime installers must not depend on Docker or Compose at all.
  for script in panel_install.sh install.sh; do
    if grep -nE '(^|[[:space:]])(docker|docker-compose|docker compose)([[:space:]]|$)' "$ROOT_DIR/$script" >/dev/null; then
      echo "docker reference found in $script:" >&2
      grep -nE '(^|[[:space:]])(docker|docker-compose|docker compose)([[:space:]]|$)' "$ROOT_DIR/$script" >&2
      exit 1
    fi
  done
  # Release assets are bare-metal now: no compose files or Dockerfiles ship.
  [[ ! -f "$ROOT_DIR/docker-compose-v4.yml" ]]
  [[ ! -f "$ROOT_DIR/docker-compose-v6.yml" ]]
  [[ ! -f "$ROOT_DIR/go-backend/Dockerfile" ]]
  [[ ! -f "$ROOT_DIR/vite-frontend/Dockerfile" ]]
  [[ ! -d "$ROOT_DIR/go-gost/docker" ]]
)

test_release_asset_names() (
  load_script panel_install.sh
  [[ $(release_asset_url v-test paneld-linux-amd64) == "https://gcode.hostcentral.cc/https://github.com/Fyzzp0o0/FLYX/releases/download/v-test/paneld-linux-amd64" ]]
  PROXY_ENABLED=false
  [[ $(release_asset_url v-test flyx-frontend.tar.gz) == "https://github.com/Fyzzp0o0/FLYX/releases/download/v-test/flyx-frontend.tar.gz" ]]
)

test_agent_installation_identity
test_version_precedence
test_panel_service_unit_template
test_panel_nginx_site
test_panel_env_postgres
test_panel_https_domains_and_caddyfile
test_runtime_scripts_are_docker_free
test_release_asset_names
echo 'Project identity compatibility tests passed'
