#!/bin/bash
set -euo pipefail
export LANG=en_US.UTF-8

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

assert_equals() {
  local expected="$1"
  local actual="$2"
  local message="$3"

  if [[ "$actual" != "$expected" ]]; then
    fail "$message (expected: $expected, actual: $actual)"
  fi
}

load_script_without_main() {
  local script_path="$1"
  local temp_file

  temp_file=$(mktemp)
  sed '/^# 执行主函数$/,$d' "$script_path" > "$temp_file"
  VERSION="v-test"
  source "$temp_file"
  rm -f "$temp_file"
}

test_install_script_respects_disabled_proxy() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  PROXY_ENABLED="false"
  PROXY_URL=""

  local actual
  actual=$(maybe_proxy_url "https://github.com/example/release")

  assert_equals \
    "https://github.com/example/release" \
    "$actual" \
    "install.sh should bypass the proxy when disabled"
)

test_install_script_asks_for_proxy_config() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  PROXY_ENABLED=""
  PROXY_URL=""

  ask_proxy_config >/dev/null < <(printf '\nmirror.example.com/\n')

  assert_equals "true" "$PROXY_ENABLED" "install.sh should enable proxy by default"
  assert_equals "mirror.example.com/" "$PROXY_URL" "install.sh should keep the entered proxy URL"

  local actual
  actual=$(maybe_proxy_url "https://github.com/example/release")

  assert_equals \
    "https://mirror.example.com/https://github.com/example/release" \
    "$actual" \
    "install.sh should normalize the entered proxy URL"
)

test_install_script_recomputes_download_url_after_prompt() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  PROXY_ENABLED=""
  PROXY_URL=""
  DOWNLOAD_URL=""

  ask_proxy_config >/dev/null < <(printf 'n\n')
  ensure_download_url_initialized

  local expected
  expected=$(build_download_url)

  assert_equals \
    "$expected" \
    "$DOWNLOAD_URL" \
    "install.sh should build the final download URL after the interactive proxy choice"
)

test_update_agent_asks_for_proxy_config() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  cat > "$INSTALL_DIR/flyx-agent" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/flyx-agent"

  local ask_called="0"

  ask_proxy_config() {
    ask_called="1"
    PROXY_ENABLED="false"
    DOWNLOAD_URL=""
  }


  check_and_install_tcpkill() { :; }

  systemctl() {
    return 0
  }

  curl() {
    local output=""

    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "-o" ]]; then
        output="$2"
        shift 2
        continue
      fi
      shift
    done

    cat > "$output" <<'EOF'
#!/bin/bash
echo "new version"
EOF
    chmod +x "$output"
  }

  update_agent >/dev/null

  assert_equals "1" "$ask_called" "update_agent should ask for proxy config before downloading"
  assert_equals "$(build_download_url)" "$DOWNLOAD_URL" "update_agent should honor the prompted proxy choice"
)

test_update_agent_skips_proxy_prompt_when_not_installed() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  INSTALL_DIR=$(mktemp -u)

  local ask_called="0"

  ask_proxy_config() {
    ask_called="1"
  }

  local rc="0"
  update_agent >/dev/null || rc="$?"

  assert_equals "1" "$rc" "update_agent should fail when the agent is not installed"
  assert_equals "0" "$ask_called" "update_agent should not prompt for proxy config when the agent is missing"
)

test_install_agent_keeps_binary_when_download_fails() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  cat > "$INSTALL_DIR/flyx-agent" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/flyx-agent"
  SERVER_ADDR="panel.example.com:443"
  SECRET="secret"
  DOWNLOAD_URL="https://example.com/gost"

  local rc="0"

  ask_proxy_config() { :; }
  ensure_download_url_initialized() { :; }
  get_config_params() { :; }
  check_and_install_tcpkill() { :; }
  systemctl() { return 0; }
  curl() { return 0; }

  ( install_agent >/dev/null ) || rc="$?"

  assert_equals "1" "$rc" "install_agent should fail when the download artifact is missing"
  [[ -f "$INSTALL_DIR/flyx-agent" ]] || fail "install_agent should keep the existing flyx-agent binary when download fails"
)

test_update_agent_cleans_stale_download_when_download_fails() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  cat > "$INSTALL_DIR/flyx-agent" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/flyx-agent"
  cat > "$INSTALL_DIR/flyx-agent.new" <<'EOF'
#!/bin/bash
echo "stale version"
EOF
  chmod +x "$INSTALL_DIR/flyx-agent.new"

  local rc="0"

  ask_proxy_config() {
    PROXY_ENABLED="false"
    DOWNLOAD_URL="https://example.com/gost"
  }
  check_and_install_tcpkill() { :; }
  systemctl() { return 0; }
  curl() { return 0; }

  update_agent >/dev/null || rc="$?"

  assert_equals "1" "$rc" "update_agent should fail when the download artifact is missing"
  [[ ! -f "$INSTALL_DIR/flyx-agent.new" ]] || fail "update_agent should remove stale download artifacts before retrying"
)

test_install_agent_writes_json_safe_config() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  AGENT_SYSTEMD_SERVICE_FILE="$INSTALL_DIR/flyx-agent.service"
  SERVER_ADDR='panel"addr'
  SECRET='sec\ret"1'
  DOWNLOAD_URL="https://example.com/gost"

  ask_proxy_config() { :; }
  ensure_download_url_initialized() { :; }
  get_config_params() { :; }
  check_and_install_tcpkill() { :; }
  systemctl() { return 0; }
  curl() {
    local output=""
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "-o" ]]; then
        output="$2"
        shift 2
        continue
      fi
      shift
    done

    cat > "$output" <<'EOF'
#!/bin/bash
echo "new version"
EOF
    chmod +x "$output"
  }

  ( install_agent >/dev/null 2>/dev/null ) || true

  local actual
  actual=$(<"$INSTALL_DIR/config.json")
  local expected=$'{\n  "addr": "panel\\"addr",\n  "secret": "sec\\\\ret\\"1"\n}'

  assert_equals "$expected" "$actual" "install_agent should JSON-escape config values"
  grep -Fqx 'Environment=GODEBUG=disablethp=1' "$AGENT_SYSTEMD_SERVICE_FILE" || \
    fail "systemd service should disable transparent huge pages for the Go heap"
)

test_install_script_bootstraps_bash_for_alpine() (
  set -euo pipefail

  local shebang
  shebang=$(head -n 1 "$ROOT_DIR/install.sh")
  assert_equals "#!/bin/sh" "$shebang" "install.sh should start with Alpine's default shell"

  grep -Fq 'apk add --no-cache bash' "$ROOT_DIR/install.sh" || \
    fail "install.sh should bootstrap Bash through apk on Alpine"
)

test_install_agent_uses_openrc() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local temp_root
  temp_root=$(mktemp -d)
  INSTALL_DIR="$temp_root/flyx-agent"
  AGENT_OPENRC_SERVICE_FILE="$temp_root/init.d/flyx-agent"
  SERVICE_MANAGER="openrc"
  SERVER_ADDR="panel.example.com:443"
  SECRET="secret"
  DOWNLOAD_URL="https://example.com/gost"

  local rc_service_calls=""
  local rc_update_calls=""

  ask_proxy_config() { :; }
  ensure_download_url_initialized() { :; }
  get_config_params() { :; }
  check_and_install_tcpkill() { :; }
  curl() {
    local output=""
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "-o" ]]; then
        output="$2"
        shift 2
        continue
      fi
      shift
    done

    cat > "$output" <<'EOF'
#!/bin/sh
echo "new version"
EOF
    chmod +x "$output"
  }
  rc-service() {
    rc_service_calls+=$'\n'"$*"
    if [[ "$2" == "status" ]]; then
      echo "status: started"
    fi
    return 0
  }
  rc-update() {
    rc_update_calls+=$'\n'"$*"
    return 0
  }

  install_agent >/dev/null

  [[ -x "$AGENT_OPENRC_SERVICE_FILE" ]] || fail "OpenRC service file should be executable"
  grep -Fq '#!/sbin/openrc-run' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "OpenRC service should use openrc-run"
  grep -Fq "command=\"$INSTALL_DIR/flyx-agent\"" "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "OpenRC service should launch the installed flyx-agent binary"
  grep -Fq 'command_background="yes"' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "OpenRC service should run flyx-agent in the background"
  if command -v openrc-run >/dev/null 2>&1; then
    "$AGENT_OPENRC_SERVICE_FILE" describe >/dev/null 2>&1
  fi
  [[ "$rc_update_calls" == *"add flyx-agent default"* ]] || \
    fail "OpenRC install should enable flyx-agent in the default runlevel"
  [[ "$rc_service_calls" == *"start"* ]] || fail "OpenRC install should start flyx-agent"
  [[ "$rc_service_calls" == *"status"* ]] || fail "OpenRC install should verify flyx-agent status"
)

test_remove_agent_service_uses_openrc() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local temp_root
  temp_root=$(mktemp -d)
  SERVICE_MANAGER="openrc"
  AGENT_OPENRC_SERVICE_FILE="$temp_root/init.d/flyx-agent"
  mkdir -p "$(dirname "$AGENT_OPENRC_SERVICE_FILE")"
  : > "$AGENT_OPENRC_SERVICE_FILE"

  local rc_service_calls=""
  local rc_update_calls=""
  rc-service() {
    rc_service_calls+=$'\n'"$*"
    return 0
  }
  rc-update() {
    rc_update_calls+=$'\n'"$*"
    return 0
  }

  stop_agent_service
  disable_agent_service
  remove_agent_service

  [[ "$rc_service_calls" == *"stop"* ]] || fail "OpenRC uninstall should stop flyx-agent"
  [[ "$rc_update_calls" == *"del flyx-agent default"* ]] || \
    fail "OpenRC uninstall should remove flyx-agent from the default runlevel"
  [[ ! -e "$AGENT_OPENRC_SERVICE_FILE" ]] || fail "OpenRC uninstall should remove its service file"
)

test_install_script_accepts_proxy_url_env_without_prompt() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  PROXY_ENABLED=""
  PROXY_URL="mirror.example.com"

  ask_proxy_config >/dev/null < <(printf '\n\n')

  assert_equals "true" "$PROXY_ENABLED" "install.sh should treat PROXY_URL as enabling the proxy"
  assert_equals "mirror.example.com" "$PROXY_URL" "install.sh should preserve PROXY_URL when provided via env"
)

test_panel_install_script_can_disable_proxy() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  PROXY_ENABLED=""
  PROXY_URL=""

  ask_proxy_config >/dev/null < <(printf 'n\n')

  assert_equals "false" "$PROXY_ENABLED" "panel_install.sh should allow disabling proxy"

  local actual
  actual=$(maybe_proxy_url "https://github.com/example/release")

  assert_equals \
    "https://github.com/example/release" \
    "$actual" \
    "panel_install.sh should bypass the proxy after disabling it"
)

test_panel_install_script_recomputes_release_urls_after_prompt() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  PROXY_ENABLED=""
  PROXY_URL=""

  ask_proxy_config >/dev/null < <(printf 'n\n')

  local actual
  actual=$(release_asset_url "v-test" "paneld-linux-amd64")

  assert_equals \
    "https://github.com/${REPO}/releases/download/v-test/paneld-linux-amd64" \
    "$actual" \
    "panel_install.sh should build the release URL after the interactive proxy choice"
)

test_update_panel_asks_for_proxy_config() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local ask_called="0"
  local calls=""

  ask_proxy_config() {
    ask_called="1"
    PROXY_ENABLED="false"
  }

  resolve_deploy_dir() {
    calls+=" resolve"
    DEPLOY_DIR=$(mktemp -d)
    mkdir -p "$DEPLOY_DIR/bin"
    touch "$DEPLOY_DIR/bin/paneld"
    printf 'JWT_SECRET=test\nFLYX_VERSION=1.0.0\nBACKEND_PORT=6365\n' > "$DEPLOY_DIR/.env"
  }

  resolve_version() {
    echo "v-test"
  }

  get_env_var() {
    if [[ "$2" == "FLYX_VERSION" ]]; then
      echo "1.0.0"
      return
    fi
    if [[ "$2" == "BACKEND_PORT" ]]; then
      echo "6365"
      return
    fi
    echo ""
  }

  systemctl() {
    calls+=" systemctl:$1"
    return 0
  }

  stage_panel_files() {
    calls+=" stage"
  }

  upsert_env_var() {
    calls+=" env"
    return 0
  }

  wait_for_backend_healthy() {
    calls+=" wait"
    return 0
  }

  update_panel >/dev/null

  assert_equals "1" "$ask_called" "update_panel should ask for proxy config before downloading"
  assert_equals \
    " resolve systemctl:stop stage env systemctl:start wait" \
    "$calls" \
    "update_panel should stop, stage, restart, and wait for health in order"
)

test_write_panel_env_sets_postgres() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local deploy_dir env_file
  deploy_dir=$(mktemp -d)
  DEPLOY_DIR="$deploy_dir"
  DATABASE_URL="postgres://flyx_panel:secret@127.0.0.1:5432/flyx_panel?sslmode=disable"

  write_panel_env "postgres" "6365" "6366" "v-test"

  env_file="$deploy_dir/.env"
  assert_equals "postgres" "$(get_env_var "$env_file" "DB_TYPE")" "DB_TYPE should be postgres"
  assert_equals \
    "postgres://flyx_panel:secret@127.0.0.1:5432/flyx_panel?sslmode=disable" \
    "$(get_env_var "$env_file" "DATABASE_URL")" \
    "DATABASE_URL should be written"
  assert_equals "v-test" "$(get_env_var "$env_file" "FLYX_VERSION")" "FLYX_VERSION should be written"
  if [[ "$(get_env_var "$env_file" "DB_PATH")" != "$deploy_dir/data/gost.db" ]]; then
    fail "DB_PATH should point into the deploy dir"
  fi
  if [[ -z "$(get_env_var "$env_file" "JWT_SECRET")" ]]; then
    fail "JWT_SECRET should be generated"
  fi
)

test_write_panel_env_sets_sqlite() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local deploy_dir env_file
  deploy_dir=$(mktemp -d)
  DEPLOY_DIR="$deploy_dir"

  write_panel_env "sqlite" "6365" "6366" "v-test"

  env_file="$deploy_dir/.env"
  assert_equals "sqlite" "$(get_env_var "$env_file" "DB_TYPE")" "DB_TYPE should be sqlite"
  assert_equals \
    "$deploy_dir/data/gost.db" \
    "$(get_env_var "$env_file" "DB_PATH")" \
    "DB_PATH should point into the deploy dir"
  if grep -q "^DATABASE_URL=" "$env_file"; then
    fail "DATABASE_URL should be removed for sqlite"
  fi
)

test_upsert_env_var_replaces_and_preserves() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local env_file
  env_file=$(mktemp)
  printf 'JWT_SECRET=keep\nOLD=1\n' > "$env_file"

  upsert_env_var "$env_file" "OLD" "2"
  upsert_env_var "$env_file" "NEW" "3"

  assert_equals "2" "$(get_env_var "$env_file" "OLD")" "existing key should be replaced"
  assert_equals "3" "$(get_env_var "$env_file" "NEW")" "new key should be appended"
  assert_equals "keep" "$(get_env_var "$env_file" "JWT_SECRET")" "unrelated keys must survive"
)

test_download_and_verify_rejects_bad_checksum() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local dir rc="0"
  dir=$(mktemp -d)
  PROXY_ENABLED="false"

  curl() {
    if [[ "${@: -1}" == *".sha256" ]]; then
      printf '0000000000000000000000000000000000000000000000000000000000000000  paneld-linux-amd64\n'
      return 0
    fi
    printf 'fake-binary' > "${@: -2:1}"
  }

  download_and_verify "v-test" "paneld-linux-amd64" "$dir/paneld" || rc="$?"

  assert_equals "1" "$rc" "download_and_verify should reject a mismatched checksum"
  if [[ -f "$dir/paneld" ]]; then
    fail "mismatched download should be removed"
  fi
)

test_download_and_verify_accepts_matching_checksum() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  local dir
  dir=$(mktemp -d)
  PROXY_ENABLED="false"

  curl() {
    if [[ "${@: -1}" == *".sha256" ]]; then
      sha256sum "$dir/paneld" | awk '{print $1"  paneld-linux-amd64"}'
      return 0
    fi
    printf 'fake-binary' > "${@: -2:1}"
  }

  download_and_verify "v-test" "paneld-linux-amd64" "$dir/paneld"

  if [[ ! -f "$dir/paneld" ]]; then
    fail "matching download should be kept"
  fi
)

test_panel_install_script_accepts_proxy_url_env_without_prompt() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  PROXY_ENABLED=""
  PROXY_URL="mirror.example.com"

  ask_proxy_config >/dev/null < <(printf '\n\n')

  assert_equals "true" "$PROXY_ENABLED" "panel_install.sh should treat PROXY_URL as enabling the proxy"
  assert_equals "mirror.example.com" "$PROXY_URL" "panel_install.sh should preserve PROXY_URL when provided via env"
)

test_panel_install_script_defaults_proxy_on_eof() {
  local rc="0"
  local output
  local temp_script

  temp_script=$(mktemp)
  sed '/^# 执行主函数$/,$d' "$ROOT_DIR/panel_install.sh" > "$temp_script"
  cat >> "$temp_script" <<'EOF'
PROXY_ENABLED=""
PROXY_URL=""
ask_proxy_config >/dev/null < /dev/null
printf '%s\n%s\n' "$PROXY_ENABLED" "$PROXY_URL"
EOF

  output=$(bash "$temp_script") || rc="$?"
  rm -f "$temp_script"

  assert_equals "0" "$rc" "panel_install.sh should not fail when proxy prompt receives EOF"
  assert_equals $'true\ngcode.hostcentral.cc' "$output" "panel_install.sh should fall back to the default proxy on EOF"
}

test_panel_install_script_uses_default_proxy() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/panel_install.sh"

  PROXY_ENABLED="true"
  PROXY_URL=""

  local actual
  actual=$(maybe_proxy_url "https://github.com/example/release")

  assert_equals \
    "https://gcode.hostcentral.cc/https://github.com/example/release" \
    "$actual" \
    "panel_install.sh should keep the default proxy when enabled"
)

test_install_script_respects_disabled_proxy
test_install_script_asks_for_proxy_config
test_install_script_recomputes_download_url_after_prompt
test_update_agent_asks_for_proxy_config
test_update_agent_skips_proxy_prompt_when_not_installed
test_install_agent_keeps_binary_when_download_fails
test_update_agent_cleans_stale_download_when_download_fails
test_install_agent_writes_json_safe_config
test_install_script_bootstraps_bash_for_alpine
test_install_agent_uses_openrc
test_remove_agent_service_uses_openrc
test_install_script_accepts_proxy_url_env_without_prompt
test_panel_install_script_can_disable_proxy
test_panel_install_script_recomputes_release_urls_after_prompt
test_update_panel_asks_for_proxy_config
test_write_panel_env_sets_postgres
test_write_panel_env_sets_sqlite
test_upsert_env_var_replaces_and_preserves
test_download_and_verify_rejects_bad_checksum
test_download_and_verify_accepts_matching_checksum
test_panel_install_script_uses_default_proxy
test_panel_install_script_accepts_proxy_url_env_without_prompt
test_panel_install_script_defaults_proxy_on_eof

echo "install script tests passed"
