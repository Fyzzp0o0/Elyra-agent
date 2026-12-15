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

# 本机没有 GNU sha256sum 时用 shasum 兜底(输出同为 "hash  filename" 两字段格式)
if ! command -v sha256sum >/dev/null 2>&1; then
  sha256sum() { shasum -a 256 "$1"; }
fi

# 生成 Ed25519 验签夹具(需要 OpenSSL 3+ 的 genpkey 与 pkeyutl -rawin;
# 本机 openssl 不支持时返回 1,调用方应打印 SKIP 并跳过)。
make_verify_fixtures() {
  local dir="$1"
  command -v openssl >/dev/null 2>&1 || return 1
  openssl genpkey -algorithm ED25519 -out "$dir/private.pem" 2>/dev/null || return 1
  openssl pkey -in "$dir/private.pem" -pubout -out "$dir/public.pem" 2>/dev/null || return 1
  printf 'fake release binary\n' > "$dir/binary"
  ( cd "$dir" && sha256sum binary > binary.sha256 ) || return 1
  openssl pkeyutl -sign -rawin -inkey "$dir/private.pem" \
    -in "$dir/binary.sha256" -out "$dir/binary.sha256.sig" 2>/dev/null || return 1
  return 0
}

# stub curl:按 URL 后缀服务夹具(.sha256.sig / .sha256;二进制 URL 不下载,
# 由用例自行准备本地文件)。
serve_fixture_curl() {
  FIXTURE_CHECKSUM="$1"
  FIXTURE_SIG="$2"
  curl() {
    local url="" output=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -o) output="$2"; shift 2 ;;
        --connect-timeout|--max-time|--retry) shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
      esac
    done
    case "$url" in
      *.sha256.sig) cp "$FIXTURE_SIG" "$output" ;;
      *.sha256) cp "$FIXTURE_CHECKSUM" "$output" ;;
      *) : ;;
    esac
  }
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
  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"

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

  verify_download() { return 0; }
  UPDATE_POLL_INTERVAL=0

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
  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"
  SERVER_ADDR="panel.example.com:443"
  SECRET="secret"
  DOWNLOAD_URL="https://example.com/gost"

  local rc="0"

  ask_proxy_config() { :; }
  ensure_download_url_initialized() { :; }
  get_config_params() { :; }
  check_and_install_tcpkill() { :; }

  local systemctl_calls=""
  systemctl() {
    systemctl_calls+="$*"$'\n'
    return 0
  }
  curl() { return 0; }

  ( install_agent >/dev/null ) || rc="$?"

  assert_equals "1" "$rc" "install_agent should fail when the download artifact is missing"
  [[ -f "$INSTALL_DIR/$AGENT_NAME" ]] || fail "install_agent should keep the existing agent binary when download fails"
  [[ -z "$systemctl_calls" ]] || \
    fail "install_agent must not touch the service before download+verify succeed"
)

test_update_agent_cleans_stale_download_when_download_fails() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"
  cat > "$INSTALL_DIR/$AGENT_NAME.new" <<'EOF'
#!/bin/bash
echo "stale version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME.new"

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
  [[ ! -f "$INSTALL_DIR/$AGENT_NAME.new" ]] || fail "update_agent should remove stale download artifacts before retrying"
  [[ ! -e "$INSTALL_DIR/.staging" ]] || fail "update_agent should clean up its staging directory when download fails"
)

test_install_agent_writes_json_safe_config() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  INSTALL_DIR=$(mktemp -d)
  AGENT_SYSTEMD_SERVICE_FILE="$INSTALL_DIR/Elyra-Agent.service"
  SERVER_ADDR='panel"addr'
  SECRET='sec\ret"1'
  DOWNLOAD_URL="https://example.com/gost"

  ask_proxy_config() { :; }
  ensure_download_url_initialized() { :; }
  get_config_params() { :; }
  check_and_install_tcpkill() { :; }
  verify_download() { return 0; }
  UPDATE_POLL_INTERVAL=0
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
  INSTALL_DIR="$temp_root/Elyra-Agent"
  AGENT_OPENRC_SERVICE_FILE="$temp_root/init.d/Elyra-Agent"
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
  verify_download() { return 0; }
  UPDATE_POLL_INTERVAL=0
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
  grep -Fq "command=\"$INSTALL_DIR/$AGENT_NAME\"" "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "OpenRC service should launch the installed agent binary"
  grep -Fq 'command_background="yes"' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "OpenRC service should run the agent in the background"
  if command -v openrc-run >/dev/null 2>&1; then
    "$AGENT_OPENRC_SERVICE_FILE" describe >/dev/null 2>&1
  fi
  [[ "$rc_update_calls" == *"add $AGENT_NAME default"* ]] || \
    fail "OpenRC install should enable the agent in the default runlevel"
  [[ "$rc_service_calls" == *"start"* ]] || fail "OpenRC install should start the agent"
  [[ "$rc_service_calls" == *"status"* ]] || fail "OpenRC install should verify agent status"
)

test_remove_agent_service_uses_openrc() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local temp_root
  temp_root=$(mktemp -d)
  SERVICE_MANAGER="openrc"
  AGENT_OPENRC_SERVICE_FILE="$temp_root/init.d/Elyra-Agent"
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

  [[ "$rc_service_calls" == *"stop"* ]] || fail "OpenRC uninstall should stop Elyra-Agent"
  [[ "$rc_update_calls" == *"del $AGENT_NAME default"* ]] || \
    fail "OpenRC uninstall should remove Elyra-Agent from the default runlevel"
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

test_get_architecture_known_arches() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local machine expected
  for machine in x86_64 amd64 aarch64 arm64; do
    uname() { echo "$machine"; }
    case "$machine" in
      x86_64|amd64) expected="amd64" ;;
      *) expected="arm64" ;;
    esac
    assert_equals "$expected" "$(get_architecture)" \
      "get_architecture should map $machine"
  done
)

test_get_architecture_rejects_unknown_arch() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  uname() { echo "riscv64"; }

  local rc="0" err
  err=$(get_architecture 2>&1) || rc="$?"

  assert_equals "1" "$rc" "get_architecture should reject unsupported architectures"
  [[ "$err" == *"riscv64"* ]] || \
    fail "get_architecture should name the unsupported architecture in its error"

  RESOLVED_VERSION="1.2.3"
  rc="0"
  build_download_url >/dev/null 2>&1 || rc="$?"
  assert_equals "1" "$rc" "build_download_url should propagate unknown-arch failures"
)

test_verify_download_accepts_valid_release() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  if ! make_verify_fixtures "$fixture_dir"; then
    echo "SKIP: test_verify_download_accepts_valid_release (本机 openssl 不支持 Ed25519 -rawin 夹具生成)"
    rm -rf "$fixture_dir"
    return 0
  fi

  serve_fixture_curl "$fixture_dir/binary.sha256" "$fixture_dir/binary.sha256.sig"
  RELEASE_SIGNING_PUBLIC_KEY_PEM="$(< "$fixture_dir/public.pem")"
  DOWNLOAD_URL="https://example.com/gost"
  INSTALL_DIR=$(mktemp -d)

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$fixture_dir/binary" "$binary"

  verify_download "$binary" amd64 >/dev/null || \
    fail "verify_download should accept a correctly signed release"
)

test_verify_download_rejects_tampered_binary() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  if ! make_verify_fixtures "$fixture_dir"; then
    echo "SKIP: test_verify_download_rejects_tampered_binary (本机 openssl 不支持 Ed25519 -rawin 夹具生成)"
    rm -rf "$fixture_dir"
    return 0
  fi

  serve_fixture_curl "$fixture_dir/binary.sha256" "$fixture_dir/binary.sha256.sig"
  RELEASE_SIGNING_PUBLIC_KEY_PEM="$(< "$fixture_dir/public.pem")"
  DOWNLOAD_URL="https://example.com/gost"
  INSTALL_DIR=$(mktemp -d)

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$fixture_dir/binary" "$binary"
  printf 'tampered payload\n' >> "$binary"

  local rc="0" err
  err=$(verify_download "$binary" amd64 2>&1) || rc="$?"

  assert_equals "1" "$rc" "verify_download should reject a tampered binary"
  [[ "$err" == *"SHA-256"* ]] || fail "a tampered binary should fail the SHA-256 comparison"
)

test_verify_download_rejects_tampered_signature() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  if ! make_verify_fixtures "$fixture_dir"; then
    echo "SKIP: test_verify_download_rejects_tampered_signature (本机 openssl 不支持 Ed25519 -rawin 夹具生成)"
    rm -rf "$fixture_dir"
    return 0
  fi

  serve_fixture_curl "$fixture_dir/binary.sha256" "$fixture_dir/binary.sha256.sig"
  RELEASE_SIGNING_PUBLIC_KEY_PEM="$(< "$fixture_dir/public.pem")"
  DOWNLOAD_URL="https://example.com/gost"
  INSTALL_DIR=$(mktemp -d)

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$fixture_dir/binary" "$binary"
  printf 'x' >> "$fixture_dir/binary.sha256.sig"

  local rc="0" err
  err=$(verify_download "$binary" amd64 2>&1) || rc="$?"

  assert_equals "1" "$rc" "verify_download should reject a tampered signature"
  [[ "$err" == *"签名"* ]] || fail "a tampered signature should fail signature verification"
)

test_verify_download_rejects_tampered_checksum() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  if ! make_verify_fixtures "$fixture_dir"; then
    echo "SKIP: test_verify_download_rejects_tampered_checksum (本机 openssl 不支持 Ed25519 -rawin 夹具生成)"
    rm -rf "$fixture_dir"
    return 0
  fi

  serve_fixture_curl "$fixture_dir/binary.sha256" "$fixture_dir/binary.sha256.sig"
  RELEASE_SIGNING_PUBLIC_KEY_PEM="$(< "$fixture_dir/public.pem")"
  DOWNLOAD_URL="https://example.com/gost"
  INSTALL_DIR=$(mktemp -d)

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$fixture_dir/binary" "$binary"
  sed '1s/^[0-9a-fA-F]*/0000000000000000000000000000000000000000000000000000000000000000/' \
    "$fixture_dir/binary.sha256" > "$fixture_dir/binary.sha256.new"
  mv "$fixture_dir/binary.sha256.new" "$fixture_dir/binary.sha256"

  local rc="0" err
  err=$(verify_download "$binary" amd64 2>&1) || rc="$?"

  assert_equals "1" "$rc" "verify_download should reject a tampered checksum file"
)

test_verify_download_falls_back_to_agent_binary() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  INSTALL_DIR=$(mktemp -d)
  DOWNLOAD_URL="https://example.com/gost"

  export VERIFY_LOG="$fixture_dir/verify.log"
  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "$@" >> "$VERIFY_LOG"
exit 0
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"

  # 模拟本机 openssl 不支持 -rawin(LibreSSL/OpenSSL 1.1)
  openssl() { return 1; }

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$INSTALL_DIR/$AGENT_NAME" "$binary"
  sha256sum "$binary" > "$fixture_dir/checksum.sha256"
  printf 'dummy-signature' > "$fixture_dir/checksum.sha256.sig"
  serve_fixture_curl "$fixture_dir/checksum.sha256" "$fixture_dir/checksum.sha256.sig"

  verify_download "$binary" amd64 || \
    fail "verify_download should fall back to the installed agent verifier when openssl lacks -rawin"
  grep -q -- "-verify-release-signature" "$VERIFY_LOG" || \
    fail "the fallback should invoke the agent's release signature verifier"
)

test_verify_download_rejects_when_agent_verifier_fails() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  INSTALL_DIR=$(mktemp -d)
  DOWNLOAD_URL="https://example.com/gost"

  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
exit 1
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"

  openssl() { return 1; }

  local binary="$INSTALL_DIR/Elyra-Agent.new"
  cp "$INSTALL_DIR/$AGENT_NAME" "$binary"
  sha256sum "$binary" > "$fixture_dir/checksum.sha256"
  printf 'dummy-signature' > "$fixture_dir/checksum.sha256.sig"
  serve_fixture_curl "$fixture_dir/checksum.sha256" "$fixture_dir/checksum.sha256.sig"

  local rc="0" err
  err=$(verify_download "$binary" amd64 2>&1) || rc="$?"

  assert_equals "1" "$rc" "verify_download should reject the release when the fallback verifier fails"
  [[ "$err" == *"签名"* ]] || fail "a failing fallback verifier should be reported as a signature failure"
)

test_verify_download_hints_openssl_without_verifier() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local fixture_dir
  fixture_dir=$(mktemp -d)
  INSTALL_DIR=$(mktemp -d)
  DOWNLOAD_URL="https://example.com/gost"

  # 无可用 openssl,且 INSTALL_DIR 下没有已安装的 Agent 二进制
  openssl() { return 1; }

  local binary="$INSTALL_DIR/local.new"
  printf 'x' > "$binary"
  sha256sum "$binary" > "$fixture_dir/checksum.sha256"
  printf 'dummy-signature' > "$fixture_dir/checksum.sha256.sig"
  serve_fixture_curl "$fixture_dir/checksum.sha256" "$fixture_dir/checksum.sha256.sig"

  local rc="0" err
  err=$(verify_download "$binary" amd64 2>&1) || rc="$?"

  assert_equals "1" "$rc" "verify_download should refuse when no verifier is available"
  [[ "$err" == *"openssl"* ]] || fail "the error should hint at installing openssl"
)

test_update_agent_rolls_back_on_service_failure() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  UPDATE_POLL_INTERVAL=0
  UPDATE_POLL_MAX_ROUNDS=3
  INSTALL_DIR=$(mktemp -d)
  AGENT_SYSTEMD_SERVICE_FILE="$INSTALL_DIR/Elyra-Agent.service"
  touch "$AGENT_SYSTEMD_SERVICE_FILE"

  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"

  local systemctl_calls=""

  ask_proxy_config() { PROXY_ENABLED="false"; }
  ensure_download_url_initialized() {
    RESOLVED_VERSION="v-test"
    DOWNLOAD_URL="https://example.com/gost"
  }
  check_and_install_tcpkill() { :; }
  verify_download() { return 0; }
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
  systemctl() {
    systemctl_calls+="$*"$'\n'
    if [[ "$*" == *"is-active"* ]]; then
      return 1
    fi
    return 0
  }

  local rc="0"
  update_agent >/dev/null || rc="$?"

  assert_equals "1" "$rc" "update_agent should fail when the new version never becomes active"
  grep -q 'old version' "$INSTALL_DIR/$AGENT_NAME" || \
    fail "update_agent should restore the previous binary when the new version crashes"
  [[ -f "$INSTALL_DIR/$AGENT_NAME.old" ]] || \
    fail "update_agent should keep the previous binary backup for rollback"
  [[ "$systemctl_calls" == *"stop"* ]] || \
    fail "update_agent should stop the service before switching binaries"
  [[ "$systemctl_calls" == *"start"* ]] || \
    fail "update_agent should restart the service after rolling back"
  [[ ! -e "$INSTALL_DIR/update-state.json" ]] || \
    fail "a failed update must not leave update-state.json behind"
)

test_update_agent_writes_pending_health_state() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  SERVICE_MANAGER="systemd"
  UPDATE_POLL_INTERVAL=0
  UPDATE_POLL_MAX_ROUNDS=5
  INSTALL_DIR=$(mktemp -d)
  AGENT_SYSTEMD_SERVICE_FILE="$INSTALL_DIR/Elyra-Agent.service"
  touch "$AGENT_SYSTEMD_SERVICE_FILE"

  cat > "$INSTALL_DIR/$AGENT_NAME" <<'EOF'
#!/bin/bash
echo "old version"
EOF
  chmod +x "$INSTALL_DIR/$AGENT_NAME"

  local is_active_calls="0"

  ask_proxy_config() { PROXY_ENABLED="false"; }
  ensure_download_url_initialized() {
    RESOLVED_VERSION="v-test"
    DOWNLOAD_URL="https://example.com/gost"
  }
  check_and_install_tcpkill() { :; }
  verify_download() { return 0; }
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
  systemctl() {
    if [[ "$*" == *"is-active"* ]]; then
      is_active_calls=$((is_active_calls + 1))
      [[ $is_active_calls -ge 2 ]] || return 1
    fi
    return 0
  }

  local rc="0"
  update_agent >/dev/null || rc="$?"

  assert_equals "0" "$rc" "update_agent should succeed once the new version becomes active"
  grep -q 'new version' "$INSTALL_DIR/$AGENT_NAME" || \
    fail "update_agent should switch to the new binary on success"
  [[ -f "$INSTALL_DIR/$AGENT_NAME.old" ]] || \
    fail "update_agent should keep the previous binary as .old"
  grep -Eq '^\{"schema":1,"version":"v-test","stage":"pending_health","attempts":0,"updatedAt":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"\}$' \
    "$INSTALL_DIR/update-state.json" || \
    fail "update_agent should write a pending_health update-state.json"

  local perms
  if [[ "$(uname -s)" == "Darwin" ]]; then
    perms=$(stat -f '%Lp' "$INSTALL_DIR/update-state.json")
  else
    perms=$(stat -c '%a' "$INSTALL_DIR/update-state.json")
  fi
  assert_equals "600" "$perms" "update-state.json should be readable only by its owner"
)

test_write_update_state_atomic_content_and_perms() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local dir
  dir=$(mktemp -d)

  write_update_state "$dir/update-state.json" "1.2.3" "pending_health" 0

  grep -Eq '^\{"schema":1,"version":"1.2.3","stage":"pending_health","attempts":0,"updatedAt":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"\}$' \
    "$dir/update-state.json" || \
    fail "write_update_state should produce the expected JSON schema"

  local perms
  if [[ "$(uname -s)" == "Darwin" ]]; then
    perms=$(stat -f '%Lp' "$dir/update-state.json")
  else
    perms=$(stat -c '%a' "$dir/update-state.json")
  fi
  assert_equals "600" "$perms" "update-state.json should have mode 600"

  [[ -z "$(find "$dir" -name 'update-state.json.tmp.*' -print -quit)" ]] || \
    fail "write_update_state should not leave temporary files behind"
)

test_write_agent_service_uses_journal_and_limits() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local dir
  dir=$(mktemp -d)
  SERVICE_MANAGER="systemd"
  INSTALL_DIR="/etc/Elyra-Agent"
  AGENT_SYSTEMD_SERVICE_FILE="$dir/Elyra-Agent.service"

  write_agent_service

  grep -Fqx 'StandardOutput=journal' "$AGENT_SYSTEMD_SERVICE_FILE" || \
    fail "the systemd unit should send standard output to the journal"
  grep -Fqx 'StandardError=journal' "$AGENT_SYSTEMD_SERVICE_FILE" || \
    fail "the systemd unit should send standard error to the journal"
  grep -Fqx 'RestartSec=2' "$AGENT_SYSTEMD_SERVICE_FILE" || \
    fail "the systemd unit should use RestartSec=2"
  grep -Fqx 'LimitNOFILE=1048576' "$AGENT_SYSTEMD_SERVICE_FILE" || \
    fail "the systemd unit should raise the file descriptor limit"
)

test_write_agent_service_openrc_logs_to_file() (
  set -euo pipefail
  load_script_without_main "$ROOT_DIR/install.sh"

  local dir
  dir=$(mktemp -d)
  SERVICE_MANAGER="openrc"
  INSTALL_DIR="$dir/Elyra-Agent"
  AGENT_OPENRC_SERVICE_FILE="$dir/init.d/Elyra-Agent"

  write_agent_service

  grep -Fq "output_log=\"$INSTALL_DIR/elyra-agent.log\"" "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "the OpenRC unit should log output to the install directory"
  grep -Fq "error_log=\"$INSTALL_DIR/elyra-agent.log\"" "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "the OpenRC unit should log errors to the install directory"
  grep -Fq 'command_background="yes"' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "the OpenRC unit should keep the command_background scheme"
  grep -Fq 'pidfile=' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "the OpenRC unit should keep the pidfile"
  grep -Fq '不会自动拉起' "$AGENT_OPENRC_SERVICE_FILE" || \
    fail "the OpenRC unit should document the missing respawn capability"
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
test_get_architecture_known_arches
test_get_architecture_rejects_unknown_arch
test_verify_download_accepts_valid_release
test_verify_download_rejects_tampered_binary
test_verify_download_rejects_tampered_signature
test_verify_download_rejects_tampered_checksum
test_verify_download_falls_back_to_agent_binary
test_verify_download_rejects_when_agent_verifier_fails
test_verify_download_hints_openssl_without_verifier
test_update_agent_rolls_back_on_service_failure
test_update_agent_writes_pending_health_state
test_write_update_state_atomic_content_and_perms
test_write_agent_service_uses_journal_and_limits
test_write_agent_service_openrc_logs_to_file

echo "install script tests passed"
