#!/bin/bash
set -euo pipefail
export LANG=en_US.UTF-8

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

load_script() {
  local script_path="$1"
  local temp_file
  temp_file=$(mktemp)
  sed '/^# 执行主函数$/,$d' "$script_path" > "$temp_file"
  source "$temp_file"
  rm -f "$temp_file"
}

test_version_precedence() (
  load_script install.sh
  ELYRA_AGENT_VERSION=elyra FLYX_VERSION=new FLUX_VERSION=old
  [[ $(resolve_version) == elyra ]]
  unset ELYRA_AGENT_VERSION
  [[ $(resolve_version) == new ]]
  unset FLYX_VERSION
  [[ $(resolve_version) == old ]]
)

test_new_install_uses_elyra_identity() (
  load_script install.sh
  [[ "$INSTALL_DIR" == "/etc/elyra-agent" ]] || fail "INSTALL_DIR=$INSTALL_DIR"
  [[ "$AGENT_NAME" == "elyra-agent" ]] || fail "AGENT_NAME=$AGENT_NAME"
  [[ "$AGENT_SYSTEMD_SERVICE_FILE" == "/etc/systemd/system/elyra-agent.service" ]]
)

test_legacy_flyx_install_still_detected() (
  load_script install.sh
  SERVER_ADDR=""
  root=$(mktemp -d)
  trap 'rm -rf "$root"' EXIT
  mkdir -p "$root/flyx-agent"
  touch "$root/flyx-agent/config.json"
  touch "$root/flyx-agent/flyx-agent"
  resolve_agent_installation "$root"
  [[ "$INSTALL_DIR" == "$root/flyx-agent" ]]
  [[ "$AGENT_NAME" == "flyx-agent" ]]
)

test_repo_points_to_elyra_agent() (
  load_script install.sh
  [[ "$REPO" == "Fyzzp0o0/Elyra-agent" ]] || fail "REPO=$REPO"
)

for test_fn in   test_version_precedence   test_new_install_uses_elyra_identity   test_legacy_flyx_install_still_detected   test_repo_points_to_elyra_agent; do
  if $test_fn; then
    echo "PASS: $test_fn"
  else
    echo "FAIL: $test_fn"
    exit 1
  fi
done

echo "所有 Agent 身份/安装器回归测试通过 ✅"
