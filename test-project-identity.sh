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
  # 隔离宿主环境:release 工作流会把 VERSION=0.0.0-dev 注入所有 job,
  # 优先级最高的 VERSION 必须先置空,才能验证 ELYRA_AGENT_VERSION 回退。
  VERSION=""
  ELYRA_AGENT_VERSION=elyra
  [[ $(resolve_version) == elyra ]]
)

test_new_install_uses_elyra_identity() (
  load_script install.sh
  [[ "$INSTALL_DIR" == "/etc/Elyra-Agent" ]] || fail "INSTALL_DIR=$INSTALL_DIR"
  [[ "$AGENT_NAME" == "Elyra-Agent" ]] || fail "AGENT_NAME=$AGENT_NAME"
  [[ "$AGENT_SYSTEMD_SERVICE_FILE" == "/etc/systemd/system/Elyra-Agent.service" ]]
)

test_repo_points_to_elyra_agent() (
  load_script install.sh
  [[ "$REPO" == "Fyzzp0o0/Elyra-agent" ]] || fail "REPO=$REPO"
)

for test_fn in   test_version_precedence   test_new_install_uses_elyra_identity   test_repo_points_to_elyra_agent; do
  if $test_fn; then
    echo "PASS: $test_fn"
  else
    echo "FAIL: $test_fn"
    exit 1
  fi
done

echo "所有 Agent 身份/安装器回归测试通过 ✅"
