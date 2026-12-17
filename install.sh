#!/bin/sh
# shellcheck shell=bash

# Alpine 默认不带 Bash。先用系统自带的 /bin/sh 安装/切换到 Bash，
# 后续主体继续使用 Bash 语法，避免要求用户手动准备运行环境。
if [ -z "${BASH_VERSION:-}" ]; then
  if command -v bash >/dev/null 2>&1; then
    exec bash "$0" "$@"
  fi

  if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
      apk add --no-cache bash
    elif command -v sudo >/dev/null 2>&1; then
      sudo apk add --no-cache bash
    elif command -v doas >/dev/null 2>&1; then
      doas apk add --no-cache bash
    else
      echo "❌ Alpine 安装需要 root 权限，或已配置 sudo/doas。" >&2
      exit 1
    fi

    exec bash "$0" "$@"
  fi

  echo "❌ 此安装脚本需要 Bash。" >&2
  exit 1
fi

# GitHub repo used for release downloads
REPO="Fyzzp0o0/Elyra-agent"

# 固定版本号（Release 构建时自动填充，留空则获取最新版）
PINNED_VERSION=""

# 获取系统架构
get_architecture() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64)
            echo "amd64"
            ;;
        aarch64|arm64)
            echo "arm64"
            ;;
        *)
            # Release 仅提供 amd64/arm64 两种资产,未知架构必须报错退出,
            # 不能静默回退到 amd64。
            echo "❌ 不支持的架构: ${arch}（仅支持 x86_64/amd64、aarch64/arm64）" >&2
            return 1
            ;;
    esac
}

# 安装目录
INSTALL_DIR="${ELYRA_AGENT_DIR:-/etc/Elyra-Agent}"
AGENT_NAME="Elyra-Agent"
AGENT_SYSTEMD_SERVICE_FILE="/etc/systemd/system/Elyra-Agent.service"
AGENT_OPENRC_SERVICE_FILE="/etc/init.d/Elyra-Agent"

resolve_agent_installation() {
  local etc_root="${AGENT_ETC_ROOT:-/etc}"
  AGENT_NAME="Elyra-Agent"
  INSTALL_DIR="$etc_root/Elyra-Agent"
  AGENT_SYSTEMD_SERVICE_FILE="$etc_root/systemd/system/$AGENT_NAME.service"
  AGENT_OPENRC_SERVICE_FILE="$etc_root/init.d/$AGENT_NAME"
}
SERVICE_MANAGER="${SERVICE_MANAGER:-}"

# 安装/升级后服务活性轮询参数:每 UPDATE_POLL_INTERVAL 秒检查一次,
# 最多 UPDATE_POLL_MAX_ROUNDS 轮(默认约 15s;测试可注入更短的值)。
# 刚 start 后 systemd 可能短暂处于 activating,因此至少等待一轮再判断。
UPDATE_POLL_INTERVAL="${UPDATE_POLL_INTERVAL:-2}"
UPDATE_POLL_MAX_ROUNDS="${UPDATE_POLL_MAX_ROUNDS:-7}"

# 镜像加速配置（可由面板传入或交互式询问）
PROXY_ENABLED="${PROXY_ENABLED:-}"
PROXY_URL="${PROXY_URL:-}"

ensure_alpine_runtime_dependencies() {
  [[ -f /etc/alpine-release ]] || return 0

  local missing_packages=()
  local privileged_command=""

  command -v curl >/dev/null 2>&1 || missing_packages+=(curl)
  # Ed25519 验签需要 openssl CLI(OpenSSL 3+ 的 pkeyutl -rawin)
  command -v openssl >/dev/null 2>&1 || missing_packages+=(openssl)
  [[ -f /etc/ssl/certs/ca-certificates.crt ]] || missing_packages+=(ca-certificates)

  if [[ ${#missing_packages[@]} -eq 0 ]]; then
    return 0
  fi

  if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
      privileged_command="sudo"
    elif command -v doas >/dev/null 2>&1; then
      privileged_command="doas"
    else
      echo "❌ Alpine 安装需要 root 权限，或已配置 sudo/doas 来安装依赖: ${missing_packages[*]}。" >&2
      return 1
    fi
  fi

  echo "📦 Alpine 缺少运行依赖，正在安装: ${missing_packages[*]}"
  if [[ -n "$privileged_command" ]]; then
    "$privileged_command" apk add --no-cache "${missing_packages[@]}"
  else
    apk add --no-cache "${missing_packages[@]}"
  fi
}

# 镜像加速
maybe_proxy_url() {
  local url="$1"

  if [[ "$PROXY_ENABLED" == "false" ]]; then
    echo "$url"
    return
  fi

  local proxy="${PROXY_URL:-gcode.hostcentral.cc}"

  if [[ "$proxy" == https://* || "$proxy" == http://* ]]; then
    proxy="${proxy%/}"
  else
    proxy="https://${proxy%/}"
  fi

  echo "${proxy}/${url}"
}

ask_proxy_config() {
  if [[ -n "$PROXY_ENABLED" ]]; then
    return
  fi

  if [[ -n "$PROXY_URL" ]]; then
    PROXY_ENABLED="true"
    return
  fi

  echo ""
  echo "==============================================="
  echo "           GitHub 加速配置"
  echo "==============================================="
  if ! read -r -p "是否开启 GitHub 加速? (Y/n): " proxy_choice; then
    proxy_choice=""
  fi
  case "$proxy_choice" in
    n|N)
      PROXY_ENABLED="false"
      echo "已关闭加速，将直连 GitHub"
      ;;
    *)
      PROXY_ENABLED="true"
      if ! read -r -p "加速地址 (默认 gcode.hostcentral.cc): " input_url; then
        input_url=""
      fi
      PROXY_URL="${input_url:-gcode.hostcentral.cc}"
      echo "已开启加速: $PROXY_URL"
      ;;
  esac
  echo "==============================================="
}

resolve_latest_release_tag() {
  local effective_url tag api_tag latest_url api_url

  latest_url="https://github.com/${REPO}/releases/latest"
  api_url="https://api.github.com/repos/${REPO}/releases/latest"

  effective_url=$(curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
    -o /dev/null -w '%{url_effective}' -L "$(maybe_proxy_url "$latest_url")" 2>/dev/null || true)
  tag="${effective_url##*/}"
  if [[ -n "$tag" && "$tag" != "latest" ]]; then
    echo "$tag"
    return 0
  fi

  api_tag=$(curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
    "$(maybe_proxy_url "$api_url")" 2>/dev/null | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)
  if [[ -n "$api_tag" ]]; then
    echo "$api_tag"
    return 0
  fi

  return 1
}

resolve_version() {
  if [[ -n "${VERSION:-}" ]]; then
    echo "$VERSION"
    return 0
  fi
  if [[ -n "${ELYRA_AGENT_VERSION:-}" ]]; then
    echo "$ELYRA_AGENT_VERSION"
    return 0
  fi
  if [[ -n "${PINNED_VERSION:-}" ]]; then
    echo "$PINNED_VERSION"
    return 0
  fi

  if resolve_latest_release_tag; then
    return 0
  fi

  echo "❌ 无法获取最新版本号。你可以手动指定版本，例如：VERSION=<版本号> ./install.sh" >&2
  return 1
}

# 构建下载地址
build_download_url() {
    local arch
    arch=$(get_architecture) || return 1
    local tag="$RESOLVED_VERSION"
    # 面板下发的是显示版本(X.Y.Z),release tag 为 agent-vX.Y.Z。
    if [[ "$tag" != agent-v* ]]; then
      tag="agent-v$tag"
    fi
    echo "https://github.com/${REPO}/releases/download/${tag}/gost-${arch}"
}

ensure_download_url_initialized() {
  ensure_alpine_runtime_dependencies || return 1

  if [[ -n "${DOWNLOAD_URL:-}" ]]; then
    return 0
  fi

  RESOLVED_VERSION=$(resolve_version) || return 1
  local built_url
  built_url=$(build_download_url) || return 1
  DOWNLOAD_URL=$(maybe_proxy_url "$built_url")
}



# 显示菜单
show_menu() {
  echo "==============================================="
  echo "              管理脚本"
  echo "==============================================="
  echo "请选择操作："
  echo "1. 安装"
  echo "2. 更新"  
  echo "3. 卸载"
  echo "4. 退出"
  echo "==============================================="
}

# 删除脚本自身
delete_self() {
  echo ""
  echo "🗑️ 操作已完成，正在清理脚本文件..."
  SCRIPT_PATH="$(readlink -f "$0" 2>/dev/null || realpath "$0" 2>/dev/null || echo "$0")"
  sleep 1
  rm -f "$SCRIPT_PATH" && echo "✅ 脚本文件已删除" || echo "❌ 删除脚本文件失败"
}

# 检查并安装 tcpkill
check_and_install_tcpkill() {
  # 检查 tcpkill 是否已安装
  if command -v tcpkill &> /dev/null; then
    return 0
  fi
  
  # 检测操作系统类型
  OS_TYPE=$(uname -s)
  
  # 检查是否需要 sudo
  if [[ $EUID -ne 0 ]]; then
    SUDO_CMD="sudo"
  else
    SUDO_CMD=""
  fi
  
  if [[ "$OS_TYPE" == "Darwin" ]]; then
    if command -v brew &> /dev/null; then
      brew install dsniff &> /dev/null
    fi
    return 0
  fi
  
  # 检测 Linux 发行版并安装对应的包
  if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO=$ID
  elif [ -f /etc/redhat-release ]; then
    DISTRO="rhel"
  elif [ -f /etc/debian_version ]; then
    DISTRO="debian"
  else
    return 0
  fi
  
  case $DISTRO in
    ubuntu|debian)
      $SUDO_CMD apt update &> /dev/null
      $SUDO_CMD apt install -y dsniff &> /dev/null
      ;;
    centos|rhel|fedora)
      if command -v dnf &> /dev/null; then
        $SUDO_CMD dnf install -y dsniff &> /dev/null
      elif command -v yum &> /dev/null; then
        $SUDO_CMD yum install -y dsniff &> /dev/null
      fi
      ;;
    alpine)
      $SUDO_CMD apk add --no-cache dsniff &> /dev/null
      ;;
    arch|manjaro)
      $SUDO_CMD pacman -S --noconfirm dsniff &> /dev/null
      ;;
    opensuse*|sles)
      $SUDO_CMD zypper install -y dsniff &> /dev/null
      ;;
    gentoo)
      $SUDO_CMD emerge --ask=n net-analyzer/dsniff &> /dev/null
      ;;
    void)
      $SUDO_CMD xbps-install -Sy dsniff &> /dev/null
      ;;
  esac
  
  return 0
}

json_escape() {
  local value="$1"
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  value=${value//$'\n'/\\n}
  value=${value//$'\r'/\\r}
  value=${value//$'\t'/\\t}
  printf '%s' "$value"
}

write_agent_config() {
  local path="$1"
  # 原子写:先写同目录临时文件再 rename,避免崩溃截断含 secret 的配置。
  local tmp_path="$path.tmp.$$"
  if [[ -n "${BOOTSTRAP_TOKEN:-}" ]]; then
    # 一次性引导 Token:Agent 首连面板注册后换取长期 Secret。
    printf '{\n  "addr": "%s",\n  "bootstrap": "%s"\n}\n' \
      "$(json_escape "$SERVER_ADDR")" \
      "$(json_escape "$BOOTSTRAP_TOKEN")" > "$tmp_path"
  else
    printf '{\n  "addr": "%s",\n  "secret": "%s"\n}\n' \
      "$(json_escape "$SERVER_ADDR")" \
      "$(json_escape "$SECRET")" > "$tmp_path"
  fi
  chmod 600 "$tmp_path"
  mv "$tmp_path" "$path"
}

ensure_service_manager() {
  if [[ -n "$SERVICE_MANAGER" ]]; then
    case "$SERVICE_MANAGER" in
      systemd|openrc)
        return 0
        ;;
      *)
        echo "❌ 不支持的服务管理器: $SERVICE_MANAGER" >&2
        return 1
        ;;
    esac
  fi

  # Alpine uses OpenRC even if a systemctl compatibility command happens to be installed.
  if [[ -f /etc/alpine-release ]]; then
    if command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
      SERVICE_MANAGER="openrc"
      return 0
    fi
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    SERVICE_MANAGER="systemd"
    return 0
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    SERVICE_MANAGER="openrc"
    return 0
  fi

  echo "❌ 未检测到受支持的服务管理器（systemd 或 OpenRC）。" >&2
  return 1
}

agent_service_exists() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      [[ -f "$AGENT_SYSTEMD_SERVICE_FILE" ]] || \
        systemctl list-units --full -all 2>/dev/null | grep -Fq "$AGENT_NAME.service"
      ;;
    openrc)
      [[ -f "$AGENT_OPENRC_SERVICE_FILE" ]]
      ;;
  esac
}

stop_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl stop "$AGENT_NAME" 2>/dev/null || true
      ;;
    openrc)
      rc-service "$AGENT_NAME" stop 2>/dev/null || true
      ;;
  esac
}

disable_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl disable "$AGENT_NAME" 2>/dev/null || true
      ;;
    openrc)
      rc-update del "$AGENT_NAME" default 2>/dev/null || true
      ;;
  esac
}

write_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      mkdir -p "$(dirname "$AGENT_SYSTEMD_SERVICE_FILE")"
      cat > "$AGENT_SYSTEMD_SERVICE_FILE" <<EOF
[Unit]
Description=Elyra-Agent Proxy Service
After=network.target

[Service]
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/$AGENT_NAME
Environment=GODEBUG=disablethp=1
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
      ;;
    openrc)
      mkdir -p "$(dirname "$AGENT_OPENRC_SERVICE_FILE")"
      cat > "$AGENT_OPENRC_SERVICE_FILE" <<EOF
#!/sbin/openrc-run

name="$AGENT_NAME"
description="Elyra-agent Proxy Service"
command="$INSTALL_DIR/$AGENT_NAME"
directory="$INSTALL_DIR"
command_background="yes"
pidfile="/run/\${RC_SVCNAME}.pid"
# 注意:本单元采用 command_background 方案,不含 supervise-daemon,
# 进程崩溃后 OpenRC 不会自动拉起(与 systemd 的 Restart=on-failure 不对称)。
output_log="$INSTALL_DIR/elyra-agent.log"
error_log="$INSTALL_DIR/elyra-agent.log"

depend() {
  need net
}
EOF
      chmod +x "$AGENT_OPENRC_SERVICE_FILE"
      ;;
  esac
}

enable_and_start_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl daemon-reload
      systemctl enable "$AGENT_NAME"
      systemctl start "$AGENT_NAME"
      ;;
    openrc)
      rc-update add "$AGENT_NAME" default
      rc-service "$AGENT_NAME" start
      ;;
  esac
}

start_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl start "$AGENT_NAME"
      ;;
    openrc)
      rc-service "$AGENT_NAME" start
      ;;
  esac
}

agent_service_is_active() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl is-active --quiet "$AGENT_NAME"
      ;;
    openrc)
      rc-service "$AGENT_NAME" status >/dev/null 2>&1
      ;;
  esac
}

agent_service_status() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl is-active "$AGENT_NAME" 2>/dev/null || true
      ;;
    openrc)
      rc-service "$AGENT_NAME" status 2>/dev/null || true
      ;;
  esac
}

remove_agent_service() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      rm -f "$AGENT_SYSTEMD_SERVICE_FILE"
      systemctl daemon-reload 2>/dev/null || true
      ;;
    openrc)
      rm -f "$AGENT_OPENRC_SERVICE_FILE"
      ;;
  esac
}

agent_service_status_hint() {
  ensure_service_manager || return 1

  case "$SERVICE_MANAGER" in
    systemd)
      echo "systemctl status $AGENT_NAME --no-pager"
      ;;
    openrc)
      echo "rc-service $AGENT_NAME status"
      ;;
  esac
}



# 获取用户输入的配置参数
get_config_params() {
  # 有 -t(一次性引导 Token)时不再需要 -s 长期密钥。
  if [[ -z "$SERVER_ADDR" || ( -z "$SECRET" && -z "${BOOTSTRAP_TOKEN:-}" ) ]]; then
    echo "请输入配置参数："

    if [[ -z "$SERVER_ADDR" ]]; then
      read -p "服务器地址: " SERVER_ADDR
    fi

    if [[ -z "$SECRET" && -z "${BOOTSTRAP_TOKEN:-}" ]]; then
      read -p "密钥: " SECRET
    fi

    if [[ -z "$SERVER_ADDR" || ( -z "$SECRET" && -z "${BOOTSTRAP_TOKEN:-}" ) ]]; then
      echo "❌ 参数不完整，操作取消。"
      exit 1
    fi
  fi
}

# 解析命令行参数
while getopts "a:s:t:" opt; do
  case $opt in
    a) SERVER_ADDR="$OPTARG" ;;
    s) SECRET="$OPTARG" ;;
    t) BOOTSTRAP_TOKEN="$OPTARG" ;;
    *) echo "❌ 无效参数"; exit 1 ;;
  esac
done

# 发布验签公钥(Ed25519)。与 go-gost/x/socket/release_signature.go 内嵌的
# 验签公钥是同一把,CI 用对应私钥对 .sha256 资产原文签名。
RELEASE_SIGNING_PUBLIC_KEY_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAStTB41TikB91UEQ39HPIVjp7eDddpSiTsLqCYaSt8V4=
-----END PUBLIC KEY-----'

# 探测本机 openssl 是否支持 pkeyutl -verify -rawin(需要 OpenSSL 3+)。
# LibreSSL 与 OpenSSL 1.1 不支持 -rawin,此时由 verify_download 回退到
# 已安装 Agent 二进制内置的验签能力(-verify-release-signature)。
openssl_supports_rawin_verify() {
  command -v openssl >/dev/null 2>&1 || return 1

  local version probe_err major
  version=$(openssl version 2>/dev/null || true)
  version=${version#OpenSSL }
  major="${version%%.*}"
  [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 3 )) || return 1

  probe_err=$(echo test | openssl pkeyutl -verify -pubin -rawin 2>&1 || true)
  [[ "$probe_err" != *"nknown option"* && "$probe_err" != *"nvalid option"* ]] || return 1
  return 0
}

# 校验下载的二进制:下载 ${DOWNLOAD_URL}.sha256 与 .sha256.sig,
# 验签 .sha256 原文,再比对本地 sha256sum。任何一步失败都拒绝安装/更新
# 并清理临时文件(调用方应保留旧版本)。
verify_download() {
  local local_binary="$1"
  local arch="$2"
  local work_dir tmp_checksum tmp_signature tmp_pubkey
  local checksum_line expected_hash actual_hash

  work_dir=$(mktemp -d)
  tmp_checksum="$work_dir/release.sha256"
  tmp_signature="$work_dir/release.sha256.sig"

  echo "🔐 校验下载文件完整性（${arch}）..."

  if ! curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
       "${DOWNLOAD_URL}.sha256" -o "$tmp_checksum"; then
    echo "❌ 校验和文件下载失败: ${DOWNLOAD_URL}.sha256" >&2
    rm -rf "$work_dir"
    return 1
  fi
  if ! curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
       "${DOWNLOAD_URL}.sha256.sig" -o "$tmp_signature"; then
    echo "❌ 签名文件下载失败: ${DOWNLOAD_URL}.sha256.sig" >&2
    rm -rf "$work_dir"
    return 1
  fi
  if [[ ! -s "$tmp_checksum" || ! -s "$tmp_signature" ]]; then
    echo "❌ 校验和或签名文件为空。" >&2
    rm -rf "$work_dir"
    return 1
  fi

  # 验签 .sha256 文件原文
  if openssl_supports_rawin_verify; then
    tmp_pubkey="$work_dir/release-pub.pem"
    printf '%s\n' "$RELEASE_SIGNING_PUBLIC_KEY_PEM" > "$tmp_pubkey"
    if ! openssl pkeyutl -verify -pubin -inkey "$tmp_pubkey" -rawin \
         -in "$tmp_checksum" -sigfile "$tmp_signature" >/dev/null 2>&1; then
      echo "❌ 发布签名验证失败，已拒绝安装/更新。" >&2
      rm -rf "$work_dir"
      return 1
    fi
  elif [[ -x "$INSTALL_DIR/$AGENT_NAME" ]]; then
    # openssl 不可用或不支持 -rawin:回退到已安装 Agent 的内置验签
    if ! "$INSTALL_DIR/$AGENT_NAME" -verify-release-signature \
         "$tmp_checksum" "$tmp_signature" >/dev/null 2>&1; then
      echo "❌ 发布签名验证失败，已拒绝安装/更新。" >&2
      rm -rf "$work_dir"
      return 1
    fi
  else
    echo "❌ 系统缺少可用的 openssl（需要 OpenSSL 3+ 的 pkeyutl -rawin 支持），且未找到已安装的 Agent 用于验签。请安装 openssl 后重试。" >&2
    rm -rf "$work_dir"
    return 1
  fi

  # 比对本地 SHA-256:checksum 文件格式为 "hash  filename",取第一字段,
  # 大小写不敏感比较。
  if ! command -v sha256sum >/dev/null 2>&1; then
    echo "❌ 缺少 sha256sum 工具，无法校验下载文件。" >&2
    rm -rf "$work_dir"
    return 1
  fi
  checksum_line=$(head -n 1 "$tmp_checksum")
  expected_hash="${checksum_line%% *}"
  actual_hash=$(sha256sum "$local_binary")
  actual_hash="${actual_hash%% *}"
  # 十六进制哈希做大小写不敏感比较(用 tr 而不是 ${var,,},兼容 bash 3)
  expected_hash=$(printf '%s' "$expected_hash" | tr 'A-F' 'a-f')
  actual_hash=$(printf '%s' "$actual_hash" | tr 'A-F' 'a-f')
  if [[ -z "$expected_hash" || -z "$actual_hash" || "$expected_hash" != "$actual_hash" ]]; then
    echo "❌ SHA-256 校验失败：下载文件与官方校验和不一致。" >&2
    rm -rf "$work_dir"
    return 1
  fi

  rm -rf "$work_dir"
  return 0
}

# 原子写 update-state.json(临时文件同目录 + mv,权限 600)。
# AGENT-009 互指注释:本 schema {schema,version,stage,attempts,updatedAt}
# 与 go-gost/x/socket/upgrade_watchdog.go 的 upgradeState 共享——两处
# 改动必须同步;升级看门狗以 Go 实现为状态机权威。
# 连接性健康由 Agent 侧 watchdog 依据此文件跟进(pending_health)。
write_update_state() {
  local path="$1" version="$2" stage="$3" attempts="${4:-0}"
  local tmp_path="$path.tmp.$$"
  printf '{"schema":1,"version":"%s","stage":"%s","attempts":%s,"updatedAt":"%s"}\n' \
    "$(json_escape "$version")" "$(json_escape "$stage")" "$attempts" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp_path"
  chmod 600 "$tmp_path"
  mv "$tmp_path" "$path"
}

# 安装功能
install_agent() {
  echo "🚀 开始安装 Elyra-agent..."

  ask_proxy_config
  ensure_download_url_initialized || exit 1

  get_config_params

  # 检查并安装 tcpkill
  check_and_install_tcpkill
  ensure_service_manager || exit 1

  mkdir -p "$INSTALL_DIR"

  local staging_dir="$INSTALL_DIR/.staging"
  local tmp_binary="$staging_dir/$AGENT_NAME.new"
  local agent_arch

  agent_arch=$(get_architecture) || exit 1

  rm -rf "$staging_dir"
  mkdir -p "$staging_dir"

  # 先下载并验签;成功之前不停止/禁用任何已有服务,
  # 失败不得破坏现有服务与二进制。
  echo "⬇️ 下载 Elyra-agent 中..."
  if ! curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
       "$DOWNLOAD_URL" -o "$tmp_binary"; then
    rm -rf "$staging_dir"
    echo "❌ 下载失败，请检查网络或下载链接。"
    exit 1
  fi
  if [[ ! -s "$tmp_binary" ]]; then
    rm -rf "$staging_dir"
    echo "❌ 下载失败，请检查网络或下载链接。"
    exit 1
  fi

  if ! verify_download "$tmp_binary" "$agent_arch"; then
    rm -rf "$staging_dir"
    echo "❌ 下载文件校验失败，安装已中止，现有安装不受影响。"
    exit 1
  fi

  # 下载+验签成功后才停止/禁用已有服务
  if agent_service_exists; then
    echo "🔍 检测到已存在的 Elyra-agent 服务"
    stop_agent_service
    echo "🛑 停止服务"
    disable_agent_service
    echo "🚫 禁用自启"
  fi

  mv "$tmp_binary" "$INSTALL_DIR/$AGENT_NAME"
  rm -rf "$staging_dir"
  chmod +x "$INSTALL_DIR/$AGENT_NAME"
  echo "✅ 下载完成"

  # 打印版本
  echo "🔎 Elyra-agent 版本：$($INSTALL_DIR/$AGENT_NAME -V)"

  # 写入 config.json (安装时总是创建新的)
  CONFIG_FILE="$INSTALL_DIR/config.json"
  echo "📄 创建新配置: config.json"
  write_agent_config "$CONFIG_FILE"

  # 写入 gost.json
  GOST_CONFIG="$INSTALL_DIR/gost.json"
  if [[ -f "$GOST_CONFIG" ]]; then
    echo "⏭️ 跳过配置文件: gost.json (已存在)"
  else
    echo "📄 创建新配置: gost.json"
    cat > "$GOST_CONFIG" <<EOF
{}
EOF
  fi

  # 加强权限
  chmod 600 "$INSTALL_DIR"/*.json

  # 创建 systemd 或 OpenRC 服务
  write_agent_service

  # 启动服务
  enable_and_start_agent_service

  # 启动后轮询活性(至少等待一轮,避免 systemd activating 误报)
  echo "🔄 检查服务状态..."
  local poll_rounds=0
  local healthy="0"
  while (( poll_rounds < UPDATE_POLL_MAX_ROUNDS )); do
    sleep "$UPDATE_POLL_INTERVAL"
    poll_rounds=$((poll_rounds + 1))
    if agent_service_is_active; then
      healthy="1"
      break
    fi
  done

  if [[ "$healthy" == "1" ]]; then
    echo "✅ 安装完成，Elyra-agent 服务已启动并设置为开机启动。"
    echo "📁 配置目录: $INSTALL_DIR"
    echo "🔧 服务状态: $(agent_service_status)"
  else
    echo "❌ Elyra-agent 服务启动失败，请执行以下命令查看状态："
    agent_service_status_hint
    exit 1
  fi
}

# 更新功能
update_agent() {
  echo "🔄 开始更新 Elyra-agent..."
  
  if [[ ! -d "$INSTALL_DIR" ]]; then
    echo "❌ Elyra-agent 未安装，请先选择安装。"
    return 1
  fi

  ask_proxy_config
  ensure_download_url_initialized || return 1
  
  echo "📥 使用下载地址: $DOWNLOAD_URL"
  
  # 检查并安装 tcpkill
  check_and_install_tcpkill
  ensure_service_manager || return 1

  local staging_dir="$INSTALL_DIR/.staging"
  local tmp_binary="$staging_dir/$AGENT_NAME.new"
  local agent_arch

  agent_arch=$(get_architecture) || return 1

  # 清理旧版脚本可能遗留的下载残留(新版统一使用 .staging)
  rm -f "$INSTALL_DIR/$AGENT_NAME.new"
  rm -rf "$staging_dir"
  mkdir -p "$staging_dir"

  # 阶段 1:下载 + 验签(成功之前不触碰运行中的服务与旧二进制)
  echo "⬇️ 下载最新版本..."
  if ! curl -fSL --connect-timeout 10 --max-time 600 --retry 3 \
       "$DOWNLOAD_URL" -o "$tmp_binary"; then
    rm -rf "$staging_dir"
    echo "❌ 下载失败。"
    return 1
  fi
  if [[ ! -s "$tmp_binary" ]]; then
    rm -rf "$staging_dir"
    echo "❌ 下载失败。"
    return 1
  fi

  if ! verify_download "$tmp_binary" "$agent_arch"; then
    rm -rf "$staging_dir"
    echo "❌ 下载文件校验失败，已保留当前版本。"
    return 1
  fi

  # 阶段 2:验签通过,事务式切换(备份 → 停服 → 原子替换 → 启动 → 活性检查)
  if [[ -f "$INSTALL_DIR/$AGENT_NAME" ]]; then
    cp -p "$INSTALL_DIR/$AGENT_NAME" "$INSTALL_DIR/$AGENT_NAME.old"
  fi

  # 停止服务
  if agent_service_exists; then
    echo "🛑 停止 Elyra-agent 服务..."
    stop_agent_service
  fi

  # 替换文件(.staging 与目标同文件系统,rename 原子)
  mv "$tmp_binary" "$INSTALL_DIR/$AGENT_NAME"
  rm -rf "$staging_dir"
  chmod +x "$INSTALL_DIR/$AGENT_NAME"
  
  # 打印版本
  echo "🔎 新版本：$($INSTALL_DIR/$AGENT_NAME -V)"

  # 重启服务
  echo "🔄 重启服务..."
  start_agent_service

  # 启动后轮询活性:刚 start 时 systemd 可能处于 activating,
  # 至少等待一轮再判断,避免误报。
  local poll_rounds=0
  local healthy="0"
  while (( poll_rounds < UPDATE_POLL_MAX_ROUNDS )); do
    sleep "$UPDATE_POLL_INTERVAL"
    poll_rounds=$((poll_rounds + 1))
    if agent_service_is_active; then
      healthy="1"
      break
    fi
  done

  if [[ "$healthy" != "1" ]]; then
    # 新版本启动异常:恢复 .old 并重启旧版
    echo "❌ 新版本服务启动异常，正在回滚到上一个版本..."
    if [[ -f "$INSTALL_DIR/$AGENT_NAME.old" ]]; then
      cp -p "$INSTALL_DIR/$AGENT_NAME.old" "$INSTALL_DIR/$AGENT_NAME"
      chmod +x "$INSTALL_DIR/$AGENT_NAME"
    fi
    start_agent_service || true
    echo "❌ 更新失败：已恢复上一个版本并重启服务，请检查日志。"
    return 1
  fi

  # 服务进程已能被服务管理器拉起;连接性健康由 Agent 侧 watchdog 跟进。
  write_update_state "$INSTALL_DIR/update-state.json" "${RESOLVED_VERSION:-}" "pending_health" 0
  echo "✅ 更新完成，服务已重新启动。"
}

# 卸载功能
uninstall_agent() {
  echo "🗑️ 开始卸载 Elyra-Agent..."
  ensure_service_manager || return 1
  if [[ ! -d "$INSTALL_DIR" ]]; then
    echo "❌ Elyra-Agent 未安装。"
    return 1
  fi

  read -p "确认卸载 Elyra-Agent 吗？此操作将删除所有相关文件 (y/N): " confirm
  if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "❌ 取消卸载"
    return 0
  fi

  # 停止并禁用服务
  if agent_service_exists; then
    echo "🛑 停止并禁用服务..."
    stop_agent_service
    disable_agent_service
  fi

  # 删除服务文件
  if [[ -f "$AGENT_SYSTEMD_SERVICE_FILE" || -f "$AGENT_OPENRC_SERVICE_FILE" ]]; then
    remove_agent_service
    echo "🧹 删除服务文件"
  fi

  # 删除安装目录
  if [[ -d "$INSTALL_DIR" ]]; then
    rm -rf "$INSTALL_DIR"
    echo "🧹 删除安装目录: $INSTALL_DIR"
  fi

  echo "✅ 卸载完成"
}

# 主逻辑
main() {
  resolve_agent_installation || return 1
  # 面板命令(带 -a 与 -t/-s)直接免交互安装:不出菜单、不提问。
  if [[ -n "$SERVER_ADDR" && ( -n "$SECRET" || -n "${BOOTSTRAP_TOKEN:-}" ) ]]; then
    install_agent
    delete_self
    exit 0
  fi

  # 显示交互式菜单
  while true; do
    show_menu
    read -p "请输入选项 (1-4): " choice
    
    case $choice in
      1)
        get_config_params
        resolve_agent_installation || exit 1
        install_agent
        delete_self
        exit 0
        ;;
      2)
        if update_agent; then
          delete_self
          exit 0
        fi
        exit 1
        ;;
      3)
        uninstall_agent
        delete_self
        exit 0
        ;;
      4)
        echo "👋 退出脚本"
        delete_self
        exit 0
        ;;
      *)
        echo "❌ 无效选项，请输入 1-4"
        echo ""
        ;;
    esac
  done
}

# 执行主函数
main
