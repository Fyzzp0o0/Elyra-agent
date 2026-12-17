#!/bin/bash
# CROSS-030 升级全链路验证(与 CI upgrade-chain job 配套):
# 真实 gost 二进制 + 真实 Ed25519 验签(测试密钥)走 install.sh update_agent
# 全链路——下载 → .sha256 签名校验 → 事务切换 → 活性轮询 → pending_health;
# 随后注入服务活性失败,断言回滚恢复旧二进制。
set -euo pipefail
export LANG=en_US.UTF-8

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl 不可用"; exit 0; }
openssl pkeyutl -help 2>&1 | grep -q -- "-rawin" || { echo "SKIP: openssl 不支持 -rawin(需 OpenSSL 3+)"; exit 0; }

BINARY="${1:-}"
if [[ -z "$BINARY" || ! -x "$BINARY" ]]; then
  echo "SKIP: 未提供已构建的 gost 二进制(参数 1)"
  exit 0
fi

WORK=$(mktemp -d)
trap '[[ -f "$WORK/httpd.pid" ]] && kill "$(cat "$WORK/httpd.pid")" 2>/dev/null || true; rm -rf "$WORK"' EXIT

# 1) 测试用 Ed25519 密钥对 + 发布资产(.sha256 与 .sha256.sig)
openssl genpkey -algorithm ed25519 -out "$WORK/key.pem" 2>/dev/null
openssl pkey -in "$WORK/key.pem" -pubout -out "$WORK/pub.pem"
PUBKEY_PEM=$(cat "$WORK/pub.pem")

ASSETS="$WORK/assets"
mkdir -p "$ASSETS"
cp "$BINARY" "$ASSETS/gost"

if command -v sha256sum >/dev/null 2>&1; then
  HASH=$(sha256sum "$ASSETS/gost" | awk '{print $1}')
else
  HASH=$(shasum -a 256 "$ASSETS/gost" | awk '{print $1}')
fi
printf '%s  gost\n' "$HASH" > "$ASSETS/gost.sha256"
openssl pkeyutl -sign -rawin -inkey "$WORK/key.pem" \
  -in "$ASSETS/gost.sha256" -out "$ASSETS/gost.sha256.sig"

# 本地静态服务:让内核选空闲端口(0),打印到端口文件,消除端口冲突竞态。
AGENT_NAME="Elyra-Agent" # 与 install.sh 一致(脚本外构建夹具需要)
: > "$WORK/port.txt"
( cd "$ASSETS" && python3 -c "
import http.server, socketserver, sys
with socketserver.TCPServer(('127.0.0.1', 0), http.server.SimpleHTTPRequestHandler) as srv:
    print(srv.server_address[1], flush=True)
    srv.serve_forever()
" > "$WORK/port.txt" 2>&1 ) &
HTTPD_PID=$!
echo "$HTTPD_PID" > "$WORK/httpd.pid"
PORT=""
for _ in $(seq 1 50); do
  PORT=$(head -n1 "$WORK/port.txt" 2>/dev/null | grep -E '^[0-9]+$' || true)
  [[ -n "$PORT" ]] && break
  sleep 0.2
done
[[ -n "$PORT" ]] || fail "本地 HTTP 服务启动失败"
BASE="http://127.0.0.1:$PORT"

load_script_without_main() {
  local temp_file
  temp_file=$(mktemp)
  sed '/^# 执行主函数$/,$d' "$ROOT_DIR/install.sh" > "$temp_file"
  VERSION="v-test"
  source "$temp_file"
  rm -f "$temp_file"
}

run_chain() {
  local active_mode="$1" # healthy | broken
  local out
  out=$(mktemp)

  # 每次链路从"旧版本"脚本二进制开始,保证回滚断言确定性。
  local install_dir="$WORK/install-$active_mode"
  mkdir -p "$install_dir"
  printf '#!/bin/bash\necho "old version"\n' > "$install_dir/$AGENT_NAME"
  chmod +x "$install_dir/$AGENT_NAME"

  set +e
  (
    load_script_without_main
    RELEASE_SIGNING_PUBLIC_KEY_PEM="$PUBKEY_PEM"
    SERVICE_MANAGER="systemd"
    UPDATE_POLL_INTERVAL=0
    UPDATE_POLL_MAX_ROUNDS=3
    INSTALL_DIR="$install_dir"
    AGENT_SYSTEMD_SERVICE_FILE="$install_dir/Elyra-Agent.service"
    touch "$AGENT_SYSTEMD_SERVICE_FILE"
    ask_proxy_config() { PROXY_ENABLED="false"; }
    ensure_download_url_initialized() {
      RESOLVED_VERSION="v-test"
      DOWNLOAD_URL="$BASE/gost"
    }
    check_and_install_tcpkill() { :; }
    systemctl() {
      if [[ "$*" == *"is-active"* ]]; then
        if [[ "$active_mode" == "healthy" ]]; then
          return 0
        fi
        return 1
      fi
      return 0
    }
    update_agent
  ) > "$out" 2>&1
  rc=$?
  set -e
  echo "--- chain($active_mode) rc=$rc ---"
  cat "$out"
  echo "$rc" > "$WORK/rc.$active_mode"
  echo "$install_dir" > "$WORK/dir.$active_mode"
}

# 2) 健康链路:新二进制落位 + pending_health
run_chain healthy
rc=$(cat "$WORK/rc.healthy")
[[ "$rc" == "0" ]] || fail "healthy chain must succeed"
HEALTHY_DIR=$(cat "$WORK/dir.healthy")
"$HEALTHY_DIR/$AGENT_NAME" -V 2>/dev/null | grep -q . || fail "new binary must run -V"
[[ -f "$HEALTHY_DIR/$AGENT_NAME.old" ]] || fail ".old backup must exist"
grep -q 'old version' "$HEALTHY_DIR/$AGENT_NAME.old" || fail ".old must be the previous binary"
STATE=$(cat "$HEALTHY_DIR/update-state.json")
echo "$STATE" | grep -q '"pending_health"' || fail "update-state must be pending_health: $STATE"

# 3) 回滚链路:服务活性失败 → 恢复旧二进制 + rc=1
run_chain broken
rc=$(cat "$WORK/rc.broken")
[[ "$rc" == "1" ]] || fail "broken chain must fail (rc=1), got $rc"
BROKEN_DIR=$(cat "$WORK/dir.broken")
grep -q 'old version' "$BROKEN_DIR/$AGENT_NAME" || \
  fail "old binary must be restored on rollback"
[[ ! -e "$BROKEN_DIR/update-state.json" ]] || \
  fail "failed update must not leave update-state.json"

echo "✅ CROSS-030 升级全链路通过(真实二进制+真实验签+健康/回滚双链)"
