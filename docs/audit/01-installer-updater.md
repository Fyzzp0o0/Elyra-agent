# Elyra-Agent 安装/升级/CI 流程审计报告
> ⚠️ **修复前基线声明**(2026-12-16 补注):本文撰写于 ElyraX 整改(commit 4df8b2d,agent-v5.17.0)完成之前,文中行号已随整改重写失效;D1-D7 等缺陷的**修复状态以 docs/audit/00-index.md 为准**(已逐项回代码验证落地,见治理工作区 evidence/crosscheck/cc-03)。

- 审计日期：2026-12-16
- 审计方式：只读代码审计（未修改仓库任何文件；仅运行了只读测试 `bash test-install-scripts-proxy.sh`、`bash test-project-identity.sh`、`bash -n install.sh`，均通过）
- 审计范围：`install.sh`、三个 test-install 脚本、`scripts/ci-check.sh`、`.github/workflows/*`、`VERSIONING.md`、`README.md`、`.github/scripts/*`，并交叉核对了 Agent 带内升级通道（`go-gost/x/socket/websocket_reporter.go`、`release_signature.go`、`x/identity/identity.go`）

---

## 1. 逐问题验证：代码事实与整改计划对比

### 问题 1：架构检测是否对未知架构回退 amd64？——**属实**

- `install.sh:37-50` `get_architecture()`：`x86_64`→`amd64`（40-42），`aarch64|arm64`→`arm64`（43-45），其余一律 `echo "amd64"  # 默认使用 amd64`（46-48）。
- 后果：i386/i686/armv7l/riscv64/mips 等架构会下载 amd64 二进制，`chmod +x` 后 `-V` 执行失败（611/688 行仅打印、不检查），服务必然起不来，且无任何提示。
- Release 只有 `gost-amd64`/`gost-arm64` 两个 asset（release-agent.yml:106-118），所以正确行为是**报错退出**并提示手动指定，而不是静默回退。

### 问题 2：下载后只检查存在和非空、无任何 SHA-256/签名验证？——**属实（仅限 install.sh 路径，有重要补充）**

- 安装路径 `install.sh:600-605`：`curl -L "$DOWNLOAD_URL" -o "$tmp_binary"`，随后仅 `[[ ! -f "$tmp_binary" || ! -s "$tmp_binary" ]]`。
- 更新路径 `install.sh:671-675`：完全相同的模式。
- 全文无任何 `sha256`/`openssl`/签名校验调用。
- **计划未提到的重要事实**：Agent 的带内升级通道（面板 WebSocket `UpgradeAgent` 命令）**已实现完整校验**：
  - `go-gost/x/socket/websocket_reporter.go:1554-1595`：下载时边下边算 SHA-256，与 `.sha256` 资产比对（1564-1569），再用 Ed25519 验签校验和文件原文（1572-1582），失败即删除并拒绝升级。
  - `go-gost/x/socket/release_signature.go:13-15`：验签公钥硬编码在二进制内。
  - 也就是说 README.md:10 宣称的「独立升级(Ed25519 验签)」对带内通道成立，对 install.sh 通道**不成立**。
- 高危放大点：`curl` 无 `-f`，GitHub 404 返回的非空 HTML 页会通过"非空"检查被当作二进制安装（详见问题 6）。

### 问题 3：update_agent 无备份/回滚/健康检查，服务启动即算成功？——**属实**

- `install.sh:650-695` `update_agent()`：下载 `.new` → stop → `mv` 覆盖旧二进制（684，同目录 rename 原子但不留备份）→ `start`（692）→ 无条件打印「✅ 更新完成，服务已重新启动」（694）。
- 无备份文件、无 `-V` 校验失败处理、无启动后活性检查、无失败自动回滚。
- **计划可能未提的额外问题**：
  - `install_agent` 在**下载之前**就 stop+disable 旧服务（589-595）；若下载失败则 `exit 1`（601-604），节点停在「服务已停止且已禁用开机自启」状态，比 update 更危险。现有测试只断言二进制保留（test-install-scripts-proxy.sh:161-189），不断言服务状态。
  - `install_agent` 启动失败仅打印提示，脚本仍以 0 退出（640-647）——面板会把失败当成功。
  - 带内通道有 `.old` 备份 + `RollbackAgent` 命令（websocket_reporter.go:1494、1603-1609、1641-1680），但同样**没有**启动后健康检查/自动回滚。
- 回滚文件约定已存在且可复用：`x/identity/identity.go:21,30` 确认二进制路径 `/etc/Elyra-Agent/Elyra-Agent`，备份用同目录 `.old` 后缀。

### 问题 4：服务日志设置——**属实，且有不对称问题**

- systemd（install.sh:416-431）：`StandardOutput=null`（426）、`StandardError=null`（427）——所有日志直接丢弃；`Restart=on-failure`（425，默认 RestartSec=100ms，可能抖动）；无 `LimitNOFILE`（默认 1024，代理高连接数场景可能 fd 耗尽）；`Environment=GODEBUG=disablethp=1`（424）是真实有效的 Go 运行时设置（go1.27 runtime/extern.go 文档确认），非问题。
- OpenRC（install.sh:435-450）：`output_log="/dev/null"`（444）、`error_log="/dev/null"`（445）——同样丢弃；`command_background="yes"` + pidfile，**没有** supervise-daemon/respawn——进程崩溃后 OpenRC 不会拉起，与 systemd 的 `Restart=on-failure` 行为不对称。

### 问题 5：发布流程事实

| 项 | 事实 | 引用 |
|---|---|---|
| 触发方式 | tag `agent-v[0-9]*` 或手动 workflow_dispatch 输入版本号 | release-agent.yml:6-15 |
| tag ↔ 显示版本 | `agent-vX.Y.Z` → `VERSION=X.Y.Z`（36-38），ldflag `-X main.version=$VERSION`（108,112），`-V` 输出 X.Y.Z 即面板显示版本 | release-agent.yml:32-50 |
| Go 版本 | **1.25**（ci-build.yml:32；release-agent.yml:62,87）；go.mod 均为 `go 1.25.0` | go-gost/go.mod:3, go-gost/x/go.mod:3 |
| 构建 | CGO_ENABLED=0，amd64/arm64 两个二进制，UPX `--best --lzma` 压缩 | release-agent.yml:106-118 |
| 发布资产 | `gost-amd64`、`gost-amd64.sha256`、`gost-amd64.sha256.sig`、`gost-arm64`、`gost-arm64.sha256`、`gost-arm64.sha256.sig`、`install.sh` | release-agent.yml:212-216 |
| checksum | `sha256sum <bin> > <bin>.sha256`，**按架构单文件，无合并 checksums.txt** | release-agent.yml:120-124 |
| 签名 | OpenSSL Ed25519（`pkeyutl -sign -rawin`）对 `.sha256` 文件**原文**签名；私钥来自 secret `ED25519_SIGN_KEY` | release-agent.yml:188-197 |
| install.sh 与 URL 一致性 | `build_download_url`（install.sh:202-210）生成 `…/releases/download/agent-vX.Y.Z/gost-{amd64|arm64}`，与上传 asset 名一致 ✅；发布时 sed 注入真实 REPO 和 PINNED_VERSION | install.sh:205-209；release-agent.yml:182-186 |
| 面板下发 X.Y.Z | `build_download_url` 对非 `agent-v*` 前缀自动补 `agent-v`（206-208），与 tag 命名一致 ✅ | install.sh:205-208 |

发布流程的问题：
1. **install.sh 自身未签名**：用户/面板 `curl …/releases/latest/download/install.sh | bash` 的引导链路无完整性保障（只有 TLS）。
2. PINNED_VERSION 的 sed 无 grep 校验（只有 REPO 有校验，release-agent.yml:184-185）；sed 失效会静默回退到 latest，违背「安装脚本固定该版本」的 release notes 承诺。
3. release 流程的 verify job 只跑 go vet/test，**不跑 installer 测试**（release-agent.yml:52-74），发布的是 sed 改写后未测试的 install.sh。
4. tag pattern 与版本正则宽松：`agent-v[0-9]*` + `^[0-9][0-9A-Za-z.-]*$` 允许 `1.0.0a` 这类混字母版本。
5. 残留脚本：`.github/scripts/notify-telegram.py` 与 `release-notes.sh` 不被任何 workflow 引用（grep 确认）；前者仍为 FLYX 品牌（`FLYX v… 发布`、`@flyx_notify`、`t.me/flyx_chat`，notify-telegram.py:148,211），后者描述 `paneld`/`flyx-frontend`/`panel_install.sh` 等本仓库并不发布的资产（release-notes.sh:55-58）。建议删除或按 Elyra 改造。

### 问题 6：install.sh 其他可疑点清单

| # | 问题 | 位置 | 风险 |
|---|---|---|---|
| 1 | `curl` 无 `-f`/`--retry`/`--connect-timeout`/`--max-time`，不检查退出码 | 600, 671 | **高**：404 HTML 当二进制安装；网络挂死无超时 |
| 2 | 全文无 `set -euo pipefail`，依赖手工检查；apk 装 bash 失败后 exec 失败路径提示误导 | 1-28 | 中 |
| 3 | `write_agent_config` 直接 `> "$path"` 写 config.json（含 secret），非原子，崩溃可截断 | 325-337 | 中 |
| 4 | `write_agent_service` heredoc `cat >` 写 unit 文件，非原子 | 416-431, 435-450 | 低 |
| 5 | `mv` 目标与源同目录（`.new` 在 INSTALL_DIR 内），rename 原子 ✅，但更新前不备份 | 584-586, 606, 684 | 见问题 3 |
| 6 | install 下载前先 stop+disable 旧服务，失败留死服务 | 589-595 | **高** |
| 7 | 服务启动失败仍 exit 0，面板误判成功 | 639-647 | **高** |
| 8 | 默认启用第三方镜像 `gcode.hostcentral.cc` 且交互默认「是」；结合无校验=供应链风险放大 | 112, 140-152 | **高**（配合 #1 才致命） |
| 9 | `resolve_latest_release_tag` 用 `/releases/latest` 302 落点取 tag：若最新 release 非 `agent-v*` 线则拼出错误 URL；JSON 用 grep/sed 解析 | 157-177 | 中 |
| 10 | update 不比较版本，可「更新」到同版/旧版 | 650-695 | 低 |
| 11 | update 下载失败留下部分 `.new`（只在下次下载前 rm） | 670-675 | 低 |
| 12 | `delete_self`：脚本用一次即自删 | 239-245, 754-770 | 低（设计如此） |
| 13 | 每次安装/更新都跑 `apt update`+装 dsniff 全家桶（仅为 tcpkill），静默吞错 | 248-313, 581, 665 | 中（副作用大） |
| 14 | `chmod 600 "$INSTALL_DIR"/*.json` 未引号 glob | 630 | 低 |
| 15 | `rm -rf "$INSTALL_DIR"`，INSTALL_DIR 可由 `ELYRA_AGENT_DIR`/`AGENT_ETC_ROOT` 环境变量注入 | 53, 59-63, 727 | 低概率高危 |
| 16 | install 总是重写 config.json，重装需重新提供 secret | 613-616 | 低（注释声明有意为之） |

### 问题 7：现有测试覆盖与 CI 调用

- **test-install-scripts-proxy.sh**（bash 单元测试，12 个用例，392-403）：`sed '/^# 执行主函数$/,$d'` 切掉 main 后 source（27），stub curl/systemctl/rc-service。覆盖：代理 URL 归一化与开关、更新/安装的代理提问与免提问、下载失败保留旧二进制（161-189）、清理 stale `.new`（191-222）、config.json 的 JSON 转义（224-267）、Alpine bash 引导**仅 grep 检查**（269-278）、OpenRC unit 内容与卸载（280-377）。未覆盖：真实下载/校验/签名/超时、回滚、健康检查、tcpkill、delete_self、systemd 真实单元行为。
- **test-install-scripts-alpine.sh**（真实 OpenRC 容器集成测试）：install→status→restart→update 保留配置→uninstall 全生命周期，PATH 里放假 systemctl 断言绝不误调用（31-39）。头部注释给出 docker 调用方式，需 root 的 Alpine 容器。**CI 不运行它。**
- **test-project-identity.sh**：3 个身份回归测试（INSTALL_DIR/AGENT_NAME/服务文件/REPO/版本优先级）。
- **ci-build.yml**：install-scripts job 只跑 proxy + identity（15-18）；build job 只 `go build ./...` + x 模块 `./socket/` 测试（29-39）。**Alpine 测试不在 CI。**
- **ci-check.sh**（7-20）：x vet + x 全量 test + 主模块 vet + 主模块全量 test + 主模块 build。**比 ci-build.yml 的 build job 严格**；AGENTS.md 称「ci-check.sh 等价于 CI」与 ci-build.yml 实际内容不完全一致（只有 release-agent.yml 的 verify job 做全量 vet+test，且它也不跑 installer 测试）。
- 本次实跑：proxy 12 用例、identity 3 用例、`bash -n install.sh` 全部通过（基线绿）。

---

## 2. 与整改计划对照结论

| 计划问题 | 结论 |
|---|---|
| 未知架构回退 amd64 | 属实（install.sh:46-48） |
| 下载后无 SHA-256/签名验证 | 属实（install.sh:600-605, 671-675）；**补充**：Agent 带内升级通道已有 sha256+Ed25519 验签（websocket_reporter.go:1554-1595），README 宣传对 install.sh 通道不成立 |
| update 无备份/回滚/健康检查 | 属实（install.sh:650-695）；补充：install 在下载前就停/禁服务，失败留死服务（589-595）；启动失败 exit 0（639-647） |
| 日志丢弃 | 属实（426-427, 444-445）；补充：OpenRC 无 respawn 与 systemd Restart 不对称；无 LimitNOFILE |
| 发布 asset/checksum/Go 版本/tag 关系/URL 一致性 | 属实并核实：Go 1.25；asset 含 .sha256/.sig；tag↔显示版本↔URL 一致；但 install.sh 自身未签名、PINNED_VERSION sed 无校验、release 不跑 installer 测试、残留 FLYX 脚本 |
| 其他可疑点 | 计划未提的高危项：curl 无 `-f`（404 当二进制）、无超时/重试、无 set -e、默认第三方镜像+无校验叠加、`resolve_latest_release_tag` 非 agent-v* 时 URL 错误 |
| 测试覆盖/CI 调用 | Alpine 测试不进 CI；ci-check.sh 比 ci-build.yml 严格，AGENTS.md「等价 CI」表述不准确 |

---

## 3. 实施建议清单（优先级 × 兼容性）

### P0（高危，先做）

1. **install.sh 增加完整校验**：下载 `gost-${ARCH}.sha256` + `.sig`，`sha256sum -c` 校验 + OpenSSL Ed25519 验签（公钥以 PEM 内置到 install.sh，与 release_signature.go:13-15 同一把）。校验失败删除 `.new` 并中止。
   - **兼容性**：当前 workflow 发布的所有 release 均带 `.sha256/.sig`（只要 `ED25519_SIGN_KEY` secret 一直配置）；已部署的旧 install.sh 不校验、不受影响；若存在签名功能上线前的旧 tag，采用「资产存在→强制校验；资产不存在→≥N 版本硬失败、旧版本警告降级」策略。面板优先走带内 UpgradeAgent 通道（已验签）。
   - **换 key 兼容性**：公钥硬编码在旧 agent 二进制（带内通道）中，若轮换签名私钥，旧 agent 无法验新签名 → 换 key 需双密钥过渡期并与面板团队协调。
2. **curl 加固**：`curl -fSL --connect-timeout 10 --max-time 600 --retry 3`，检查退出码；对 `.sha256`/`.sig` 的 404 用 `-f` 或 HTTP 码判定而不是"非空即有效"。
3. **install_agent 调整顺序**：把 stop/disable（589-595）移到下载+校验成功之后；下载失败不得破坏现有服务。
4. **启动失败必须非零退出**（639-647 改为 exit 1 + 状态提示）。

### P1（尽快）

5. **update 备份 + 健康检查 + 自动回滚**：mv 前 `cp -p` 旧二进制为 `$INSTALL_DIR/Elyra-Agent.old`（与带内 `.old`/RollbackAgent 约定一致，identity.go:21,30）；start 后轮询 `is-active`（建议 5 次×2s，systemd 刚 start 时处于 activating，立即判断有误报）；失败则恢复 `.old` 并重启，输出回滚提示。**回滚目录就放 INSTALL_DIR 内的 `.old` 文件**（同目录保证 rename 原子、不跨文件系统，带内通道已复用此约定）。
6. **原子写**：`write_agent_config`/`write_agent_service` 改为临时文件 + `mv`（临时文件必须放目标同目录）。
7. **日志与服务参数**：systemd 改 `StandardOutput=append:/var/log/Elyra-Agent.log` + `StandardError=inherit` 或 journal；`RestartSec=2~5`；`LimitNOFILE=1048576`。OpenRC 指向真实日志文件（配合 busybox 环境注意轮转），并用 `supervise-daemon` 提供重启能力，或至少在文档声明无 respawn。
8. **release 流程加 installer 门禁**：verify job 或新 job 跑 proxy+identity 测试（可选 docker 跑 alpine 测试），并对 sed 后的 install.sh 跑 `bash -n`。
9. **PINNED_VERSION sed 后加 grep 校验**（与 REPO 校验对称，release-agent.yml:185 旁）。

### P2（改进）

10. `resolve_latest_release_tag` 改走 API 并过滤 `agent-v*` 前缀，避免最新 release 非 agent 线时拼错 URL。
11. `PROXY_ENABLED=true`（当前默认开）时强制校验（建议直接并入 P0-1）。
12. update 前比较版本，支持显式降级参数。
13. 删除或改造 `.github/scripts/` 残留（FLYX telegram 脚本、release-notes.sh）。
14. 未知架构改为报错退出（或保留 `DOWNLOAD_URL` 手动覆盖）。
15. tcpkill/dsniff 安装改为可选开关或仅警告，退出安装主路径。
16. 发布时对 install.sh 生成 `.sha256/.sig` 并在 README 提供验证命令（引导链 TLS 之外的第二道保障，成本低）。

### 兼容性总表（改 install.sh 时注意）

- **/bin/sh + bash 混合**：所有新逻辑（数组、`[[ ]]`、`local`）必须放在 BASH_VERSION 检查之后的主体段（install.sh:6-28 之后），shebang 保持 `/bin/sh`，Alpine 的 apk bash 引导不能破坏。
- **Alpine 依赖**：`sha256sum` 由 busybox 提供 ✅；Ed25519 验签需要 OpenSSL CLI → 必须把 `openssl` 加入 `ensure_alpine_runtime_dependencies`（install.sh:71-101）的缺失清单；CI 侧用 OpenSSL 3 `pkeyutl -rawin` 签名，Alpine 的 openssl 3.x 兼容同命令。
- **现有测试 stub 兼容**：proxy 测试按 `-o` 参数解析 stub curl（test-install-scripts-proxy.sh:117-134），新增 `-f/--retry` 不影响；但新增 `sha256sum`/`openssl` 调用会破坏 stub 环境 → 建议把校验逻辑封装成独立函数（如 `verify_download`），测试里单独 stub，并在 proxy/alpine 测试中补用例。
- **回滚文件位置**：坚持 INSTALL_DIR 同目录（`.old`/`.new`），不要放 `/tmp`（跨文件系统 mv 退化为 copy，破坏原子性）。
- **版本兼容**：面板下发 X.Y.Z 与 tag agent-vX.Y.Z 的双向映射已在 install.sh:205-208 处理，改动 URL 构造时保持该逻辑。
