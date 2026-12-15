# GOST SOCKET KNOWLEDGE BASE

**Generated:** Fri Mar 20 2026
**Commit:** f45f960
**Branch:** main
**Tag:** 2.1.9-beta6

## OVERVIEW
WebSocket reporter and panel-integration utilities.
**Stack:** Go, GOST core, gorilla/websocket.

## STRUCTURE(2026-12-16 治理核对后更新)
```
socket/
├── websocket_reporter.go  # 面板通道:连接/重连/命令分发/上报/升级/轮换(2707 行,拆分计划见治理台账 REG-015)
├── service.go             # 服务/链/限流器命令执行(create/update/delete/pause/resume)
├── chain.go / limiter.go  # chain 与限流器命令落地
├── upgrade_watchdog.go    # update-state.json 升级看门狗与回滚
├── release_signature.go   # Ed25519 发布验签(checksum 原文)
├── uninstall.go           # UninstallAgent 自卸载(白名单目录校验)
├── container.go           # 容器内升级/卸载路径
├── distro.go / host_facts.go  # 发行版探测与主机事实采集
├── tcp_ping_queue.go / traceroute.go  # TCP/UDP 探测队列与路由追踪
├── tuning*.go             # sysctl 调优与自动测速(tcpfit 内嵌)
├── kernel_commands.go     # 代理内核命令入口(经 x/kernel)
└── 其余 *_test.go         # 单元/回归测试
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| **Panel Reporting** | `websocket_reporter.go` | 5s 系统指标(CPU/mem/uptime)+ 命令分发 + 重连退避 |
| **Command Handling** | `websocket_reporter.go` | `AddService`、`UpgradeAgent`、`RotateSecret` 等 31 个 distinct 命令类型(21 个 case 组) |

## CONVENTIONS
- Inherits from parent `go-gost/x/` conventions.
- All panel communication is AES-encrypted using node `secret`.

## ANTI-PATTERNS
- (removed 2026-12-16 cleanup: generated protobuf package已随零导入清理删除)

## COMMANDS
```bash
cd go-gost
go test ./x/socket/...
```
