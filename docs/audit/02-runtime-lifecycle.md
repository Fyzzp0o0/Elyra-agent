# 02 · go-gost 主程序运行时与服务生命周期审计
> ⚠️ **修复前基线声明**(2026-12-16 补注):本文撰写于 ElyraX 整改(commit 4df8b2d,agent-v5.17.0)完成之前,文中行号已随整改重写失效;D1-D7 等缺陷的**修复状态以 docs/audit/00-index.md 为准**(已逐项回代码验证落地,见治理工作区 evidence/crosscheck/cc-03)。

> 只读审计。范围：`go-gost` 主模块（main/program/config/register 等）与 `x/service`、`x/socket`、`x/registry`、`x/metrics`、`x/config`（loader/parser/persist）。
> 验证方式：逐文件读码 + `go vet ./...`（主模块，exit 0，仅依赖 cgo 告警）+ `go test -count=1 -short ./...`（主模块，全绿）+ `cd x && go test -count=1 ./...`（x 模块，全绿）。
> 注意：仓库内未找到整改计划文档（`docs/` 之前不存在），下文按委托方给出的 7 个验证问题逐条给出代码事实，并在第 9 节标注与常见整改预期的差异。

---

## 1. Profiling（pprof）

**代码事实**

- `main.go:7` 存在空白导入 `_ "net/http/pprof"`，pprof handlers 注册在 `http.DefaultServeMux`。
- 启用条件：`program.go:154` `if cfg.Profiling != nil`。默认地址：`program.go:155-158` 为空时取 `":6060"`（**监听所有网卡**）。
- mux：`program.go:159-161` `s := &http.Server{Addr: addr}`，未设置 `Handler` → 走 `http.DefaultServeMux`（pprof 就注册在这里）。
- 启动：`program.go:162-178` 手动 `net.Listen("tcp", addr)` 后 `go func(){ defer s.Close(); ...; s.Serve(ln) }()`。
- 关闭：`program.go:215-223`（`stopRuntime`）调用 `p.srvProfiling.Close()`（`http.Server.Close`，立即关闭 listener 和活跃连接，**不是优雅 `Shutdown`**），并单独 `profilingListener.Close()`；goroutine 内 `defer s.Close()` 造成**双重 Close**。`run()` 每次 reload 也会先 Close 旧实例再按新 cfg 重开（`program.go:146-153`）。
- 默认 GOST 配置不会开启：`x/config/parsing/parser/parser.go:69-73` 仅当环境变量 `GOST_PROFILING` 非空才注入 `cfg.Profiling`；viper 默认无此节。**但**面板下发的 `gost.json` 若含 `"profiling": {"addr": ...}`（`x/config/config.go:653` 字段存在），SIGHUP reload 或重启后同样会开启 pprof；且 `:6060` 无任何鉴权、绑全网卡。

**差异/风险**：pprof 可被远程触发（无鉴权 + 0.0.0.0），启用链路依赖环境变量或面板配置。关闭是强制 Close 而非带超时的 Shutdown，但端口会释放（lifecycle 测试已验证）。

## 2. 配置校验（LoadConfig）

**代码事实**

- `config.go:28-53`：只做了 `os.Stat` 存在性、`json.Unmarshal`、`Addr` TrimSpace 后非空。**其余字段一律不校验**：
  - `Http/Tls/Socks`（`config.go:19-21`）：任意 int 接受。语义不是端口，而是 0/1 协议开关——仅拼进 WS 查询串 `http=1&tls=...&socks=...`（`x/socket/websocket_reporter.go:443-444`）并驱动协议拦截（`x/service/service.go:55-60 SetProtocolBlock`、`init()` 读 config.json）。值 2 之类会被原样上报，无 0/1 范围检查。
  - `Secret`：空值接受；`SetHTTPReportURL`（`x/service/traffic_reporter.go:55-61`）中 `crypto.NewAESCrypto(secret)` 失败仅打印并把 `httpAESCrypto=nil`，之后**加密失败会回退发送明文**（`websocket_reporter.go:700-704`、`traffic_reporter.go:240-244`）。
  - `Bootstrap`：无校验，仅 `main.go:80` `TrimSpace != ""` 判断。
  - `BackupAddrs`：无校验、无去重。唯一消费方是 WS reporter：`websocket_reporter.go:353-383` 每次重连时**重新读 config.json**，为每个备用地址追加 `via=<序号>` 候选；空串或等于主 addr 的跳过。HTTP 上报路径（`SetHTTPReportURL`）**不使用** BackupAddrs。
- 全仓库（含 `x/config`）**不存在 `Config.Validate` 方法**（grep 无结果）。
- 无端口范围/组合冲突检查（这些字段本就不是端口，无冲突可查）；Addr 格式亦不校验（`normalizeReporterAddress` 对垃圾串容错）。

## 3. 原子写入（ApplyEnvConfig）

**代码事实**

- `config.go:59-86`：读旧文件 → 合并 env → `json.MarshalIndent` → `os.WriteFile(configPath, data, 0600)` **直接覆盖**。无临时文件 + rename，无 fsync，无目录 fsync。
- 同文件的另两个写入方：
  - `x/socket/websocket_reporter.go:1731-1759 updateLocalConfigJSON`：`os.WriteFile(path, data, 0644)` 直接覆盖——**权限与 0600 不一致**（同一文件权限会随最后写入方漂移）。
  - `x/socket/websocket_reporter.go:2612-2636 persistConfigSecret`：`os.WriteFile(..., 0o600)` 直接覆盖。
- 代码库内已有正确范式：`x/service/traffic_spool.go:89-121 saveTrafficJSON`（CreateTemp 同目录 + Chmod 0600 + Write + **Sync** + Close + Rename + **目录 Sync**）；`x/config/persist.go:66-91 persist()`（CreateTemp + Write + Close + Rename，无 fsync）。`x/kernel/manager.go` 也有 `writeFileAtomic`。
- 崩溃窗口：启动期 ApplyEnvConfig 写入中途崩溃会留下截断 config.json → 下次启动 `LoadConfig` 解析失败 exit(1)。

## 4. 服务生命周期

**启动（Start）**

- `program.go:50-103`：`parser.Parse()`（viper 读 gost.json/gost.yaml，env 覆盖）→ `loader.LoadStartup(cfg)`（注册服务；单服务错误记录并跳过）→ `p.run(cfg)`。
- `program.go:113-118`：`for _, svc := range registry.ServiceRegistry().GetAll() { go func(){ svc.Serve() }() }` —— **Serve() 返回值被完全丢弃，无日志、无退出通知**。同样模式：`x/socket/service.go:87`（create）、`:164`（update）、`:222`（restore）、`:529`（resume）、`:580`（rollback），`e2e/main.go:48-52`。
- Metrics：`program.go:124-144` 自建 mux（`x/metrics/service/service.go`），goroutine 内 `defer s.Close()`，错误过滤 `http.ErrServerClosed` 后记录。
- `program.Start` 末尾：`config.Set(cfg)` + `socket.EnableConfigPersist()`；启动 SIGHUP reload goroutine；启动 reporter；`go kernel.Default().Restore()`；10s 后 `xservice.StartConfigReporter(ctx)`。

**停止（Stop）**

- `program.go:184-199`：cancel ctx → `reporter.Stop()`（cancel + 关 conn + `workers.Wait()`，**会等**）→ `kernel.Default().Shutdown()`（WaitGroup 等全部内核进程，`x/kernel/manager.go:576-595`）→ `LockMutation` → `p.stopped=true` → `stopRuntime()` → `GetGlobalTrafficManager().Stop()`（停 ticker、cancel、最终 persistTraffic 落 spool，`global_traffic_manager.go:248-262`）。
- `stopRuntime()`（`program.go:201-224`）：遍历 `GetAll()`，`Unregister(name)` + `FlushTraffic()`；再关 metrics/profiling。**不等待任何 `Serve()` goroutine 返回，无超时**。
- `defaultService.Serve`（`x/service/service.go:175-327`）：Accept 循环；返回后 defer 链 = cancel → 等 observerDone → `FlushTraffic()` → `wg.Wait()`（**等所有 in-flight handler 结束，无超时**）。`Close()`（`:333-341`）：handler 若实现 io.Closer 则关 + `listener.Close()`。
- 后果：Unregister→Close 后 Serve 尚在返回途中，`GlobalTrafficManager.Stop()` 已做完最终持久化；**最后一批 handler 流量可能晚于最终 flush 到达，进程退出时丢失**（spool 会保留已 flush 部分，下次启动续传，但尾部窗口有损）。

**ServiceRegistry 语义**（`x/registry/registry.go:59-106`）

- 全局单例（`:37` `serviceReg`）；`Register` 用 `sync.Map.LoadOrStore` 防重名；`Unregister`（`:74-81`）**会调用 `Close()`**（若实现 io.Closer）再删除；`GetAll` 返回快照 map。
- reload 强依赖：`x/config/loader/loader.go:54-68 Reload` → `Load`（**先 Unregister 全部再按新配置注册**，`:266-294`）→ `p.run` 重启所有 → 失败时再全量 Unregister 并按旧配置重建 + `run`。因此**任何生命周期改造都必须保持「registry 是唯一真相源、`p.run` 遍历 GetAll 启动一切」的契约**，否则回滚路径失效。

**后台 goroutine 清单与退出机制**

| goroutine | 位置 | 退出机制 |
|---|---|---|
| WS reporter 全家（run 循环、mutation 队列、每连接 receiveMessages、tcpPing workers、tune job） | `x/socket/websocket_reporter.go:254-280` | `Stop()` cancel + 关 conn + `workers.Wait()` ✅ 会 join |
| kernel Restore + **geoUpdater** | `x/kernel/geodata.go:47-58` | geoUpdater 是无限 sleep 循环，**无 cancel/退出通道**，靠进程退出终止 ⚠️ |
| 配置定时上报 StartConfigReporter（10 分钟） | `x/service/traffic_reporter.go:273-313` | `ctx.Done()` ✅ |
| 全局流量管理器 5s 上报 | `x/service/global_traffic_manager.go:38-53,135-147` | `Stop()` 停 ticker + cancel ✅；`sync.Once` 单例，**同进程内 Stop 后无法重启** ⚠️ |
| 每个 forwarding service 的 Serve | `program.go:115` 等 | Unregister→Close 使其返回，但**无人 join、无超时** ⚠️ |
| SIGHUP reload | `program.go:82-84,226-242` | `ctx.Done()` + `defer signal.Stop(c)` ✅ |
| metrics / profiling 服务 goroutine | `program.go:134-143,169-178` | `Close()` 后返回；无人 join ⚠️ |

**Stop 的调用方**：`judwhite/go-svc`（`svc_common.go` `Run`）：`Init` → `Start` → 阻塞等 SIGINT/SIGTERM（默认）→ `service.Stop()` → `Run` 返回 → `main` 返回退出。已核对模块缓存源码 `github.com/judwhite/go-svc@v1.2.1/svc_common.go`。

## 5. 日志

- 初始化：`main.go:64` `xlogger.NewLogger()`（无 Option）→ logrus 默认：输出 **os.Stderr**、级别 Info、JSON 格式（`x/logger/logger.go:50-95`）。
- 随后 `loader.load`（`x/config/loader/loader.go:86-90`）用 `cfg.Log` 重建默认 logger：`x/config/parsing/logger/parse.go:25-53` 支持 `none/stdout/stderr/文件路径`；**仅当 Output 为路径且 `rotation` 非空才启用 lumberjack 轮转**（`:34-43`，依赖 `gopkg.in/natefinch/lumberjack.v2`）。
- 日志级别来源：`cfg.Log.Level`（gost.json 的 `log.level`），或环境变量 `GOST_LOGGER_LEVEL` 覆盖（`parser.go:59-63`）；`-debug/-trace` 参数在本程序未接线（`parser.Init(parser.Args{})` 空参，`program.go:45`）。
- 大量运维消息走 `fmt.Printf` → **stdout**（如 reporter、traffic 的 ✅❌ 消息），结构化日志走 stderr。systemd 默认 `StandardOutput=journal` 两者都进 journal；若单元里 stdout 被丢弃（`null`/无转发），这些关键运维信息（连接失败、上报回退、密钥轮换）**全部丢失**；`fmt.Printf` 消息无时间戳。

## 6. 监控

- `x/metrics/metrics.go:9-28` 指标全集（Prometheus 实现见 `prom.go`）：`gost_services`、`gost_service_requests_total`、`gost_service_requests_in_flight`、`gost_service_request_duration_seconds`、`gost_service_transfer_{input,output}_bytes_total`、`gost_chain_node_connect_duration_seconds`、`gost_service_handler_errors_total`、`gost_chain_errors_total`。
- 开关：`program.go:124-132` 仅当 `cfg.Metrics != nil && Addr != ""` 时 `xmetrics.Enable(true)`；未启用时返回 noop（`noop.go`）。注意 reload 移除 metrics 时**从不 `Enable(false)`**，指标收集继续但端口关闭 ⚠️。
- metrics 服务（`x/metrics/service/service.go`）：独立 mux + 默认路径 `/metrics` + 可选 BasicAuth，`promhttp.Handler` 暴露。
- GlobalTrafficManager（`x/service/global_traffic_manager.go`）：按服务名累积上下行流量 → 5s 定时 `persistTraffic`（先落 spool 再上报）→ `sendReliableTrafficReport` POST `/flow/upload/v2`（AES 加密，流 + 序号 ACK，拒绝时按 reset_stream/invalid_batch/identity_conflict 三种策略恢复或隔离）；reload 后 `RetainServices` 清理已删除服务计数；Stop 时最终 flush。

## 7. 现有测试覆盖

**主模块根包**

- `config_identity_test.go`：Addr 必填（含空白串）；`ApplyEnvConfig` 从 env 引导、保留已存字段（http/tls/socks）、env 为空的幂等。覆盖 Q2/Q3 的 happy path，但**没有**字段范围/组合校验测试（代码里也没有该逻辑）。
- `coredump_test.go`：core 文件清理只删 ET_CORE ELF 且名字匹配 `core[.N]`；`disableCoreDumps` 的 RLIMIT_CORE=0 被子进程继承（非 Windows）。
- 运行方式：无 build tag；`go test ./...`（CI：`scripts/ci-check.sh` = x 模块 vet/test + 主模块 vet/test + 全量 build）。

**x/service 测试**

- `global_traffic_manager_test.go`：缓存条目增删/保留；`collectAndReport` 用注入的 `reportDo` 桩验证报文内容与过期条目清理。
- `service_final_traffic_test.go`：`Serve` 结束时的 FlushTraffic 交接——unregister/Close 时在途连接流量不丢不重（复用单例 manager、停 ticker）。
- `traffic_reporter_test.go`：上报 URL 候选（https 优先/归一化）、https→http 回退、preferred URL 记忆、配置上报不覆盖磁盘新配置。
- `traffic_spool_test.go`：跨重启重试同一批次、ACK 丢失恢复、拒绝隔离等（spool 用临时目录 + 桩 reportDo）。
- 运行方式：无 build tag，无环境变量；`cd go-gost/x && go test ./...`（本次全绿）。

**x/socket 测试**（`websocket_reporter_test.go`、`service_test.go` 等 14 个文件）：URL 候选安全（secret 不进 URL）、回退顺序、升级/回退脚本顺序与身份、update 失败回滚、跳过未变更服务、批量创建失败释放端口、host_facts/rotate_secret/release_signature/tcpPing/tuning/uninstall 等；全部无外部依赖（注入 `wsDial`/`reportDo`）。

**tests/lifecycle**（`//go:build linux || darwin`，`-short` 跳过，默认 `go test ./...` 会跑）

- `lifecycle_test.go`：**构建真实 agent 二进制**；假面板（httptest + gorilla/websocket）+ `config.json` + **FIFO 充当 gost.json** 卡住初始解析，验证：启动期面板命令不被覆盖、成功后持久化、SIGHUP 坏配置回滚不丢 listener、辅助 listener 失败回滚、SIGTERM 后端口全部释放、坏配置启动必退出。
- `panel_delivery_test.go`：模拟面板全套下发（chains/connector+dialer elyrax、tcp/udp 转发服务、elyrax relay、限流器），验证解析、注册、运行、持久化与关停。
- 依赖：仅 127.0.0.1 随机端口 + 本地构建，无外网。

**tests/repro**（无 build tag，默认运行）：构建 `e2e` 二进制，按 `entry.json`（入口服务 127.0.0.1:48174，elyrax chain 到 relay）+ `relay.json`（elyrax relay 127.0.0.1:10002）启动两个进程，32 并发 × 64 次 × 32KiB 写流量压测数据面；丢弃服务器监听 127.0.0.1:15201。

**e2e/main.go**：独立 runner，`-C gost.json` 加载面板同构配置，`loader.Load` + 逐个 `go svc.Serve()`，等 SIGINT/SIGTERM 后直接退出（不关服务）；纯数据面 E2E 载体。

## 8. 与整改计划描述的差异

（整改计划文档不在工作区内，以下按 7 个验证问题的普遍预期对照）

1. **Profiling**：`_ "net/http/pprof"` 确认存在；默认 `:6060` 全网卡 + DefaultServeMux 确认；关闭用 `Close()` 而非 `Shutdown()`（无优雅排空/无超时）。默认配置不开启（仅 `GOST_PROFILING` env 或面板下发 gost.json 的 `profiling` 节）——与"默认开启"类描述**不符**；但**无鉴权 + 全网卡**的安全风险确认成立。
2. **配置校验**：确认 LoadConfig 只校验 Addr；无任何 `Validate` 方法；Http/Tls/Socks 是 0/1 开关（非端口），无范围检查；BackupAddrs 仅 WS reporter 消费（HTTP 上报不用）——若整改计划假设 BackupAddrs 用于 HTTP 上报则**不符**。
3. **原子写入**：确认 ApplyEnvConfig 直接 `os.WriteFile` 覆盖（0600、无 temp+rename）；同文件 `updateLocalConfigJSON` 用 0644，**权限不一致是新增发现**；`persistConfigSecret` 同样非原子。代码库内已有可复用的原子写范式（traffic_spool/persist.go）。
4. **生命周期**：确认 `go svc.Serve()` 裸启、错误丢弃；Stop = Unregister+FlushTraffic，无 Serve 返回等待/超时；registry Unregister 会 Close；geoUpdater goroutine 无退出机制；GlobalTrafficManager 为 sync.Once 单例且被 reload 复用（`RetainServices`）——改造必须兼容 Reload 的全量 Unregister/重建 + `p.run` 重启契约。
5. **日志**：确认默认 logrus→stderr、Info、JSON；lumberjack 存在但仅"文件路径 + rotation"时启用；级别来自 `log.level` 或 `GOST_LOGGER_LEVEL`；大量 fmt.Printf 走 stdout，systemd 丢弃 stdout 时运维可见性全失。
6. **监控**：指标全集见第 6 节；GlobalTrafficManager 管流量累积/可靠上报/spool/遥测。
7. **测试**：覆盖与运行方式见第 7 节；lifecycle/repro 是真实二进制级 E2E，其余为桩注入单测；无外网依赖。

## 9. 实施建议清单（含兼容性风险）

### 9.1 Config.Validate 设计

- 在 `config.go` 增加 `func (c *Config) Validate() error`（或独立 `validateConfig`），`LoadConfig` 与 `ApplyEnvConfig`（写盘前）调用。检查项：
  - `Addr`：必填 + `net.SplitHostPort` 可解析（容忍 `scheme://` 前缀复用 `normalizeReportAddress` 语义）。
  - `Http/Tls/Socks ∈ {0,1}`。
  - `Secret`：空值至少告警（当前空 secret = 明文传输）；是否硬拒绝需与面板约定。
  - `Bootstrap`：TrimSpace；与 Secret 同时为空时告警。
  - `BackupAddrs`：逐个解析、去重、剔除等于主 Addr 的条目。
- **兼容性风险（高）**：存量节点可能存在 `http/tls/socks` 非 0/1、空 secret 等"脏值"；校验过严会导致升级后启动即死（`main.go:47` exit(1)）。建议分级：格式错误（端口/地址）→ 硬错误；语义警告（0/1、空 secret）→ 打日志并归一化（钳位到 0/1），先落地观察再收紧。面板侧下发 config.json 时必须能容忍新增校验错误信息。

### 9.2 原子写实现要点

- 抽一个共享 helper（如 `writeFileAtomic(path string, data []byte, perm os.FileMode)`），完全照搬 `x/service/traffic_spool.go:89-121` 范式：同目录 `os.CreateTemp` → `Chmod(0600)` → Write → `Sync()` → Close → `os.Rename` → **目录 `Sync()`**。
- 三处收敛：`ApplyEnvConfig`（0600）、`updateLocalConfigJSON`（改为 0600，**修复 0644 漂移**）、`persistConfigSecret`（0600）。
- 序列化前在内存中做 JSON round-trip 校验，杜绝写入非法 JSON。
- **兼容性风险（低）**：rename 原子替换对运行中进程透明；无 inotify 消费者；systemd/Alpine/容器环境均支持同目录 rename。注意 Windows 不适用 rename-over-open-file，但本产品运行面为 Linux（systemd/OpenRC/容器），可接受。

### 9.3 服务生命周期改造方案（必须兼容 Reload）

- **错误可见性（低风险）**：`program.go:113-118` 改为
  `go func(){ if err := svc.Serve(); err != nil && !errors.Is(err, net.ErrClosed) { logger...Errorf("service %s serve: %v", name, err) } }()`；x/socket/service.go 各启动点同样处理。
- **停止等待（中风险）**：在 `program` 增加 `serveDone map[string]chan struct{}`（或 sync.WaitGroup），`p.run` 每次调用**重建**该 map（reload 会反复调 run，旧 channel 不清理会泄漏）；Stop 顺序保持：Unregister(Close)+FlushTraffic → `select` 等全部 done 或 5s 超时 → 最后 `GetGlobalTrafficManager().Stop()`。这样尾部流量在最终 flush 前落账。
  - **兼容性**：ServiceRegistry 全局单例语义不动（Reload 的回滚仍靠 Unregister+重建）；等待时**不得持 `config.LockMutation()`**（Stop 里现在是在 lock 内 stopRuntime；等待要移到 unlock 之后或拆两段），避免与命令队列（`routeCommand` 里 mutation 命令也拿同一把锁）互相卡死。
  - `defaultService.Serve` 的 `wg.Wait()` 无超时：handler 关闭失败可能永久阻塞；建议给 Wait 加超时（如 5s）并在超时时记日志，或仅在 Stop 侧限时而不改 Serve（改动面更小）。
- **metrics/profiling 优雅关闭（低风险）**：`stopRuntime` 中对 `*http.Server` 用带超时 `Shutdown(ctx)`（1-3s）替代 `Close()`；Profiling 改独立 mux（见 9.4）后 Shutdown 安全。reload 路径（`program.go:120-122,146-153`）同样受益。
- **geoUpdater 可停止（低风险，可后置）**：给 `startGeoUpdater` 传 ctx 或把循环放进可 cancel 的 manager 级 context（`kernel.Default().Shutdown()` 时 cancel），消除唯一"无法退出"的常驻 goroutine。
- **GlobalTrafficManager 单例（勿动 sync.Once 语义）**：reload 复用依赖它，改造只增不改；如需可重启语义，另建实例管理而非改 Once。

### 9.4 Profiling 改造要点

- 保留空白导入（pprof handler 需要注册），但改为**显式 mux**：`mux := http.NewServeMux(); mux.Handle("/debug/pprof/", http.DefaultServeMux)`（或逐个注册），`&http.Server{Handler: mux}`——不污染全局 DefaultServeMux，后续若加鉴权/健康检查也更干净。
- 默认地址 `:6060` → `127.0.0.1:6060`（或仅当显式配置 `0.0.0.0` 才对外）。
- 关闭改带超时 `Shutdown`（见 9.3）。
- **兼容性风险（中）**：任何现有节点若依赖远程 pprof 会被收紧；`GOST_PROFILING` 环境变量与面板下发的 `profiling` 节必须继续生效（绑定地址从 cfg.Addr 读取，仅默认值变化）。当前未启用任何鉴权——若面板允许下发 profiling 节，等于远程任意读取 heap/goroutine，建议评估是否默认拒绝面板下发该节。

---

## 附：关键行号速查

| 事实 | 位置 |
|---|---|
| pprof 空白导入 | `main.go:7` |
| Profiling 启用/默认地址/mux | `program.go:154-178` |
| Profiling 关闭（Close 非 Shutdown） | `program.go:215-223` |
| GOST_PROFILING 注入 | `x/config/parsing/parser/parser.go:69-73` |
| LoadConfig 仅校验 Addr | `config.go:46-52` |
| ApplyEnvConfig 直接 WriteFile(0600) | `config.go:81-85` |
| updateLocalConfigJSON WriteFile(0644) | `x/socket/websocket_reporter.go:1754-1758` |
| persistConfigSecret WriteFile(0600) | `x/socket/websocket_reporter.go:2635` |
| BackupAddrs 唯一消费方 | `x/socket/websocket_reporter.go:353-383` |
| 服务裸启 Serve、错误丢弃 | `program.go:113-118` |
| Stop 顺序（无等待/无超时） | `program.go:184-224` |
| registry Unregister 会 Close | `x/registry/registry.go:74-81` |
| defaultService Close / Serve defer(wg.Wait 无超时) | `x/service/service.go:188-212,333-341` |
| Reload 依赖全量 Unregister+重建 | `x/config/loader/loader.go:54-68,266-294` |
| geoUpdater 无退出机制 | `x/kernel/geodata.go:47-58` |
| GlobalTrafficManager sync.Once + Stop | `x/service/global_traffic_manager.go:38-53,248-262` |
| go-svc Run 信号处理 | `go-svc@v1.2.1/svc_common.go`（Run） |
| logger 默认 stderr/Info/JSON | `x/logger/logger.go:50-95` |
| lumberjack 仅 rotation+路径时启用 | `x/config/parsing/logger/parse.go:34-51` |
| 指标全集 | `x/metrics/metrics.go:9-28` |
| 原子写范式（可复用） | `x/service/traffic_spool.go:89-121`、`x/config/persist.go:66-91` |
