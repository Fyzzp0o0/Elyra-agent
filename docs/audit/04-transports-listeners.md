# 04 传输层(TCP/QUIC/WS/UDP)与监听器/连接生命周期审计
> ⚠️ **修复前基线声明**(2026-12-16 补注):本文撰写于 ElyraX 整改(commit 4df8b2d,agent-v5.17.0)完成之前,文中行号已随整改重写失效;D1-D7 等缺陷的**修复状态以 docs/audit/00-index.md 为准**(已逐项回代码验证落地,见治理工作区 evidence/crosscheck/cc-03)。

- 审计对象:Elyra-agent 仓库 go-gost/x(Go,GOST v3 衍生)
- 审计方式:只读代码审计 + 定向 grep + `go test`(未修改任何文件)
- 测试验证:`cd go-gost/x && go test ./listener/... ./dialer/... ./chain/... ./connector/... ./observer/stats/... ./metrics/...` 全部通过
- 范围事实:本树 listener 仅 `tcp`/`udp`/`elyrax` 三个实现(原版 GOST 的 tls/ws/quic/redirect/tun/tap/rtcp/rudp/mtcp 监听器已不存在);QUIC/WS/WSS 由 `elyrax` 监听器/拨号器按 metadata(`quic`,`ws=ws|wss`)统一承载;`rtcp`/`rudp` 仅保留为 handler 别名(`x/handler/forward/remote/handler.go:34-35`)。dialer 仅 `tcp`/`elyrax`;connector 为 direct/virtual/tcp/forward/relay/sni。

## 1. Dial 超时

### 事实
- 拨号链路的 ctx 超时由 **service→handler 的 Router** 统一施加:`x/chain/router.go:28-30`(`NewRouter` 默认 `Timeout=15s`)、`router.go:93-97`(每次尝试 `context.WithTimeout(ctx, r.options.Timeout)`)、`router.go:84-87`(`count = Retries+1`,默认 1 次)。超时来源:`x/config/parsing/service/parse.go:147`(metadata `dialTimeout`)+ `parse.go:169-177/313-323`(listener/handler 两套 Router;handler 侧带 `RetriesRouterOption(cfg.Handler.Retries)`)。
- `x/chain/route.go:188-298`:`chainRoute.connect` 全程 ctx 驱动;`defaultRoute.Dial`(route.go:32-48)→ `x/internal/net/dialer/dialer.go:34-112`,`dialOnce` 用 `net.Dialer{}.DialContext(ctx,...)`(dialer.go:157-179),受 ctx 约束,但 **未设 `Timeout` 字段**。
- `x/chain/transport.go:35-53`:Transport.Dial 原样传递 ctx,无额外默认超时。
- `x/dialer/tcp/dialer.go:37-47`:透传 `options.Dialer.Dial(ctx,...)`,无自带超时(依赖上游 ctx)。
- `x/dialer/elyrax/dialer.go`:`dialTCP` 握手设 5s deadline 后清除(dialer.go:128-134);`dialQUIC`→ `codec.DialQUIC` 用 `quic.DialAddr(ctx)` + 5s 流握手 deadline(`x/internal/elyrax/quic.go:61-77`);`dialWS`→ `codec.DialWS`(`x/internal/elyrax/ws.go:24-55`)。
- `x/internal/net/dialer/dialer.go:19`:`DefaultTimeout = 10*time.Second` 常量**全仓无引用(死常量)**。
- WebSocket 面板通道:`x/socket/websocket_reporter.go:385-386`(`HandshakeTimeout=10s`/候选地址逐个试,`websocket_reporter.go:506-533`)。

### 风险
- **R1(高)wss 拨号不绑 ctx**:`x/internal/elyrax/ws.go:29` `tls.DialWithDialer(nd,"tcp",...)` 无 ctx 参数,TCP 建连与 TLS 握手可越过 Router 15s 超时(黑洞对端时挂到 OS 级 TCP 超时)。ws 明文路径 `ws.Upgrade` 也无 deadline(`ws.go:41`,5s deadline 只在升级完成后才设),握手期不可中断。
- **R2(中)默认超时仅靠 Router**:dialTimeout metadata 未配置时 Router 默认 15s 成立;但任何绕过 Router 直接调 dialer 的路径(如 elyrax 连接池 `buildPoolConn` 用 `context.Background()`,`x/dialer/elyrax/pool.go:128`)无超时兜底。

## 2. Listen 失败处理 / 监听器恢复

### 事实
- TCP:`x/listener/tcp/listener.go:59-62` `net.ListenConfig.Listen` 失败直接返回给 `ParseService` → `LoadStartup` 跳过并记录该服务、`Reload` 失败即整体回滚旧配置(`x/config/loader/loader.go:41-47,54-68`)。**无重试/退避**。
- UDP:`x/listener/udp/listener.go:60-63` 同样一次性;`x/internal/net/udp/listener.go:64-91` `listenLoop` 在 `ReadFrom` 出错时向 `errChan` 投递一次错误并**永久退出——无重建循环、无退避**。错误经 `Accept`(listener.go:50-62)冒泡到 `service.Serve`,非 Temporary 错误即退出服务(`x/service/service.go:236-242`),`go-gost/program.go:116` 忽略 `Serve()` 返回值,**服务不会自愈,只能靠 reload**。
- `service.Serve` 对 Temporary accept 错误有指数退避:1s 起翻倍、封顶 5s(`service.go:214-234`)。
- elyrax:`x/listener/elyrax/listener.go:82-93` TCP listen 一次性;QUIC(UDP)绑定有后台重试 `serveQUICWithRetry`(listener.go:100-127):300ms 起指数退避、封顶 15s、**无尝试上限**,设计目的是容忍重建时 UDP 端口残留。`acceptLoop` 遇任意 Accept 错误且未 done 时**整体 Close 自己**(listener.go:166-175),监听器直接死亡、无重建。
- reload 顺序:`x/config/loader/loader.go:266-268` 先 Unregister(关旧服务/旧监听器)再建新监听器,端口冲突窗口小;失败回滚会重放旧配置。

### 风险
- **R3(高)UDP 监听器无重建**:udp listenLoop 一次 `ReadFrom` 错误即永久死亡,且错误不被视为 Temporary(service 直接退出),与"监听器恢复机制"整改目标不符。
- **R4(中)elyrax acceptLoop 自杀**:TCP 侧瞬态 accept 错误(EMFILE 等)会触发 `l.Close()`,杀死整个监听器(含 QUIC 侧),无恢复。
- **R5(中)QUIC 重试 sleep 不可中断**:`time.Sleep(delay)` 最长 15s 不响应 `l.done`(listener.go:111),Close 后 goroutine 仍可存活至下一个循环检查点。

## 3. Close 语义

### 事实
- elyrax listener Close:`sync.Once` 幂等、并发安全(`x/listener/elyrax/listener.go:148-164`),双保险关 TCP+UDP+QUIC。
- UDP internal listener Close:`select/default` 判重(`x/internal/net/udp/listener.go:100-110`)——**顺序调用幂等,但两个 goroutine 并发首调可同时过 default 双 `close(closed)` panic**(同模式见 `x/internal/net/udp/pool.go:54-68` connPool.Close)。
- udp `conn.Close` 有 `closeMutex`(listener.go:186-196);`connLimiterConn.Close` 有 `sync.Once`(x/listener/udp/listener.go:138-144);stats 包装 conn Close 有 mutex 且 CurrentConns 只减一次(`x/observer/stats/wrapper/conn.go:54-67`)。
- handler 连接释放:`defer conn.Close()` + `defer cc.Close()`(`x/handler/forward/local/handler.go:80,254`;remote/handler.go:82,283);relayHandler 实现 `Close()` 取消 observe ctx(handler/relay/handler.go:240-245)。
- 泄漏点:`x/listener/elyrax/listener.go:177-190` ws 升级失败与 `handshakeAndDeliver` 握手失败均 `return` 而**未 `raw.Close()`**(依赖 GC finalizer);`x/internal/elyrax/ws.go:136` ping 响应、`Close()` 先发 close 帧再关 raw,写帧可能被对端阻塞。
- chain 生命周期:`Retire()`(优雅排空)/`Close()`(立即释放)分级,`x/chain/chain.go:125-153`、`transport.go:110-137`。

### 风险
- **R6(中)elyrax 握手失败连接未显式关闭**(listener.go:181-185, 195-199):恶意 TCP 连接可低成本制造 fd 持有直到 GC。
- **R7(低)udp listener/connPool Close 并发双关 panic 隐患**(select/default 模式,单线程使用安全)。

## 4. 写入阻塞 / 拷贝循环

### 事实
- 转发拷贝:`x/internal/net/transport.go:20-43` 双 goroutine `CopyBuffer`(64KB bufpool),**不设任何 deadline**;先完成方向报错后,另一方向最多等 `drainGrace=30s`(transport.go:18)再返回;返回后由 handler 的 defer Close 关闭双端解除剩余 goroutine 阻塞(所以单连接最长滞留 ≈30s,goroutine 不泄漏,但依赖 handler 一定 Close)。
- 慢客户端:`handler/forward/local` 开启 sniffing 时若未配 `sniffing.timeout`,**不设读 deadline**(local/handler.go:128-131;`x/handler/forward/local/metadata.go:47` 无默认值)→ 只连不发数据的客户端可让 handler goroutine + conn 永久挂起;同理 relay handler 有 readTimeout 保护(handler/relay/handler.go:158-167),remote 同 local。
- elyrax 数据面在握手后**清除 deadline**(dialer.go:134、quic.go:77、ws.go:53),无空闲超时。
- **R8(高)服务关闭可永久挂起**:`service.Serve` 的 defer 顺序为 `wg.Wait()`(service.go:212)先于 `cancel()`(service.go:188-194)执行;`service.Close()`(service.go:333-341)只关监听器与 handler,**不关活跃 conn**;只要存在一个 idle/挂起的 handler(如上述慢客户端或对端半死连接),`wg.Wait()` 永等 → reload/SIGHUP/进程退出挂死。`TestServiceFinalTrafficWaitsForHandlersAndSampler` 只覆盖正常结束路径。
- **R9(低)remote handler 忽略 Transport 错误**:`x/handler/forward/remote/handler.go:289` `xnet.Transport(conn, cc)` 返回值被丢弃、随后 `return nil`;local handler 却会 mark 节点并返回错误(local/handler.go:258-265),两处语义不一致。

## 5. 并发状态(共享 map/slice 锁保护)

- 注册表:`x/registry/registry.go:59-61` 基于 `sync.Map`,线程安全;重复注册会 `logger.Default().Fatal`(registry/listener.go 等)。
- service:`Status` 有 RWMutex 保护 state/events(`x/service/status.go:28-72`);`stats` 指针创建后不变。
- hop:`x/hop/hop.go:92-98` 有 RWMutex + stopOnce + periodReload;selector 策略有锁(`x/selector/strategy.go:33-39,92`)。
- elyrax dialer:`pools` 由 `poolsMu` 保护(dialer.go:49-50);hopPool 用 atomic+chan(pool.go:36-38)。
- websocket reporter:`connMutex` 保护 conn/connected/connecting(websocket_reporter.go:200-201);`curBackoff` 仅 run() 单 goroutine 访问。
- stats 计数:全 atomic(`x/observer/stats/stats.go:11-17`)。
- **R10(高)elyrax listener 数据竞争**:`x/listener/elyrax/listener.go:52` 声明了 `mu sync.Mutex` 但**从未使用**;`serveQUICWithRetry` goroutine 无锁写 `l.udpConn/l.quicSrv`(listener.go:123-124),`Close()` 无锁读(156-161)。窗口:Close 早于赋值执行 → goroutine 随后赋值并 return → **QUIC server 永久存活、UDP 端口泄漏**;并发下还有数据竞争(race detector 可检出)。
- **R11(低)udp listener `ln.conn.ReadFrom` 阻塞**于 listenLoop,Close 时靠 conn.Close 解除;errChan 容量 1,仅投递一次错误后退出,语义正确但无重建(见 R3)。

## 6. WS reporter 重连策略

- 常量:`x/socket/websocket_reporter.go:171-182` — `initialBackoff=2s`、`maxBackoff=2min`、jitter ±25%(`backoffWithJitter`,282-286)、读等待 60s、写等待 5s、ping 20s。
- run 循环(websocket_reporter.go:289-335):失败 → 指数翻倍退避(封顶 2min,305-308),成功 → 重置(317);**重试次数无上限**(持续重连是预期行为,有上限退避 + ctx 可取消,合理)。
- connect:`HandshakeTimeout=10s`,主地址+backup_addrs 候选逐个 fallback(370-395,506-533);读/写 deadline 设置 416-423、749;`Stop()` 先 cancel、关 conn、再 Wait(269-280)——若 connect() 正在逐个试候选(每个最多 10s),Stop 最长阻塞 N×10s,可接受但非即时。
- 结论:退避设计合理;无硬重试上限(有界退避补偿)。

## 7. 流量统计(observer/stats 与 metrics wrapper)

- 三层计数,互不重复:
  1. **metrics**(Prometheus 风格,可开关 `xmetrics.IsEnabled()`):listener 层 `WrapListener/WrapConn`(`x/metrics/wrapper/listener.go`、`conn.go:27-65`)按 service+client 计 input/output 字节;UDP 走 WrapPacketConn/WrapUDPConn(conn.go:83-134、143-304)。
  2. **observer/stats**(每服务累计):`stats.WrapListener`(`x/observer/stats/wrapper/listener.go`)在 Accept 层包 `conn`,`Read/Write` 累加 atomic 计数(`x/observer/stats/stats.go:26-47`);Close 幂等且 CurrentConns-1 只发生一次(wrapper/conn.go:54-67)。
  3. **每请求局部统计**:forward/relay handler 用独立 `pStats` 再包一层(wrapper),handler 结束取 Input/Output 写 recorder(local/handler.go:110-121)。
- 归集:`service.observeStats` 每 5s(可配)用 `TakeTraffic()`(Swap 语义,并发安全,stats.go:71-73)把字节转给 `GlobalTrafficManager`,`FlushTraffic` 在 Serve 退出时兜底清账(`x/service/service.go:166-173,376-447`);observe 失败时事件缓存重试(397-402)。
- 结论:计数实现健壮(atomic+swap 交接);**缺点**:字节计入底层 `Read/Write` 返回 n(含错误前已传字节),与 GOST 上游一致。

## 8. 现有测试覆盖清单

已跑通:`go test ./listener/... ./dialer/... ./chain/... ./connector/... ./observer/stats/... ./metrics/...`(全 ok)。

| 包/文件 | 测试 | 覆盖点 |
|---|---|---|
| x/listener/udp/listener_test.go | TestAcceptWithLimitersPreservesPacketConn / TestAcceptAppliesConnLimiterAndReleasesOnClose | limiter 包装、connLimiter 拒绝→closedConn、释放后复用 |
| x/listener/elyrax/relay_upload_test.go | TestRelayUploadStream | 中继上行流(非监听器生命周期) |
| x/listener/tcp | **无测试** | — |
| x/dialer/elyrax | dialer_test(roundtrip/wrongRoute)、quic_test、ws_test(ws/wss)、oversize_write_test、pool_test(7 项:元数据/预建取用/死链回退/突发回退/闲置回收/即时补建/预热)、chain_e2e_test(三跳/错密钥) | 拨号与池逻辑较全 |
| x/dialer/tcp | **无测试** | — |
| x/chain | transport_test(TestTransportCopyReturnsIndependentTransport)、chain_test(共享/自有 hop 生命周期) | Copy 独立性、Retire/Close |
| x/internal/net/transport_test.go | TestTransportHalfClose | 半关闭排空 |
| x/observer/stats/stats_test.go | TakeTraffic 保留其余计数/并发不丢字节 | 原子交接 |
| x/observer/stats/wrapper、x/metrics/wrapper | **无测试** | — |
| x/service | service_final_traffic_test(正常路径 drain)、global_traffic_manager、traffic_reporter、traffic_spool | 正常关闭清账,不覆盖挂起 handler |
| x/socket | tcp_ping_queue_test(6)、traceroute_test(6)、websocket_reporter_test/iface_test、tuning 系列 | 探测队列、traceroute、reporter 接口 |

## 测试缺口与建议新增测试

1. **udp listenLoop 错误路径**(`x/internal/net/udp/listener_test.go` 新增):
   - `TestListenerListenLoopErrorSurfacesOnce`:关闭底层 PacketConn 后 Accept 恰好返回一次错误、后续 Accept 返回 ErrClosed;验证无重建(当前行为固化)或作为整改后的行为对照。
   - `TestListenerConcurrentCloseIdempotent` / `TestConnPoolConcurrentClose`:并发 Close 不应 panic(暴露 R7)。
2. **service 关闭语义**(`x/service/service_final_traffic_test.go` 或新文件):
   - `TestServiceCloseDoesNotHangOnIdleConnection`:用不写数据的 TCP 客户端占住 handler(sniffing 未配超时),Close 后断言 Serve 在限时内返回/给出可观测行为(暴露 R8,建议配套整改:Close 时 cancel ctx 或对活跃 conn 设 deadline)。
3. **elyrax 监听器生命周期**(`x/listener/elyrax/listener_test.go` 新建):
   - `TestListenerCloseRacesQUICServe`:Init 后立刻 Close,多轮 race detector 跑,断言无 goroutine 泄漏、UDP 端口最终释放(暴露 R10);
   - `TestQUICBindRetryRecoversAfterPortConflict`:先占 UDP 端口再释放,断言重试自愈且 done 可停止(validate R5);
   - `TestHandshakeFailureClosesRawConn`:握手失败/ws 升级失败路径验证 raw 被关闭(R6)。
4. **wss 拨号超时**(`x/dialer/elyrax/ws_test.go` 扩展):
   - `TestWSSDialHonorsContextDeadline`:对端 accept 后不完成 TLS 握手,验证 DialWS 在 ctx 超时内返回(暴露 R1,建议整改:改用 `tls.Dialer`/`DialContext`,ws 升级加 deadline)。
5. **handler 重试/转发一致性**(`x/handler/forward/` 新建):
   - `TestTransportErrorMarksNodeAndReturnsErr`:local 已有;补 remote 相同断言(R9 一致性);
   - `TestSniffingWithoutTimeoutBoundedRead`:sniffing 开、`sniffing.timeout=0` 时慢客户端行为(暴露 R8 慢路径)。
6. **metrics/stats wrapper**(`x/metrics/wrapper/conn_test.go`、`x/observer/stats/wrapper/conn_test.go`):
   - 计数正确性(Read n、Write n、错误时仍计已传字节)、Close 幂等只减一次 CurrentConns、`IsEnabled=false` 时返回原 conn。
7. **router 超时/重试**(`x/chain/router_test.go` 新建):
   - 默认 15s、`TimeoutRouterOption` 生效、`Retries` 次数与 `defer cancel` 在循环内累积的行为;`DefaultTimeout` 死常量(R2)是否应接入 `dialOnce`。

## 结论(供整改计划第三章)

传输层整体健壮性中等偏上:拨号 ctx 链路(Router 15s)与握手 deadline、WS reporter 退避、Close 幂等(stats/elyrax)设计到位。**主要缺口集中在监听器恢复与关闭路径**:UDP 无重建(R3)、elyrax acceptLoop 自杀(R4)、QUIC 重试与 Close 竞争(R10/R5)、握手失败不关连接(R6)、服务关闭被挂起 handler 永久阻塞(R8)、wss 拨号不绑 ctx(R1)。以上均有明确文件:行号与可复现测试建议。
