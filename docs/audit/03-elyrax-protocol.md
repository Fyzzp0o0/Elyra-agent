# ElyraX 协议实现与连接池审计报告
> ⚠️ **修复前基线声明**(2026-12-16 补注):本文撰写于 ElyraX 整改(commit 4df8b2d,agent-v5.17.0)完成之前,文中行号已随整改重写失效;D1-D7 等缺陷的**修复状态以 docs/audit/00-index.md 为准**(已逐项回代码验证落地,见治理工作区 evidence/crosscheck/cc-03)。

> 审计范围:`go-gost/x/internal/elyrax/`(协议核心)、`go-gost/x/dialer/elyrax/`(发起方+连接池)、
> `go-gost/x/listener/elyrax/`(响应方监听器)、`go-gost/x/connector/relay/` 与 `go-gost/x/handler/relay/`(数据面中继)、
> `go-gost/x/socket/websocket_reporter.go`(控制面)。
> 方法:只读代码审计 + 定向测试运行(`go test -run`、`-race`、`-overlay` 注入临时测试文件验证疑似缺陷,仓库文件未改动)。
> 所有行号以审计时的 checkout 为准。

---

## 1. 帧协议规格(字段级)

### 1.1 分层

```
载体:TCP | WebSocket(binary 帧流) | WSS(TLS 外壳) | QUIC 流
  └─ 握手:Noise IKpsk2,2 条定长消息(160B / 112B)
  └─ 帧流:[8B 计数器 | 2B 明文长度 | 密文 || 16B tag]   (重复)
  └─ 帧内明文:[1B 帧类型 | 数据]
  └─ 上层:gost relay 协议(默认)
```

### 1.2 帧格式(`frame.go:32`、`Seal` `frame.go:81-99`)

| 偏移 | 字段 | 编码 |
|---|---|---|
| 0..8 | 计数器 | 8B **小端** uint64,每方向从 0 递增 |
| 8..10 | 明文长度 | 2B **小端** uint16,= 帧类型字节 + 数据的总长 |
| 10.. | 密文 | ChaCha20-Poly1305 密文(与明文等长) |
| 末 16B | tag | Poly1305 认证标签 |

- nonce(96 bit)= `0x00000000 || LE64(计数器)`(WireGuard 同款,`frame.go:87-88`)。
- AEAD = ChaCha20-Poly1305(`aead.go:9-11`),12B nonce / 16B tag(`handshake.go:20-24`)。
- 读取流程:`conn.go:257-275 readFrame` → 读 10B 帧头 → `Session.UnmaskHeader`(obfs 开启时解密混淆)→ 按明文长度读 `plainLen+16` 字节 → `Session.Open` 解密+防重放。

### 1.3 帧类型枚举

| 类型 | 名称 | 常量位置 | 载体 | 处理 |
|---|---|---|---|---|
| 0x00 | 数据帧 | `FrameData` frame.go:18 | 流 | 交上层(默认 relay) |
| 0x01 | 探测帧 | `FrameProbe` frame.go:19 | 流 | `conn.go:214-220` 回 0x02(回显 8B 毫秒时间戳) |
| 0x02 | 探测应答帧 | `FrameReply` frame.go:20 | 流 | `conn.go:225-234` 更新 RTT/探活 |
| 0x04 | 填充数据帧 | `FramePadded` shape.go:15 | 流(仅整形) | `conn.go:221-222` unshape 还原 |
| 0x05 | 空闲保持帧 | `FramePad` shape.go:16 | 流(仅整形) | 丢弃 |
| 0x06 | 掉包窗口探测数据报 | `FrameWinProbe` dropwindow.go:20 | QUIC DATAGRAM | `startWinEcho` 回 0x07 |
| 0x07 | 掉包窗口回显数据报 | `FrameWinEcho` dropwindow.go:21 | QUIC DATAGRAM | 发起端收集统计 |
| 0x08 | 掉包窗口上报(流帧) | `FrameWinReport` dropwindow.go:22 | 流 | `conn.go:238-251` 记日志+遥测 |
| 0x09 | 逐跳状态帧 | `FrameStatus` status.go:15 | 流 | `conn.go:235-237` → `handleStatusFrame` 记录+hop+1 转发 |

数据报 0x06/0x07 布局:`[typ | 2B BE 长度档 | 2B BE 序号 | 填充至长度档]`(`dropwindow.go:45-51`)。
状态帧布局:`[1B hop][4B BE sentBytes][4B BE recvBytes][4B BE rttMs]`(`status.go:21-28`)。
窗口上报布局:`[2B BE low][2B BE high]`(`dropwindow.go:139-141`)。
填充数据帧布局:`[2B BE 原长][数据][随机填充]`(`shape.go:48-67`)。

### 1.4 帧长度上限与解码器行为

- **上限**:2B 长度字段 → 单帧明文 ≤ 0xFFFF(含类型字节),**数据上限 0xFFFE**;写侧 `writeFrame` 按 `maxFramePayload = 0xFFFE` 拆分超长写入(`conn.go:285-309`)。
- 读侧有 `if plainLen > 64*1024 { return nil, errors.New("elyrax: 帧过大") }`(`conn.go:266-268`)——**死代码**:plainLen 来自 uint16,永远 ≤ 65535 < 65536,该分支不可达。
- 非法长度:声明长度与实际密文体长度不符 → `Open` 返回「帧长度字段不符」(`frame.go:131-134`);帧 < 10+16 → 「帧过短」(`frame.go:119-121`)。
- **未知类型不拒绝**:`handlePlain` 的 `default` 分支(`conn.go:252-254`)把任何未识别类型字节(如 0x03,以及误入流载体的 0x06/0x07)当作数据帧透传给上层,无错误、无遥测。
- **fuzz 测试:无**。`internal/elyrax`、`dialer/elyrax`、`listener/elyrax`、`handler/relay`、`connector/relay` 均无任何 `Fuzz*` 函数(grep 全库确认)。

### 1.5 防重放窗口(`frame.go:176-206`)

每方向独立滑动窗口 1024 帧(`ReplayWindowSize` frame.go:30):`check` 拒绝 `c+1024 <= max`(过旧)与窗口内重复;`mark` 记录并剪枝。认证失败不计入窗口(`Open` 先 check、认证失败直接返回,`frame.go:137-141`)。

### 1.6 密钥轮换(`frame.go:154-174`)

每方向独立,满足任一即在该方向**下一帧前**轮换:已处理 ≥ 1 GiB 明文(`RekeyBytes` frame.go:23)或空闲 ≥ 30 分钟(`IdleRekeyAfter` frame.go:27)。新密钥 = `HKDF-SHA256(旧密钥, "", info="elyrax-rekey")` 前 32B,计数器归零。触发条件对称,无需协商。

### 1.7 发现的缺陷(已用 overlay 测试逐条复现)

- **[D1·严重] rekey 与防重放窗口冲突,轮换即断链。** `rollKey` 将计数器归零(`frame.go:162/170`)但**不重置 `recvWindow`**;接收侧 `Open` 先做窗口检查(`frame.go:125-127`)再轮换。此前窗口 `max ≥ 1024` 时,轮换后首帧计数器 0..N 满足 `c+1024 <= w.max` → 被判 `ErrReplay`。即:任一方向传输 ≥ 1 GiB(或空闲 30 分钟且此前该方向帧数 > 1024)后,该方向下一帧必被拒,连接死亡。现有 `TestRekeyKeepsLink`(frame_test.go:106)用**全新会话**(窗口 max=0)测轮换,未覆盖真实场景。已用 overlay 测试复现:2000 帧后推满字节预算,Seal/Open「after-rekey」→ `elyrax: 重放帧被丢弃`。
- **[D2·高危] 短探测帧导致 slice 越界 panic。** `handlePlain` 对 0x01/0x02 帧无长度校验:1 字节帧 `[0x01]` 触发 `plain[1:9]` → `slice bounds out of range [:9] with capacity 1`(`conn.go:214-220`、`226`;`Ping` 内 `conn.go:346` 同)。panic 发生在读协程(生产为 `xnet.Transport` copy 协程),无 recover → **进程崩溃**。已复现。任何持有隧道 secret 的节点(或实现 bug 的合法节点)可借此打崩对端;握手有认证,外部不可达,但属于"已认证节点可致崩溃"类。0x08/0x09 有长度保护(≥5 / ≥14),0x01/0x02 缺失。
- **[D3·高危] 整形 × 超长写入 → 流损坏并挂死。** `shapeWrite` → `shapePayload`(≤1460 桶;超过时 target=原长+2 不填充)→ `writeFrame` 对 >0xFFFE 的填充帧按字节**硬拆**成多帧(`conn.go:296-304`);接收侧对每个分片独立 `unshapePayload`(`conn.go:221-222`),把续片的**数据前 2 字节当成长度前缀**(`shape.go:70-79`)→ 数据截断/错位,读侧 `io.ReadFull` 永远等不到缺失字节 → **读方挂死**。触发条件:`elyrax.shape=true` 且单次 `Write > 0xFFFD` 字节——生产 relay 连接器 nodelay=false 时把请求头(15B)与首块 64KB 合并成 65551B 单次写,正好命中;面板配置(`go-gost/tests/lifecycle/panel_delivery_test.go:66`)确实同时下发 `elyrax.shape:true` 与 connector relay。已用 overlay 测试(shape + net.Pipe 写 0xFFFE+64B)复现:测试挂死。现有 `TestShapePaddedRoundTrip` 只测 ≤3000B,`TestOversizeWriteSplit` 未开整形。
- **[D4·低] 读侧 64KB 上限检查死代码**(见 1.4)。
- **[D5·中] 未知帧类型静默当数据帧**(见 1.4),版本门控缺失,后续帧类型扩展无兼容护栏。
- **[D6·低] `BuildPayload` 不截断 route**:route > 27B 时字节溢出到 token 区(`conn.go:73-80`),服务端解析后拒绝(rlen>27,`conn.go:87`),发起侧本地不校验;两侧行为不对称。PROTOCOL.md 规定 route ≤ 27B。

---

## 2. 认证 / 密钥链事实描述

### 2.1 PSK 来源与存储

- 面板通过控制面 WS 下发 chain 配置,metadata `elyrax.secret` = **32 字节 hex 字符串**(`dialer.go:64-75`、`listener.go:66-77`;生产示例见 `go-gost/tests/lifecycle/panel_delivery_test.go:63`)。逐跳独立 secret。
- 运行期仅存在于内存(metadata → `elyraxDialer.secret []byte` / `elyraxListener.secret []byte`);仓库无落盘缓存路径。
- 控制面 secret 独立:agent 主配置 `config.json` 的 `secret`(或 `ELYRA_AGENT_SECRET` 环境变量,`go-gost/config.go:15,61-78`)用于面板 WS 通道的 AES-256-GCM(见 §5),与数据面 `elyrax.secret` 是两套密钥。

### 2.2 密钥派生链(`handshake.go`、`conn.go`)

```
secret(32B,面板下发)
├─ psk            = SHA256(secret || "elyrax-psk")            (handshake.go:145-147)
├─ 响应方静态私钥  = SHA256(secret || "elyrax-static")          (conn.go:25-31, X25519 自动 clamp)
│   └─ 响应方静态公钥 = X25519(静态私钥, basepoint)             (conn.go:33-41)
└─ 发起方静态密钥  = 每条连接新生成,不持久                       (conn.go:151 GenerateKey)
```

- **节点身份与认证绑定**:所有持有同一 secret 的节点派生出同一个响应方静态密钥 → 任一持有 secret 的节点都能充当响应方(负载均衡友好);威胁模型 §3 明确此代价:secret 泄露 = 该跳全权接管(解密/仿冒/注入)。节点本身无独立身份证书,身份 == secret 持有。
- 握手协议名:`Noise_IKpsk2_25519_ChaChaPoly_SHA256`(`handshake.go:26`)。msg1(160B)= `e_pub(32) || EncryptAndHash(s_pub_i)(48) || EncryptAndHash(payload)(80)`;msg2(112B)= `e_pub(32) || EncryptAndHash(payload)(80)`。psk 在 msg2 末尾 `MixKeyAndHash`(`handshake.go:221/302`)——因此 PSK 不匹配只在发起方 finish 时暴露(`ErrPSKMismatch`,handshake.go:129)。
- 会话密钥:Noise `Split` 后 `HKDF(ck,"")` 输出 k1/k2,发起方 send=k1/recv=k2,响应方相反(`handshake.go:120-126`)。
- 握手载荷 64B 定长:`[1B version=0x01][4B BE route 长度][route ≤27B][填充至 32][32B token]`(`conn.go:71-93`)。token 为"自适应时代遗留",仅回传保存不参与配对(PROTOCOL.md §3.1)。
- obfs 密钥:`HKDF(会话方向密钥,"",info="elyrax-obfs")` 派生 ChaCha20 流密钥,每帧 XOR 10B 帧头,位置随帧序推进(`obfs.go:44-52`),与 AEAD 轮换互相独立。
- 正确性锚点:golden 向量测试对照 Cacophony 官方 IKpsk2 向量逐字节验证(`golden_test.go`)。

### 2.3 重放保护

`replayWindow`(`frame.go:176-206`):1024 帧滑动窗口 + `seen` map;窗口外/重复帧拒收(`ErrReplay`,frame.go:103)。**缺陷 D1 使窗口与 rekey 互相冲突**(见 §1.7)。

### 2.4 握手失败资源释放

- 发起方:`DialElyraX`/`dialTCP`/`DialWS`/`DialQUIC` 每个错误分支都 `raw.Close()`/`sc.Close()`(`conn.go:147-180`、`dialer.go:128-134`、`ws.go:46-53`、`quic.go:70-77`);QUIC 关闭流同时关闭整条 QUIC 连接(`quic.go:92-97`)。
- 响应方:`NewConn` 每个错误分支 `raw.Close()`(`conn.go:100-133`);listener 侧 `handshakeAndDeliver` 失败仅记日志(`listener.go:193-200`),连接已由 NewConn 关闭,无泄漏。
- **[D7·中] 服务端握手无超时(slowloris)**。客户端握手有 5s deadline(`dialer.go:128`、`ws.go:47`、`quic.go:71`),但服务端 TCP/WS/QUIC 读 msg1 均未设 deadline:TCP `NewConn` 的 `readFull` 可永久阻塞;QUIC acceptLoop 的 10s ctx 只覆盖 `AcceptStream`(`quic.go:129-132`);ws `UpgradeWS` 同样无 deadline。慢连接可无限占住每连接一个 goroutine 与 fd。威胁模型 §3.5 只提 X25519 CPU DoS,未覆盖此挂起 DoS。

---

## 3. 连接池实现与风险点

### 3.1 结构与参数(`pool.go`)

- `hopPool{addr, ch chan net.Conn, size, lastUsed atomic.Int64, wake chan struct{}, filling atomic.Bool}`(`pool.go:32-39`);`d.pools map[string]*hopPool` 按 `secret|route|addr` 分池(`pool.go:46-62`)。
- 常量:`poolDefaultSize=4`、`poolMaxSize=16`、`poolPingTimeout=2s`、`poolRefillWait=2s`(`pool.go:17-22`);`poolHealthTick=30s`、`poolIdleTimeout=10min`(包级 var,注释称"便于测试缩短",`pool.go:25-30`)。
- 启用条件:metadata `elyrax.pool=on`;`shape=true` 时强制关池(`dialer.go:85-87`)。

### 3.2 生命周期

1. **预热**:Init 时若带 `elyrax.pool.addr` 立即 `ensureRefill`(`dialer.go:90-93`)。
2. **取用**(`dialWithPool` `pool.go:82-105`):非阻塞从 ch 取一条 → `validatePooled` 发探测帧验活(2s)→ 成功即交付并 `ensureRefill`;**独占式,用完销毁,永不归还**(`pool.go:13-15` 注释;与 PROTOCOL.md §7 一致)。失效连接 Close 后继续取下一候选;池空回退**新鲜拨号**(`pool.go:97-103`),不再等池。
3. **补建**(`refillLoop.fill` `pool.go:126-140`):后台拨号直到 len(ch)==size;失败固定 `Sleep(2s)` 后重试(**无退避上限**)。
4. **健康检查**(`refillLoop.health` `pool.go:142-178`):每 30s 把池**整体排空**,逐条 Ping 验活(每条最长 2s,串行),存活者放回;空闲超 10min 则全部 Close 并退出循环(自回收)。
5. **唤醒**:每次取用/失效后 `ensureRefill` 通过 `filling` CAS + wake 通道立即回填(`pool.go:110-118`,修复过"整分钟睡眠不补建"的旧缺陷)。

### 3.3 池的入口

`Dialer.Dial`(`dialer.go:99-114`):`useQUIC → dialQUIC`;**`wsMode != "" → dialWS`**;`poolOn → dialWithPool`;否则 `dialTCP`。即 **池只对纯 TCP 生效**。QUIC 即时拨号(与 PROTOCOL.md §7 一致);但 PROTOCOL.md §7 称"池连接只在 tcp/ws 载体预建",**ws 实际不经过池**(见 R2)。`buildPoolConn` 按当前传输选 `dialWS`/`dialTCP`(`pool.go:65-70`)。

### 3.4 风险点(引代码行)

- **[R1·高] 固定 2s 无限重试**:`fill()` 对建连失败只 `Sleep(poolRefillWait)` 继续(`pool.go:129-131`),无指数退避/上限;只要 `lastUsed` 被用户 Dial 持续刷新,后台 loop 就永远每 2s 打一次死地址(每 addr 一条 loop,filling CAS 防重复)。
- **[R2·中] ws+pool 是死路径 / quic+pool 错配**:
  - `Dial` 在 pool 分支前先走 `dialWS`(`dialer.go:107-109`),所以 `ws+pool` 下用户拨号**从不取池**;但 Init 预热仍会 `dialWS` 建满池(`pool.go:66-68`),这些连接只会被 10min 空闲回收——白白建立并每 30s Ping。
  - `pool_test.go:61` "quic 允许池" 期望 poolOn=true,但 quic 拨号不走池;若同时下发 `elyrax.pool.addr`,`buildPoolConn` 会以 **TCP** 向地址预热(quic listener 恰好也绑 TCP 端口,握手能过)但永远无人取用。
- **[R3·中] 健康检查排空窗口与用户取用竞争**:`health()` 排空→逐条 Ping→放回(`pool.go:156-176`),期间并发 `Dial` 看到空池 → 全走新鲜拨号(每 30s 一轮脉冲式新连接);Ping 串行 ×2s 上限,池大时排空周期拉长,放大该窗口。正确性无碍,性能/建连成本有损。
- **[R4·低] pools map 只增不减**:空闲回收只排空连接(`pool.go:144-152`),不删除 `d.pools` 条目;下一跳地址频繁变化时 map 缓慢增长(每地址一个 hopPool+chan)。冷地址重用时复用旧对象,行为正确。
- **[R5·低] 池连接忽略 Dial 选项**:`buildPoolConn` 传 `dialer.DialOptions{}`(`pool.go:66-69`),不继承 `options.Dialer` 等(而 `dialTCP` 使用 `options.Dialer`,`dialer.go:119-124`)——池连接总是直连 TCP,与同 dialer 的非池路径语义不一致。
- **[R6·低] 校验失败/取用中断探帧竞态**:`Ping` 设读 deadline 但不设写 deadline(`conn.go:328`),底层写阻塞时探活可超时后仍挂着;`Ping` 期间若收到数据帧会被静默丢弃(`conn.go:338-344`,`handled==false` 的帧不缓存,与注释"数据帧入缓冲"不符)——独占式设计下概率低,属隐性脚枪。
- **[R7·文档漂移]**:PROTOCOL.md §7 "默认 8 条" vs 代码 `poolDefaultSize=4`;`refillLoop` 注释"once a minute"(`pool.go:121-122`)vs 实际 30s;`dialer.go:98` 注释残留 "(tcp or kcp)"(KCP 已移除)。

### 3.5 锁竞争点

- `d.poolsMu` 仅保护 map 存取(`pool.go:47-49`),不在热路径;
- `hopPool.ch` 是带缓冲 channel,取用/归还无锁;
- 会话层收发方向独立锁(`sendMu/recvMu`,frame.go:40-51),`Conn.writeMu` 串行化全部帧写(含探帧,`conn.go:286-287`);
- `poolsMu` 持有期短,未见明显热点;主要并发风险在 §3.6 的竞态(见下)。

### 3.6 race 检测结果(实测)

- `go test -race ./dialer/elyrax/`:**FAIL**。`TestDialerPoolIdleReap` 修改包级 `poolHealthTick/poolIdleTimeout`(pool_test.go:204)与其它测试遗留的 `refillLoop` goroutine 读取(pool.go:144/180)构成数据竞争——测试代码诱发,但会令 `-race` CI 红。
- `go test -race ./internal/elyrax/`:**FAIL**。**生产代码真实竞态**:`Conn.Close` 无锁写 `c.closed = true`(conn.go:368),状态循环 `isClosed` 持 `c.mu` 读(conn.go:388,调用点 status.go:58)。
- `go test -race ./listener/elyrax/`:**PASS**。

---

## 4. 版本兼容现状

- **无协议版本号/协商机制**。唯一的版本字节是握手载荷 `p[0]=1`(conn.go:75),两侧硬编码校验 `p[0] != 1` 即拒绝(conn.go:83);帧层、obfs/shape 开关均**不协商**,靠两侧 metadata 一致(obfs 不一致 → 首帧认证失败;shape 帧类型自带语义,接收侧无条件 unshape,单侧开启不会错乱)。
- 演进痕迹:包注释"replaces Secure/SecureX"(handshake.go:3、listener.go:2);token 字段标注"自适应时代遗留"(PROTOCOL.md §3.1);`dialer.go:98` 残留 kcp 注释;帧类型 0x04-0x09 为增量扩展(shape/dropwindow/status),类型字节即扩展点,但**无类型版本门控**(D5)。
- PROTOCOL.md 自身:第 8 节"参考实现"之后又接 5.1/5.2/5.3/5.4 节,文档结构错序;§7 与代码在默认池大小、ws 是否入池上不一致(R7)。
- 兼容结论:当前协议为**单版本硬编码**;未来版本号升级必须 flag-day 同时替换两端,载荷 32B 内尚余空间可承载能力位,但代码未使用。建议:载荷 version 字节区分主/次版本、拒绝策略,并在 `handlePlain` 对未知类型改为显式报错+遥测(D5)。

---

## 5. QUIC / WS / Relay 数据面与控制面

### 5.1 载体

- **QUIC**(quic.go):quic-go TLS 1.3,ALPN `elyrax-quic`,服务端每次监听生成自签 P-256 证书、客户端 `InsecureSkipVerify`(quic.go:21-55)——外层 TLS 仅作伪装,安全全由内层 AEAD 承担(威胁模型 §3.4 明确为设计)。DATAGRAM 用于掉包窗口探测(建连后异步 `probeDropWindowAsync`,8s 超时,quic.go:78、dropwindow.go:172-192);流关闭即关闭整条 QUIC 连接(quic.go:92-97)。
- **WS/WSS**(ws.go):gobwas/ws 在裸 TCP 上升级,路径 `/elyrax`;数据面为 binary 帧流(写 `WriteClientBinary/ServerBinary`,读侧吞 ping 回 pong、忽略 pong、**忽略 Close 帧**靠底层读错误退出,ws.go:96-144)。WSS 先套 TLS(同自签证书)。
- **TCP**:直连后 5s 内完成握手(dialer.go:128)。

### 5.2 Relay 数据面角色

- **connector/relay**(发起侧):把 relay 请求写到既有连接;`nodelay=false`(默认)时用 `tcpConn.wbuf` 把请求头与首块数据**合并为一次 Write**(connector/relay/conn.go:39-53)——这是 oversize 拆帧的触发源(见 D3);响应在首次 Read 时排空(conn.go:26-31)。
- **handler/relay**(响应侧):读 relay 请求 → 按 `hop != nil` 走 forward(下一跳)或 connect/bind(出口);connect 成功后把上游 `rawConn` 挂到下游 elyrax 连接的 `ForwardStatusTo`(connect.go:119-121),状态帧沿链 hop+1 上行(handler 的 `Handle` 保留未包装的 `rawConn`,handler.go:132)。入口侧通过 `Conn.LastStatus`/遥测看到整链各跳状态。
- 逐跳链路:每跳一条独立 ElyraX 隧道(各自 secret),本跳解密→读中继头路由→下一跳重新加密(PROTOCOL.md §5)。

### 5.3 控制面 ws(websocket_reporter.go)与数据面 ws 的关系

**完全独立的两条 WS**:
- 数据面 ws:`internal/elyrax/ws.go`,路径 `/elyrax`,承载 ElyraX 帧流,证书自签不校验,密钥来自 `elyrax.secret` metadata。
- 控制面 ws:`socket/websocket_reporter.go`,agent→面板,承载命令/上报 JSON:节点 secret 放握手头 `X-Elyra-Secret`(websocket_reporter.go:215-217,392),负载 AES-256-GCM(密钥 = SHA256(节点 secret),随机 nonce,base64,`internal/util/crypto/aes.go`),响应头支持 secret 轮换(websocket_reporter.go:397-398、2603);jitter 指数退避重连、ping/pong 保活、读命令并发 16/变更队列 256(websocket_reporter.go:180-181、283-317)。面板经它下发 chain/service 配置(含 `elyrax.secret` hex),因此它是数据面 PSK 的**分发通道**——控制面安全决定数据面密钥安全。

### 5.4 监听器恢复(整改计划第三章相关)

- TCP 监听失败直接报错(`listener.go:81-86`);QUIC UDP 绑定失败**后台指数退避重试**(300ms→15s,`listener.go:100-127`),端口一空即自愈(KCP 时代教训)。
- Close 双保险:关 done、TCP ln、`udpConn`、`quicSrv`(`listener.go:148-164`);`QUICServer.Close` 同时关 quic listener 与 socket(quic.go:146-153)。
- **缺口**:重试只覆盖"绑定失败";若 `ServeQUIC` 成功后 acceptLoop 因错误退出(`quic.go:123-128` 直接 return),**无重启机制**,QUIC 侧永久缺失,与绑定重试的"自愈"承诺不一致。另 `acceptLoop` 在 Accept 出错且未 done 时会 `l.Close()` 关闭整个监听器(含 TCP,listener.go:166-176)。

---

## 6. 测试盘点与缺口

### 6.1 现有测试(全部通过 `-count=1`;race 状态见 3.6)

| 文件 | 测什么 |
|---|---|
| internal/elyrax/handshake_test.go | 握手往返、密钥交叉一致、PSK 不匹配(发起方 finish 暴露)、短消息拒绝、PSK 确定性 |
| internal/elyrax/golden_test.go | Cacophony 官方 IKpsk2 向量逐字节比对(消息1/2) |
| internal/elyrax/frame_test.go | 帧往返、重放拒绝、窗口滑出、rekey 保链(**未覆盖窗口非空时 rekey**) |
| internal/elyrax/conn_test.go | 连接往返、错误 secret、跨 Write 大帧边界 |
| internal/elyrax/dropwindow_test.go | 模拟掉包链路:窗口检出、干净路径 |
| internal/elyrax/obfs_test.go | 帧头混淆往返、单侧开启失败、关闭时帧头明文 |
| internal/elyrax/obfs_conn_test.go | 连接级 obfs 往返、256KB 上行拆分×obfs 组合回归 |
| internal/elyrax/shape_test.go | 填充帧往返(≤3000B)、桶长还原单测 |
| internal/elyrax/status_test.go | 状态帧到达上游、hop+1 转发 |
| internal/elyrax/status_chain_test.go | 两级链 hop0/hop1 状态与遥测(obfs 开/关) |
| dialer/elyrax/dialer_test.go | TCP 往返、错误 route 拒绝 |
| dialer/elyrax/pool_test.go | 池 metadata 矩阵(默认4/钳制16/shape 关池)、预建+取用+探活、死池回退、突发回退、空闲回收、即时回填、Init 预热 |
| dialer/elyrax/chain_e2e_test.go | 三跳链 52KB 回显、逐跳错误 secret |
| dialer/elyrax/quic_test.go | QUIC 往返(65551B+200KB,覆盖拆帧) |
| dialer/elyrax/ws_test.go | ws 往返(264KB)、wss 往返(100KB) |
| dialer/elyrax/oversize_write_test.go | TCP 超帧长上限单次写(65551+200KB)拆分完整性 |
| listener/elyrax/relay_upload_test.go | 32 并发 × 2MB 上行,真实 relay connector+handler 管线 |
| socket/websocket_reporter_test.go / iface | 候选 URL 构建、wss→ws 回退、URL 脱敏、升级脚本、容量上报(控制面,未列 crypto 直接单测) |

**fuzz 测试:无**(见 §1.4)。

### 6.2 测试缺口清单 → 建议新增测试

按「文件/函数名/测试点」给出:

**internal/elyrax/rekey_test.go(新文件,回归 D1)**
- `TestRekeyWithNonEmptyReplayWindow` — 先交换 ≥1024 帧,推满字节预算后轮换,断言下一帧能正常解封(当前必失败:ErrReplay)。
- `TestIdleRekeyAfterTraffic` — 同上但走 30min 空闲轮换(注入 lastSend/lastRecv)。
- `TestRekeyMidStreamBothDirections` — 轮换边界两侧各再发多帧,双向一致。
- `TestRekeyNonceSpaceFresh` — 轮换后计数器从 0 且密钥不同,无 nonce 复用。

**internal/elyrax/conn_test.go(回归 D2/D5/D7)**
- `TestShortProbeFrameRejected` / `TestShortReplyFrameRejected` — 1 字节 0x01/0x02 帧必须返回错误而非 panic(当前 panic)。
- `TestUnknownFrameTypePolicy` — 0x03 等未知类型按既定策略处理(建议显式拒绝+遥测)。
- `TestServerHandshakeDeadline` — 客户端连上不发 msg1,断言服务端在 deadline 内关闭(当前无 deadline,需先加)。
- `TestBuildPayloadRouteBounds` — route>27B 的载荷构造/拒绝行为对齐(D6)。

**internal/elyrax/shape_test.go(回归 D3)**
- `TestShapeOversizeWriteIntegrity` — shape=true + 单次 Write > 0xFFFD(net.Pipe,如 65551B)往返字节一致(当前挂死/损坏)。
- `TestShapeWriteAtSplitBoundary` — 0xFFFD/0xFFFE/0xFFFF 边界逐一验证。
- `TestUnshapeMalformedLength` — unshapePayload 对伪造/超长原长字段的行为。
- `TestShapePlusRekey`、`TestShapePlusObfs` — 组合矩阵。

**internal/elyrax/fuzz_test.go(新文件,整改 4.1 帧解析 fuzz)**
- `FuzzOpen` — 随机字节喂 `Session.Open`(含已建立会话),断言只返回 error/ErrReplay,不 panic。
- `FuzzHandshakeResponder` — 随机 msg1 喂 `HandshakeResponder`,不 panic。
- `FuzzParsePayload` / `FuzzHandlePlain` — 随机帧载荷;种子含 `{0x01}`、`{0x02}` 等短帧。
- `FuzzReadFrame`(net.Pipe + 随机帧流)— 帧边界/obfs 路径。

**dialer/elyrax/pool_test.go**
- `TestPoolHealthDrainConcurrentCheckout` — health 排空期间并发 Dial,断言全部成功(回退)且池不泄漏。
- `TestPoolRefillBackoffDeadServer` — 指向不可达地址,断言重试有退避/上限(R1,需先改实现)。
- `TestPoolEvictionFromMap` — 地址 churn 后 pools map 有界(R4)。
- `TestPoolWSDialPath` — 明确 ws+pool 语义:要么走池,要么关预热(R2,需先改实现)。
- `TestPoolQuicNoPrewarmTCP` — quic 模式不得以 TCP 预热(R2)。
- **race 修复**:`poolHealthTick/poolIdleTimeout` 下沉为 hopPool/dialer 字段或改用注入时钟,消除 pool_test.go:204 与 refillLoop 的竞争,恢复 `-race` 绿。

**internal/elyrax/conn.go 与 status 相关(race 修复)**
- `Conn.closed` 改 `atomic.Bool` 或 Close 持 mu 写(conn.go:368),新增 `TestConcurrentCloseAndStatusLoop`(-race 验证)。

**listener/elyrax/listener_test.go(新文件)**
- `TestServeQUICRetryRebindsAfterRelease` — 占用 UDP 端口后释放,断言后台重试成功绑定(现有重试路径无测试)。
- `TestListenerCloseReleasesUDPSocket` — Close 后同端口可立即重绑(双保险路径)。
- `TestQUICAcceptLoopRestartPolicy` — QUIC acceptLoop 退出后的行为定义(当前静默死亡,需先定策略)。
- `TestHandshakeSlowloris` — 半开连接不无限占用 goroutine。

**handler/relay / connector/relay**
- `TestForwardStatusOverWrappedConn` — 包装后连接(限速/统计 wrapper)仍能 ForwardStatusTo。
- `TestConnectorMergedWriteBoundary` — nodelay=false 合并写恰为 0xFFFE-3±1 时拆帧正确(与 oversize_write_test 互补)。

---

## 7. 运行验证记录

- `go test ./internal/elyrax/ -count=1` → ok(6.97s)
- `go test ./dialer/elyrax/ ./listener/elyrax/ -count=1` → ok
- `go test -race ./internal/elyrax/` → **FAIL**(Conn.closed 写/读竞争,conn.go:368 vs 388)
- `go test -race ./dialer/elyrax/` → **FAIL**(pool 包级计时变量,pool_test.go:204 vs pool.go:144/180)
- `go test -race ./listener/elyrax/` → ok
- overlay 注入(未改仓库)复现:
  - `TestRekeyWithNonEmptyWindowVerify` → FAIL:"open after rekey with non-empty replay window: elyrax: 重放帧被丢弃"(**D1 证实**)
  - `TestShortProbeFramePanicsVerify` → "confirmed panic on short probe frame: slice bounds out of range [:9] with capacity 1"(**D2 证实**)
  - `TestShapeOversizeSplitVerify` → 测试挂死(读方永久等待,流损坏,**D3 证实**)

## 8. 结论摘要(对照整改计划)

- **第四章(协议帧解析)**:帧格式与 PROTOCOL.md 一致,拆帧修复到位;但 rekey×防重放窗口冲突(D1)、短探测帧 panic(D2)、整形×超长写损坏(D3)是三个必须修的正确性/健壮性缺陷;未知类型静默透传(D5)、64KB 死检查(D4)是解析器收紧项;**无任何 fuzz 测试**是最大覆盖缺口。
- **第四章(Noise/认证)**:IKpsk2 实现有官方向量背书,密钥链清晰;服务端握手无 deadline(D7)与威胁模型已列的 X25519 CPU DoS 并存。
- **第四章(版本兼容)**:单版本硬编码,载荷仅 1 字节 version 无协商;文档漂移多处(R7、PROTOCOL.md 结构错序)。
- **第三章(连接池)**:独占式预建池设计合理,即时回填与空闲回收是真实修复;**固定 2s 无退避重试(R1)、ws/quic 与池的错配(R2)、健康检查排空窗口(R3)是主要风险**;`-race` 目前红(1 处生产竞态 + 1 处测试竞态)。
- **第三章(传输层/监听器恢复)**:QUIC 绑定退避重试与 Close 双保险到位;acceptLoop 静默死亡无重启(缺口);ws/wss/quic 载体均有往返测试但缺恢复与 slowloris 测试。
