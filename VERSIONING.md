# Agent 与面板版本配套矩阵

| Agent 版本 | 面板版本 | 说明 |
|---|---|---|
| **agent-v5.17.0** | ≥ 5.12.25(升级命令需带 checksumUrl/signatureUrl) | 整改发布:修复 rekey×防重放窗口断链(1GiB/30min 轮换即断)、短探测/应答帧 panic、整形×超长写流损坏;未知帧类型显式拒绝+服务端握手 slowloris 防护+帧解析 fuzz;连接池失败退避上限/池回收/ws·quic 关池/竞态修复,QUIC 监听器 accept 自愈;install.sh 下载 SHA-256+Ed25519 验签(fail-closed)、事务式升级+失败自动回滚、架构报错退出、日志恢复 journal;带内升级验签 fail-closed+update-state.json 启动自愈回滚;Config.Validate/配置原子写/服务生命周期统一/Profiling 收紧 127.0.0.1 |
| **agent-v5.16.0** | ≥ 5.12.25 | 借鉴 tsubasa 三项协议增强:QUIC 掉包窗口自动探测(0x06-0x08,窗口定位+对端同步+日志告警);带内逐跳状态帧(0x09,每跳流量/RTT 沿链上报);obfs 无特征模式(elyrax.obfs 帧头混淆) |
| **agent-v5.15.0** | ≥ 5.12.25 | QUIC 全面替换 KCP;新增 WS/WSS 传输;仅TCP 优化(会话锁拆分+半关闭排空);池适配 tcp/ws/quic |
| **agent-v5.14.2** | ≥ 5.12.22 | 修复帧长度字段 2 字节溢出(上行大包认证失败/测速上传挂):超长写入按 0xFFFE 拆分多帧 |
| **agent-v5.14.1** | ≥ 5.12.22 | 修复节点流量统计恒 0:服务统计汇入不再依赖 observer 配置;elyrax 监听器连接计入统计 |
| **agent-v5.14.0** | ≥ 5.12.22 | 剥离自适应:传输仅 tcp/kcp 单路(删竞速/双路/配对/顶替),池仅适配仅TCP;监听端接受即交付 |
| **agent-v5.13.11** | ≥ 5.12.21 | 移除误发布的逐会话诊断日志(中继机日志 IO 拖垮 accept 循环导致偶发超时/-1) |
| **agent-v5.13.10** | ≥ 5.12.21 | 监听器重建后 KCP 端口残留:Close 直持 UDP socket 强制释放 + 无限退避重试,端口一空即自愈 |
| **agent-v5.13.9** | ≥ 5.12.21 | kcp-go AcceptKCP 读错误后永久失效:重建内部 listener 自愈 + 诊断日志(/tmp/elyra-kcp-errors.log) |
| **agent-v5.13.8** | ≥ 5.12.21 | 修复监听器重建时 UDP 绑定失败被静默吞掉(KCP 服务端缺失,重启后约 30s 竞速全灭)——绑定后台重试自愈 |
| **agent-v5.13.7** | ≥ 5.12.21 | 修复 KCP 接收循环遇错即永久退出(杂散 UDP 包即可杀死)——adaptive 隧道慢的总根源,现错误退避重试 |
| **agent-v5.13.6** | ≥ 5.12.21 | 配置到达即预热池(面板下发 elyrax.pool.addr),首连接无冷启动 |
| **agent-v5.13.5** | ≥ 5.12.19 | KCP 握手超时改定时器实现(kcp-go 会吞掉 socket 超时):UDP 阻断时顶替配对真正生效,消除每条连接 1.5s 配对空等 |
| **agent-v5.13.4** | ≥ 5.12.19 | KCP 握手期限 1.2s→300ms:KCP 死路时新连接不再残留秒级延迟(顶替配对在 300ms 内完成) |
| **agent-v5.13.3** | ≥ 5.12.19 | 修复:池补建循环首轮后整分钟睡眠,池实际只服务前几条连接(网页多连接场景大部分回退新鲜握手)——现在取用后立即回填 |
| **agent-v5.13.2** | ≥ 5.12.19 | 修复:KCP 路失效(UDP 阻断)时逐连接 1.5s 配对空等——adaptive 隧道慢的最终根因;KCP 失败自动用第二条 TCP 顶替配对 |
| **agent-v5.13.1** | ≥ 5.12.19 | 修复:竞速/双路活跃路偏好 TCP(KCP 先到导致数据长期走 KCP,网页明显偏慢) |
| **agent-v5.13.0** | ≥ 5.12.19 | 预建连接池支持自适应隧道(池内预建同 token 双路 Pair,取用即通);池派发优先于竞速,取空回退新鲜竞速 |
| **agent-v5.12.2** | ≥ 5.7.0 | 修复竞速双路配对三项缺陷(共享 token 立即配对,不再每跳白等 1.5s;备用路真正附加,切换生效;UDP 绑定同端口)——adaptive 隧道网页打开慢根因 |
| **agent-v5.12.1** | ≥ 5.7.0 | 修复:转发节点缺省连接器 http→tcp(直连透传),解决分配中转下发失败 unregistered connector: http |
| **agent-v5.12.0** | ≥ 5.12.15 | 隧道预建连接池(面板下发 elyrax.pool,仅 tcp/无整形生效;取用验活/池空回退/空闲回收);修复纯 TCP 隧道每跳 1.5s 配对宽限空等 |
| **agent-v5.11.0** | ≥ 5.7.0 | 移除 netdata-topo-ping 衍生的持续探测通道(UpdateProbeTasks/probeReport),恢复纯系统信息上报 |
| **agent-v5.10.0** | ≥ 5.7.0 | 持续探测任务通道(UpdateProbeTasks / probeReport;TCP/ICMP/both 模式 + 独立并发池),支撑面板「链路拓扑」画布 |
| **agent-v5.8.0** | ≥ 5.7.0 | Secure/SecureX 完整剥离;GOST 上游协议面裁剪(仅保留面板下发子集);安装名统一 Elyra-Agent(修复删除服务器时自卸载被拒) |
| **agent-v5.7.0** | ≥ 5.7.0 | 品牌改名:X-Elyra 协议头 + Elyra-Agent 服务名/目录(不向下兼容;旧面板无法管理新 Agent,须先升 Agent 再升面板) |
| **agent-v5.5.0** | ≥ 5.5.0 | ElyraX 协议完全体(Noise IKpsk2/KCP FEC/流量整形),统一替代 Secure/SecureX |
| **agent-v5.0.0** | ≥ 5.0.0 | flyx 标签全面清除后的干净基线;安装名/路径/表名 Elyra 化 |
| 2.x(旧) | 4.x | 旧协议标识(u7@flyx / flyx_kernel),面板 5.x 仍兼容转发 |

## 升级指引

- 面板「节点管理 → 批量升级」:选择目标版本 agent-v5.0.0(或更高);
- 升级后 Agent 自动重启,config.json 保留(addr/secret/tls 不变);
- 5.2 起支持 `backup_addrs` 多主控回退,建议为每台节点配置备用面板地址:

```json
{
  "addr": "https://n-ui.com",
  "backup_addrs": ["https://备用面板地址"]
}
```

## 发布规则

- Agent 独立发布线 `agent-vX.Y.Z`,tag 前缀 `agent-v`;
- 面板侧 `node/install` 始终拉取最新 agent release。
