# Elyra-agent 整改审计与实施索引

依据《ElyraX 整改优化计划书》(2026-12-16) 对仓库进行全量审计与整改。
本目录存放审计报告；代码修复与回归测试直接落在对应模块内。

## 审计报告

| 编号 | 范围 | 报告 |
|------|------|------|
| 01 | 安装/升级/CI（install.sh、workflows） | [01-installer-updater.md](01-installer-updater.md) |
| 02 | 主模块运行时与服务生命周期 | [02-runtime-lifecycle.md](02-runtime-lifecycle.md) |
| 03 | ElyraX 协议核心与连接池 | [03-elyrax-protocol.md](03-elyrax-protocol.md) |
| 04 | 传输层与监听器 | [04-transports-listeners.md](04-transports-listeners.md) |

## 整改结论速览

### P0 基础安全（计划书第二章 2.1-2.4、2.8）

| 计划书条目 | 结论 | 处置 |
|------------|------|------|
| 2.1 架构回退 amd64 | 属实（install.sh） | 报错退出，见 01 §2 |
| 2.2 缺少完整性验证 | 属实（install.sh 路径）；带内升级已有 sha256+Ed25519 | install.sh 验签 + 带内 fail-closed，见 01 §3、05 |
| 2.3 无自动回滚 | 属实（两条路径均无健康检查） | 事务升级 + update-state.json 自愈回滚 |
| 2.4 Profiling 暴露 | 默认不开启，但 `:6060` 全网卡 + DefaultServeMux | 默认 127.0.0.1 + 独立 mux + Shutdown，见 02 §9.4 |
| 2.8 日志丢弃 | 属实（systemd null / OpenRC /dev/null） | journal + 日志文件，见 01 §3 |

### P1 运行机制（2.5-2.7）与协议专项（第三/四章）

- **协议核心（internal/elyrax）**：D1 rekey×防重放窗口断链、D2 短探测帧 panic、
  D3 整形×超长写流损坏、D5 未知帧类型静默透传、D6 route 越界、D7 服务端握手
  slowloris、Conn.closed 数据竞争 —— 全部修复并带回归/模糊测试，见 03 §1.7、§7。
- **连接池/监听器（dialer、listener/elyrax）**：R1 固定 2s 无限重试改有上限退避并
  回收池；R2 ws/quic 池错配关池；R4 池 map 回收；QUIC 绑定/accept 自愈可中断，见 03 §3、§5.4。
- **主模块**：Config.Validate、原子写、Serve 错误收集与停止等待、Profiling 收紧，见 02 §9。
- **升级通道（x/socket）**：UpgradeAgent fail-closed 验签 + update-state.json +
  启动自愈 watchdog（连接面板失败自动回滚旧版、防循环），config.json 写入原子化。

### 测试与 CI（第五章）

- 新增回归测试：rekey/短帧/整形拆分/未知帧/fuzz（internal/elyrax），
  池退避/并发取用/回收/竞态（dialer/elyrax），QUIC 自愈（listener/elyrax），
  watchdog 状态机与验签（socket），Config.Validate/原子写（主模块），
  安装器架构/验签/回滚/单元（test-install-scripts-proxy.sh）。
- CI：release verify job 纳入安装器测试与 `bash -n`；PINNED_VERSION 注入校验。

> 原则：未源码验证的问题不认定为缺陷；不改变面板与 Agent 的通信协议；
> 每项修改带对应测试；向后兼容优先。
