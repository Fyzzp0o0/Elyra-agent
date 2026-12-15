# Elyra-agent

独立网络节点代理程序(Execution Plane),与 [Elyra](https://github.com/Fyzzp0o0/Elyra) 面板配合工作。

## 定位

- 与 Elyra 面板建立安全通信(WebSocket + TLS + 节点密钥认证);
- 接收面板下发配置,执行隧道链与转发服务管理;
- 实现 ElyraX 隧道协议(TCP + UDP/KCP 双栈数据面);
- 节点状态/流量/心跳上报;独立升级(Ed25519 验签)。

## 通信协议

面板 ↔ Agent 使用 **Elyra-Agent Protocol v1**(详见 Elyra 面板仓库的协议文档):
WebSocket 长连接 + 一次性引导 Token 注册 + 长期密钥 + 轮换机制。
Agent 版本线独立:`agent-v*`。

## 安装

在 Elyra 面板「服务器管理 → 安装命令」生成专属命令执行即可。

安装脚本会对下载的二进制做 SHA-256 与 Ed25519 验签(公钥与 Agent 内置验签公钥
一致);校验失败会拒绝安装/更新并保留现有版本。更新采用事务式切换,新版本启动
异常会自动回滚到上一个版本。

## 构建

```bash
cd go-gost
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -X main.version=<版本>" -o elyra-agent
```

## 许可证

- Agent 引擎(go-gost/)派生自 ginuerzh/gost 与 go-gost:**MIT**(见 LICENSE-MIT);
- Elyra 自主协议实现与安装器:随本仓库声明的许可;原版权声明见 NOTICE。
