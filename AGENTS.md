# 提交流程规则(给 AI 与协作者)

## 提交前必跑(缺一不可)

```bash
./scripts/ci-check.sh
```

等价于 CI 的检查:x 模块与主模块的 go vet + 全量测试 + 全量 build。
**全部通过才允许 push**。

## 发布前必查

1. push 后到 Actions 确认 main 流水线绿;
2. 绿了才打 tag;红先修再发。

## 经验教训(2026-12)

- 依赖升级必须核对 go 指令:quic-go v0.59 要求 go 1.26,CI 只有
  go 1.25 → 构建红;锁 v0.58 后恢复。升级依赖后先跑
  `head -3 go-gost/x/go.mod` 核对 go 版本,再跑 ci-check。

## 日志分级约定(CROSS-022 P1,2026-12-18)

- 与面板同约定:`key=value` 结构化字段、命令链路带 `requestId`/`type`,
  升级链路带 `version`/`stage`;不引入日志框架,跨端 trace 以 requestId 挂接(P2)。
