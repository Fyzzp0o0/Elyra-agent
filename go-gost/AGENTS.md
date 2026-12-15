# go-gost

Forwarding agent (forked GOST v3). Uses local `x/` module via `replace github.com/go-gost/x => ./x`.

## Structure

| File | Role |
|------|------|
| `main.go` | Entry point, reads `config.json`, starts reporter + service |
| `config.go` | Panel integration config loader (addr, secret, ports) |
| `program.go` | GOST runtime: parse config, run/reload services (SIGHUP) |
| `x/` | Local fork of `github.com/go-gost/x` (own `go.mod`) |

## Conventions

- Two config files: panel integration uses `config.json`; forwarding uses GOST config (`gost.{json,yaml}`).
- `x/` is the extension surface — add handlers/listeners/dialers there, not in vendored deps.
- Agent→panel: WebSocket (real-time commands) + HTTP (batch traffic reports).
- All panel communication uses AES encryption with node `secret` as PSK.

## Anti-patterns

- (removed 2026-12-16 cleanup: the `x/internal/util/grpc` protobuf package was deleted as a zero-import upstream remnant)

## Commands

```bash
go run .
go test ./...
go build .
```


## 提交前门禁(2026-12)

提交前必跑 `../scripts/ci-check.sh`(x 模块 + 主模块 vet/test/build
全绿才允许 push);升级依赖后核对 go.mod 的 go 指令与 CI 的
Go 版本一致(quic-go v0.59 曾因要求 go 1.26 而 CI 红)。
