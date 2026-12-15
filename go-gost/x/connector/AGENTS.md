# GOST CONNECTOR KNOWLEDGE BASE

**Generated:** Fri Mar 20 2026
**Commit:** f45f960
**Branch:** main
**Tag:** 2.1.9-beta6

## OVERVIEW
Connection initiators (clients) for various protocols in GOST forwarding.
**Stack:** Go, GOST core.

## STRUCTURE
```
connector/
├── direct/    # Direct connection
├── forward/   # Forward proxy
├── http/      # HTTP connector
├── http2/     # HTTP/2 connector
├── relay/     # Relay protocol
├── router/    # Router connector
├── serial/    # Serial port
├── sni/       # SNI routing
├── socks/     # SOCKS4/5
├── ss/        # Shadowsocks
├── sshd/      # SSH daemon
├── tcp/       # TCP connector
├── tunnel/    # Tunnel mode
└── unix/      # Unix socket
```

## CONVENTIONS
- Inherits from parent `go-gost/x/` conventions.
- Each subdir implements `Connector` interface from GOST core.

## ANTI-PATTERNS
- (removed 2026-12-16 cleanup: generated protobuf package `go-gost/x/internal/util/grpc/proto/` deleted as zero-import remnant)

## COMMANDS
```bash
cd go-gost
go test ./x/connector/...
```
