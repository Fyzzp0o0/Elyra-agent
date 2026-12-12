#!/usr/bin/env bash
# 提交前门禁:与 CI 一致的本地检查。
# 用法:./scripts/ci-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== x 模块 vet =="
(cd go-gost/x && go vet ./...)

echo "== x 模块全量测试 =="
(cd go-gost/x && go test -count=1 ./...)

echo "== 主模块 vet =="
(cd go-gost && go vet ./...)

echo "== 主模块全量测试 =="
(cd go-gost && go test -count=1 ./...)

echo "== 全量 build =="
(cd go-gost && go build ./...)

echo "✅ ci-check 全部通过"
