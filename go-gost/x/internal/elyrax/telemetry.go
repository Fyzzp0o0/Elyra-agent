// 连接级遥测收集:掉包窗口探测结果与带内逐跳状态除了记日志,也
// 进入进程级环形缓冲,由流量上报批次带出到面板(flow/upload/v2
// 的 telemetry 字段)。按 route 分组,面板侧映射到对应隧道。
package elyrax

import (
	"sync"
	"time"
)

// TelemetryItem 是一条遥测记录。
type TelemetryItem struct {
	Route string `json:"route"`
	Kind  string `json:"kind"` // drop-window | hop-status
	Msg   string `json:"msg"`
	Time  int64  `json:"time"`
}

const telemetryMaxPerRoute = 32

var (
	telemetryMu      sync.Mutex
	telemetryByRoute = map[string][]TelemetryItem{}
)

// RecordTelemetry 记录一条遥测并裁剪到最近 32 条/route。
func RecordTelemetry(route, kind, msg string) {
	if route == "" {
		return
	}
	telemetryMu.Lock()
	defer telemetryMu.Unlock()
	items := telemetryByRoute[route]
	items = append(items, TelemetryItem{Route: route, Kind: kind, Msg: msg, Time: time.Now().UnixMilli()})
	if len(items) > telemetryMaxPerRoute {
		items = items[len(items)-telemetryMaxPerRoute:]
	}
	telemetryByRoute[route] = items
}

// DrainTelemetry 取出并清空全部未上报的遥测(上报批次用)。
func DrainTelemetry() []TelemetryItem {
	telemetryMu.Lock()
	defer telemetryMu.Unlock()
	out := make([]TelemetryItem, 0, 16)
	for _, items := range telemetryByRoute {
		out = append(out, items...)
	}
	telemetryByRoute = map[string][]TelemetryItem{}
	return out
}
