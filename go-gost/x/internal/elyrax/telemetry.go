// 连接级遥测收集:掉包窗口探测结果与带内逐跳状态除了记日志,也
// 进入进程级环形缓冲,由流量上报批次带出到面板(flow/upload/v2
// 的 telemetry 字段)。按 route 分组,面板侧映射到对应隧道。
package elyrax

import (
	"fmt"
	"sync"
	"time"
)

// TelemetryItem 是一条遥测记录。hop-status 类携带结构化字段
// (面板聚合用);Msg 保留给人读的日志/兜底。
type TelemetryItem struct {
	Route string `json:"route"`
	Kind  string `json:"kind"` // drop-window | hop-status
	Msg   string `json:"msg"`
	Time  int64  `json:"time"`
	// hop-status 结构化字段:
	Hop  int    `json:"hop,omitempty"`
	CID  uint32 `json:"cid,omitempty"`
	Sent uint64 `json:"sent,omitempty"`
	Recv uint64 `json:"recv,omitempty"`
	RTT  uint64 `json:"rtt,omitempty"`
	// OriginAddr 是状态来源机器的地址(接收侧连接的远端地址),
	// 面板据此把状态归到链路上的具体机器。
	OriginAddr string `json:"originAddr,omitempty"`
}

const telemetryMaxPerRoute = 32

var (
	telemetryMu      sync.Mutex
	telemetryByRoute = map[string][]TelemetryItem{}
)

// RecordTelemetry 记录一条遥测并裁剪到最近 32 条/route。
func RecordTelemetry(route, kind, msg string) {
	recordTelemetry(TelemetryItem{Route: route, Kind: kind, Msg: msg, Time: time.Now().UnixMilli()})
}

// RecordHopTelemetry 记录结构化逐跳状态。originAddr = 状态来源
// 机器的地址(接收侧连接的远端),面板用于归到具体机器。
func RecordHopTelemetry(route string, hop int, cid uint32, sent, recv, rtt uint64, originAddr string) {
	item := TelemetryItem{
		Route: route, Kind: "hop-status",
		Msg:  fmt.Sprintf("hop=%d sent=%d recv=%d rtt=%dms", hop, sent, recv, rtt),
		Time: time.Now().UnixMilli(),
		Hop:  hop, CID: cid, Sent: sent, Recv: recv, RTT: rtt,
		OriginAddr: originAddr,
	}
	recordTelemetry(item)
}

func recordTelemetry(item TelemetryItem) {
	if item.Route == "" {
		return
	}
	telemetryMu.Lock()
	defer telemetryMu.Unlock()
	items := telemetryByRoute[item.Route]
	items = append(items, item)
	if len(items) > telemetryMaxPerRoute {
		items = items[len(items)-telemetryMaxPerRoute:]
	}
	telemetryByRoute[item.Route] = items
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
