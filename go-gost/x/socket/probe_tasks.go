package socket

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Panel-pushed continuous probe tasks (the topology canvas' drag links).
// The panel replaces the whole task set on change and after every node
// reconnect; the agent runs each task on its interval inside a bounded
// worker pool and reports the latest results back over the WebSocket as a
// typed "probeReport" envelope.
//
// Pool isolation mirrors the reference design (netdata-topo-ping, MIT):
// TCP probes share one bounded pool; ICMP probes will share a second one so
// a slow ICMP round never head-of-line-blocks the TCP probes.
type probeTask struct {
	ID       string `json:"id"`
	Mode     string `json:"mode"` // "tcp"; "icmp"/"both" reserved for the ICMP batch
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Interval int    `json:"interval,omitempty"` // seconds, 0 = 10
}

type probeResult struct {
	ID        string  `json:"id"`
	OK        bool    `json:"ok"`
	LatencyMs float64 `json:"latencyMs,omitempty"`
	LossPct   float64 `json:"lossPct,omitempty"`
	Error     string  `json:"error,omitempty"`
	At        int64   `json:"at"`
}

type probeReportEnvelope struct {
	Type string        `json:"type"`
	Data []probeResult `json:"data"`
}

const (
	defaultProbeInterval = 10 * time.Second
	probeTimeoutMS       = 3000
	maxConcurrentProbes  = 16
)

// handleUpdateProbeTasks replaces the task set with the panel's payload.
func (w *WebSocketReporter) handleUpdateProbeTasks(data interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("序列化探测任务失败: %v", err)
	}
	var req struct {
		Tasks []probeTask `json:"tasks"`
	}
	if err := json.Unmarshal(jsonData, &req); err != nil {
		return fmt.Errorf("解析探测任务失败: %v", err)
	}
	tasks := make(map[string]probeTask, len(req.Tasks))
	for _, t := range req.Tasks {
		if t.ID == "" || (t.Mode != "tcp" && t.Mode != "icmp" && t.Mode != "both") {
			continue
		}
		if t.Interval <= 0 {
			t.Interval = int(defaultProbeInterval / time.Second)
		}
		tasks[t.ID] = t
	}
	w.probeMu.Lock()
	w.probeTasks = tasks
	w.probeMu.Unlock()
	fmt.Printf("📡 探测任务已更新: %d 项\n", len(tasks))
	return nil
}

// runProbeLoop runs every task on its interval and pushes a result batch.
func (w *WebSocketReporter) runProbeLoop() {
	ticker := time.NewTicker(defaultProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-ticker.C:
			w.runProbeRound()
		}
	}
}

func (w *WebSocketReporter) runProbeRound() {
	w.probeMu.Lock()
	tasks := make([]probeTask, 0, len(w.probeTasks))
	for _, t := range w.probeTasks {
		tasks = append(tasks, t)
	}
	w.probeMu.Unlock()
	if len(tasks) == 0 {
		return
	}

	results := make([]probeResult, 0, len(tasks))
	var mu sync.Mutex
	var wg sync.WaitGroup
	now := time.Now().UnixMilli()

	// One pool for TCP probes; ICMP tasks join a separate pool in the ICMP
	// batch so a stuck ICMP socket never delays TCP measurements.
	sem := w.probeTCPPool
	for _, task := range tasks {
		wg.Add(1)
		go func(t probeTask) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-w.ctx.Done():
				return
			}
			ctx, cancel := context.WithTimeout(w.ctx, time.Duration(probeTimeoutMS+500)*time.Millisecond)
			defer cancel()

			res := probeResult{ID: t.ID, At: now}
			switch t.Mode {
			case "tcp":
				avg, loss, err := tcpPingHost(ctx, t.Host, t.Port, 1, probeTimeoutMS)
				if err != nil {
					res.Error = err.Error()
					res.LossPct = 100
				} else {
					res.OK = loss < 100
					res.LatencyMs = avg
					res.LossPct = loss
				}
			default:
				// ICMP modes land with the ICMP batch; keep the task but
				// report it as pending rather than silently dropping it.
				res.Error = "icmp 探测模式将在后续版本支持"
			}
			mu.Lock()
			results = append(results, res)
			mu.Unlock()
		}(task)
	}
	wg.Wait()

	if len(results) > 0 {
		_ = w.sendProbeReport(results)
	}
}

// sendProbeReport writes the typed probe report envelope (encrypted, like
// every other reporter message).
func (w *WebSocketReporter) sendProbeReport(results []probeResult) error {
	w.connMutex.Lock()
	defer w.connMutex.Unlock()

	if w.conn == nil || !w.connected {
		return fmt.Errorf("连接未建立")
	}
	jsonData, err := json.Marshal(probeReportEnvelope{Type: "probeReport", Data: results})
	if err != nil {
		return fmt.Errorf("序列化探测结果失败: %v", err)
	}
	messageData := w.encryptPayload(jsonData)
	w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := w.conn.WriteMessage(websocket.TextMessage, messageData); err != nil {
		w.connected = false
		return fmt.Errorf("写入探测结果失败: %v", err)
	}
	return nil
}
