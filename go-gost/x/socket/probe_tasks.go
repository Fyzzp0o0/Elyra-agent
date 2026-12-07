package socket

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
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
		if t.Interval < 1 {
			t.Interval = 1
		}
		tasks[t.ID] = t
	}
	w.probeMu.Lock()
	w.probeTasks = tasks
	w.probeMu.Unlock()
	fmt.Printf("📡 探测任务已更新: %d 项\n", len(tasks))
	return nil
}

// runProbeLoop runs every task on its own interval (1s floor, default 10s)
// and pushes a result batch. The scheduler ticks at 2s, so a 1s-interval
// link yields the short-window, near-1s precision the panel's ring buffer
// expects.
func (w *WebSocketReporter) runProbeLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	lastRun := map[string]time.Time{}
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-ticker.C:
			w.probeMu.Lock()
			due := make([]probeTask, 0)
			for id, t := range w.probeTasks {
				interval := time.Duration(t.Interval) * time.Second
				if time.Since(lastRun[id]) >= interval {
					lastRun[id] = time.Now()
					due = append(due, t)
				}
			}
			w.probeMu.Unlock()
			if len(due) > 0 {
				w.runProbeRound(due)
			}
		}
	}
}

func (w *WebSocketReporter) runProbeRound(tasks []probeTask) {
	if len(tasks) == 0 {
		return
	}

	results := make([]probeResult, 0, len(tasks))
	var mu sync.Mutex
	var wg sync.WaitGroup
	now := time.Now().UnixMilli()

	// One pool for TCP probes and a separate one for ICMP/both probes, so a
	// slow ICMP socket never head-of-line-blocks the TCP measurements.
	for _, task := range tasks {
		sem := w.probeTCPPool
		if task.Mode != "tcp" {
			sem = w.probeICMPPool
		}
		wg.Add(1)
		go func(t probeTask, pool chan struct{}) {
			defer wg.Done()
			select {
			case pool <- struct{}{}:
				defer func() { <-pool }()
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
			case "icmp":
				lat, err := icmpPingHost(ctx, t.Host, 3*time.Second)
				if err != nil {
					res.Error = err.Error()
					res.LossPct = 100
				} else {
					res.OK = true
					res.LatencyMs = lat
				}
			case "both":
				tcpLat, tcpLoss, tcpErr := tcpPingHost(ctx, t.Host, t.Port, 1, probeTimeoutMS)
				icmpLat, icmpErr := icmpPingHost(ctx, t.Host, 3*time.Second)
				tcpOK := tcpErr == nil && tcpLoss < 100
				icmpOK := icmpErr == nil
				res.OK = tcpOK || icmpOK
				switch {
				case tcpOK && icmpOK:
					res.LatencyMs = min(tcpLat, icmpLat)
				case tcpOK:
					res.LatencyMs = tcpLat
					res.LossPct = 50
				case icmpOK:
					res.LatencyMs = icmpLat
					res.LossPct = 50
				default:
					res.LossPct = 100
					res.Error = firstErr(tcpErr, icmpErr)
				}
			}
			mu.Lock()
			results = append(results, res)
			mu.Unlock()
		}(task, sem)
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

// icmpPingHost sends one ICMP echo request and returns the round-trip time
// in milliseconds. Requires root / NET_RAW (the agent's systemd service runs
// as root). IPv6 targets use ICMPv6.
func icmpPingHost(ctx context.Context, host string, timeout time.Duration) (float64, error) {
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return 0, fmt.Errorf("DNS解析失败: %v", err)
	}
	if len(addrs) == 0 {
		return 0, fmt.Errorf("DNS解析未返回任何IP地址")
	}
	dst := net.ParseIP(addrs[0])

	proto := tracerouteICMPProtoV4
	network, listen := "ip4:icmp", "0.0.0.0"
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: rand.Intn(0xffff) + 1, Seq: 1, Data: []byte("elyra-ping")}}
	if dst.To4() == nil {
		proto = tracerouteICMPProtoV6
		network, listen = "ip6:ipv6-icmp", "::"
		msg = icmp.Message{Type: ipv6.ICMPTypeEchoRequest, Body: &icmp.Echo{ID: rand.Intn(0xffff) + 1, Seq: 1, Data: []byte("elyra-ping")}}
	}

	conn, err := icmp.ListenPacket(network, listen)
	if err != nil {
		return 0, fmt.Errorf("需要 root 或 NET_RAW 权限: %v", err)
	}
	defer conn.Close()

	b, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}
	if _, err := conn.WriteTo(b, &net.IPAddr{IP: dst}); err != nil {
		return 0, err
	}
	echo := msg.Body.(*icmp.Echo)
	start := time.Now()
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, fmt.Errorf("ICMP 超时或无响应")
		}
		reply, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		switch body := reply.Body.(type) {
		case *icmp.Echo:
			if body.ID != echo.ID || body.Seq != echo.Seq {
				continue
			}
			if dst.To4() != nil {
				if ip, ok := peer.(*net.IPAddr); !ok || !ip.IP.Equal(dst) {
					continue
				}
			}
			return float64(time.Since(start).Microseconds()) / 1000, nil
		case *icmp.DstUnreach:
			return 0, fmt.Errorf("目标不可达")
		}
	}
}

func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func firstErr(errs ...error) string {
	for _, err := range errs {
		if err != nil {
			return err.Error()
		}
	}
	return "探测失败"
}
