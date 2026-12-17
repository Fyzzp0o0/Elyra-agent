package socket

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	psnet "github.com/shirou/gopsutil/v3/net"
)

// HostFacts describes the machine rather than its load, after the "facts"
// monitor's agent sends (github.com/monitor-probe/agent): it is collected on
// connect and every hostFactsRecheck, and sent only on the first report of a
// connection and when it changes.
type HostFacts struct {
	OS             string `json:"os"`
	Kernel         string `json:"kernel"`
	Arch           string `json:"arch"`
	CPUName        string `json:"cpu_name"`
	Virtualization string `json:"virtualization"`
}

const hostFactsRecheck = 60 * time.Second

// hostFactsTracker decides which report carries the facts. It is used from
// the report loop only.
type hostFactsTracker struct {
	collect   func() HostFacts
	facts     HostFacts
	checkedAt time.Time
	sent      bool
}

func newHostFactsTracker() *hostFactsTracker {
	return &hostFactsTracker{collect: collectHostFacts}
}

// reset is called for each new connection: its first report carries the
// facts again.
func (t *hostFactsTracker) reset() {
	if t != nil {
		t.sent = false
	}
}

// next returns the facts to attach to the report made at now, or nil.
func (t *hostFactsTracker) next(now time.Time) *HostFacts {
	if t == nil {
		return nil
	}
	if t.checkedAt.IsZero() || now.Sub(t.checkedAt) >= hostFactsRecheck {
		fresh := t.collect()
		t.checkedAt = now
		if fresh != t.facts {
			t.facts = fresh
			t.sent = false
		}
	}
	if t.sent {
		return nil
	}
	t.sent = true
	f := t.facts
	return &f
}

func collectHostFacts() HostFacts {
	var f HostFacts
	if info, err := host.Info(); err == nil && info != nil {
		f.Kernel = info.KernelVersion
		f.Arch = info.KernelArch
		f.OS = strings.TrimSpace(info.Platform + " " + info.PlatformVersion)
	}
	if pretty := osPrettyName("/"); pretty != "" {
		f.OS = pretty
	}
	if infos, err := cpu.Info(); err == nil && len(infos) > 0 {
		f.CPUName = strings.Join(strings.Fields(infos[0].ModelName), " ")
	}
	f.Virtualization = virtualization()
	return f
}

// osPrettyName reads PRETTY_NAME from os-release(5) under root.
func osPrettyName(root string) string {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		data, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
				return strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
		return ""
	}
	return ""
}

// virtualization names the container or hypervisor this system runs in,
// "none" on bare metal. A container is named rather than the machine whose
// kernel it shares.
func virtualization() string {
	mounts, _ := os.ReadFile("/proc/self/mounts")
	if c := containerKind("/", string(mounts)); c != "" {
		return c
	}
	if system, role, err := host.Virtualization(); err == nil && role == "guest" && system != "" {
		return system
	}
	return "none"
}

// containerKind judges the container from files any process can read, as
// monitor's agent does:
//   - OpenVZ: /proc/vz without the /proc/bc only the host has.
//   - What systemd, as PID 1 in a container, records in /run/systemd/container.
//   - The marker files Docker and Podman place in each container.
//   - LXCFS mounted over /proc (Proxmox and LXD containers, including ones
//     booted by OpenRC, which record nothing).
func containerKind(root, mounts string) string {
	has := func(p string) bool {
		_, err := os.Stat(filepath.Join(root, p))
		return err == nil
	}
	if has("proc/vz") && !has("proc/bc") {
		return "openvz"
	}
	if data, err := os.ReadFile(filepath.Join(root, "run/systemd/container")); err == nil {
		if name := strings.TrimSpace(string(data)); name != "" {
			return name
		}
	}
	if has(".dockerenv") {
		return "docker"
	}
	if has("run/.containerenv") {
		return "podman"
	}
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[2] == "fuse.lxcfs" && strings.HasPrefix(fields[1], "/proc/") {
			return "lxc"
		}
	}
	return ""
}

// getSwapInfo returns used and total swap in bytes.
func getSwapInfo() (used, total uint64) {
	s, err := mem.SwapMemory()
	if err != nil || s == nil {
		return 0, 0
	}
	return s.Used, s.Total
}

// getProcessCount returns the number of processes, 0 when unknown.
func getProcessCount() int64 {
	m, err := load.Misc()
	if err != nil || m == nil || m.ProcsTotal <= 0 {
		return 0
	}
	return int64(m.ProcsTotal)
}

// === 自 websocket_reporter.go 拆分(AGENT-003) ===

// getUptime 获取系统开机时间（秒）
func getUptime() uint64 {
	uptime, err := host.Uptime()
	if err != nil {
		return 0
	}
	return uptime
}

// virtualInterfacePrefixes name interfaces whose traffic also crosses a real
// one (containers, bridges, tunnels, VPNs) or never leaves the host. Counting
// them would count the same bytes two or three times, and when one goes away
// (a container restarts) the sum would drop.

// virtualInterface reports whether an interface is left out of the node's
// traffic: only real network cards count, as the provider bills them. Inside
// an LXC container the card is a veth named eth0, which still counts.
func virtualInterface(name string) bool {
	for _, p := range virtualInterfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// getNetworkStats 获取网络统计信息

// getNetworkStats 获取网络统计信息
func getNetworkStats() NetworkStats {
	var stats NetworkStats

	ioCounters, err := psnet.IOCounters(true)
	if err != nil {
		fmt.Printf("获取网络统计失败: %v\n", err)
		return stats
	}

	for _, io := range ioCounters {
		if virtualInterface(io.Name) {
			continue
		}
		stats.BytesReceived += io.BytesRecv
		stats.BytesTransmitted += io.BytesSent
	}

	if lastNetBytesReceived > 0 && stats.BytesReceived >= lastNetBytesReceived {
		stats.BytesRecvDelta = stats.BytesReceived - lastNetBytesReceived
	}
	if lastNetBytesTransmitted > 0 && stats.BytesTransmitted >= lastNetBytesTransmitted {
		stats.BytesSentDelta = stats.BytesTransmitted - lastNetBytesTransmitted
	}

	return stats
}

// getCPUInfo 获取CPU信息

// getCPUInfo 获取CPU信息
func getCPUInfo() CPUInfo {
	var cpuInfo CPUInfo

	// 获取CPU使用率 (non-blocking)
	percentages, err := cpu.Percent(0, false)
	if err == nil && len(percentages) > 0 {
		cpuInfo.Usage = percentages[0]
	}
	cpuInfo.Cores = cpuCores()

	return cpuInfo
}

// cpuCores is the number of logical CPUs, read once: it does not change
// while the agent runs, and reading /proc/cpuinfo every report is wasted work.
func cpuCores() int {
	cpuCoresOnce.Do(func() {
		if n, err := cpu.Counts(true); err == nil && n > 0 {
			cpuCoresValue = n
			return
		}
		cpuCoresValue = runtime.NumCPU()
	})
	return cpuCoresValue
}

// getMemoryInfo 获取内存信息

// getMemoryInfo 获取内存信息
func getMemoryInfo() MemoryInfo {
	var memInfo MemoryInfo

	vmStat, err := mem.VirtualMemory()
	if err != nil {
		return memInfo
	}

	memInfo.Usage = vmStat.UsedPercent
	memInfo.Used = vmStat.Used
	memInfo.Total = vmStat.Total

	return memInfo
}

// getDiskInfo 获取磁盘信息

// getDiskInfo 获取磁盘信息
func getDiskInfo() DiskInfo {
	var diskInfo DiskInfo

	usage, err := disk.Usage("/")
	if err != nil {
		return diskInfo
	}

	diskInfo.Usage = usage.UsedPercent
	diskInfo.Used = usage.Used
	diskInfo.Total = usage.Total

	return diskInfo
}

// getLoadInfo 获取负载信息

// getLoadInfo 获取负载信息
func getLoadInfo() LoadInfo {
	var loadInfo LoadInfo

	avg, err := load.Avg()
	if err != nil {
		return loadInfo
	}

	loadInfo.Load1 = avg.Load1
	loadInfo.Load5 = avg.Load5
	loadInfo.Load15 = avg.Load15

	return loadInfo
}

// getConnectionInfo 获取连接信息

// getConnectionInfo 获取连接信息
func getConnectionInfo() ConnectionInfo {
	now := time.Now().UnixMilli()
	const refreshEveryMs = int64((15 * time.Second) / time.Millisecond)

	connInfoCachedMu.Lock()
	if connInfoCachedAt > 0 && now-connInfoCachedAt < refreshEveryMs {
		v := connInfoCached
		connInfoCachedMu.Unlock()
		return v
	}
	connInfoCachedMu.Unlock()

	var connInfo ConnectionInfo

	connStats, err := psnet.Connections("tcp")
	if err == nil {
		connInfo.TCPConns = int64(len(connStats))
	}

	udpStats, err := psnet.Connections("udp")
	if err == nil {
		connInfo.UDPConns = int64(len(udpStats))
	}

	connInfoCachedMu.Lock()
	connInfoCached = connInfo
	connInfoCachedAt = now
	connInfoCachedMu.Unlock()

	return connInfo
}

// StartWebSocketReporterWithConfig 使用配置字段启动WebSocket报告器
