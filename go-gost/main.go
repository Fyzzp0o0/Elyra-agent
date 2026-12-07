package main

import (
	"flag"
	"fmt"
	"log"
	_ "net/http/pprof"
	"os"
	"runtime"
	"strings"

	"github.com/go-gost/core/logger"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/service"
	"github.com/go-gost/x/socket"
	"github.com/judwhite/go-svc"
)

func parseFlags() {
	var printVersion bool

	flag.BoolVar(&printVersion, "V", false, "print version")
	flag.Parse()

	if printVersion {
		fmt.Fprintf(os.Stdout, "gost %s (%s %s/%s)\n",
			version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile | log.Lmicroseconds)
	parseFlags()
	if err := disableCoreDumps(); err != nil {
		fmt.Printf("⚠️ 关闭 core dump 失败: %v\n", err)
	}
	if removed, freed := removeCoreDumps("."); removed > 0 {
		fmt.Printf("🧹 已清理 %d 个 core dump 文件，释放 %.1f MB\n", removed, float64(freed)/(1<<20))
	}
	// Before the container env recreates config.json and reconnects.
	if socket.AgentUninstalled() {
		idleAfterUninstall()
	}
	if err := ApplyEnvConfig("config.json"); err != nil {
		fmt.Printf("❌ 写入环境变量配置失败: %v\n", err)
		os.Exit(1)
	}

	// 加载配置文件
	config, err := LoadConfig("config.json")
	if err != nil {
		fmt.Printf("❌ 配置加载失败: %v\n", err)
		fmt.Println("请检查 config.json 是否存在，以及面板后端地址和 ELYRA_AGENT_ADDR 环境变量是否正确")
		os.Exit(1)
	}

	fmt.Printf("✅ 配置加载成功 - addr: %s\n", config.Addr)

	// 设置运行时配置持久化路径
	socket.SetConfigPersistPath("gost.json")
	// 启用持久化将在 program.Start() 后开启，避免启动加载阶段触发冗余写入

	log := xlogger.NewLogger()
	logger.SetDefault(log)

	distro := socket.DetectDistro()
	if socket.InContainer() {
		distro = "docker" // the image's base OS says nothing about the host
	}
	fullVersion := fmt.Sprintf("%s (%s/%s)", version, distro, runtime.GOARCH)
	service.SetHTTPReportURL(config.Addr, config.Secret)
	if err := service.ConfigureTrafficSpool(".", config.Addr+"\x00"+config.Secret); err != nil {
		logger.Default().Fatalf("traffic spool unavailable: %v", err)
		return
	}

	p := &program{
		startReporter: func() reporter {
			if strings.TrimSpace(config.Bootstrap) != "" {
				return socket.StartWebSocketReporterWithBootstrap(config.Addr, config.Secret, config.Bootstrap, config.Http, config.Tls, config.Socks, fullVersion)
			}
			return socket.StartWebSocketReporterWithConfig(config.Addr, config.Secret, config.Http, config.Tls, config.Socks, fullVersion)
		},
	}
	if err := svc.Run(p); err != nil {
		logger.Default().Fatal(err)
	}
}

// GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o gost
// upx --best --lzma gost
