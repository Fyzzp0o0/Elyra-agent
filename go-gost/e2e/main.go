// Command e2e is a standalone runner for bare-metal E2E tests of the
// agent data plane: it loads a gost.json (the same schema the panel
// pushes) and runs the services until a signal arrives.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/loader"
	xlogger "github.com/go-gost/x/logger"
	"github.com/go-gost/x/registry"

	_ "github.com/go-gost/x/connector/direct"
	_ "github.com/go-gost/x/connector/http"
	_ "github.com/go-gost/x/connector/relay"
	_ "github.com/go-gost/x/dialer/secure"
	_ "github.com/go-gost/x/dialer/tcp"
	_ "github.com/go-gost/x/handler/forward/local"
	_ "github.com/go-gost/x/handler/relay"
	_ "github.com/go-gost/x/listener/secure"
	_ "github.com/go-gost/x/listener/tcp"
)

func main() {
	file := flag.String("C", "gost.json", "config file")
	flag.Parse()

	logger.SetDefault(xlogger.NewLogger(xlogger.LevelOption(logger.DebugLevel)))
	logger.Default().Debugf("LEVEL-TEST debug works")
	logger.Default().Info("LEVEL-TEST info works")

	cfg := &config.Config{}
	if err := cfg.ReadFile(*file); err != nil {
		fmt.Println("config load failed:", err)
		os.Exit(1)
	}
	if err := loader.Load(cfg); err != nil {
		fmt.Println("service start failed:", err)
		os.Exit(1)
	}
	// loader.Load registers services; Serve starts their accept loops.
	for name := range registry.ServiceRegistry().GetAll() {
		if svc := registry.ServiceRegistry().Get(name); svc != nil {
			go svc.Serve()
		}
	}
	fmt.Println("e2e runner started")

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}
