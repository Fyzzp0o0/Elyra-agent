package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-gost/core/logger"
	"github.com/go-gost/core/service"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/config/loader"
	auth_parser "github.com/go-gost/x/config/parsing/auth"
	"github.com/go-gost/x/config/parsing/parser"
	"github.com/go-gost/x/kernel"
	xmetrics "github.com/go-gost/x/metrics"
	metrics "github.com/go-gost/x/metrics/service"
	"github.com/go-gost/x/registry"
	xservice "github.com/go-gost/x/service"
	"github.com/go-gost/x/socket"
	"github.com/judwhite/go-svc"
)

type reporter interface {
	Stop()
}

type program struct {
	startReporter     func() reporter
	reporter          reporter
	srvMetrics        service.Service
	srvProfiling      *http.Server
	profilingListener net.Listener

	// serveWG tracks every goroutine p.run started: forwarding services,
	// metrics and profiling. Stop waits for them (bounded) after unregistering.
	serveWG sync.WaitGroup

	cancel  context.CancelFunc
	stopped bool
}

func (p *program) Init(env svc.Environment) error {
	parser.Init(parser.Args{})

	return nil
}

func (p *program) Start() (err error) {
	unlock := config.LockMutation()
	defer unlock()
	p.stopped = false
	defer func() {
		if err != nil {
			p.stopRuntime()
		}
	}()
	cfg, err := parser.Parse()
	if err != nil {
		return err
	}

	skipped, err := loader.LoadStartup(cfg)
	if err != nil {
		return err
	}
	for _, e := range skipped {
		// Keep the agent online so the panel can still reach and fix the rule.
		logger.Default().Errorf("skip service at startup: %v", e)
	}

	if err := p.run(cfg); err != nil {
		return err
	}

	config.Set(cfg)
	socket.EnableConfigPersist()

	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go p.reload(ctx, c)

	// A connected panel may immediately send commands. Only expose the agent
	// after initial config loading, runtime startup and persistence are ready.
	if p.startReporter != nil {
		p.reporter = p.startReporter()
	}
	go kernel.Default().Restore()

	go func() {
		select {
		case <-time.After(10 * time.Second):
			xservice.StartConfigReporter(ctx)
		case <-ctx.Done():
			return
		}
	}()

	return nil
}

func (p *program) run(cfg *config.Config) (err error) {
	defer func() {
		if err != nil {
			// Auxiliary listeners may occupy ports required by the rollback config.
			// Release all resources opened by this attempt before rebuilding it.
			p.stopRuntime()
		}
	}()
	for name, svc := range registry.ServiceRegistry().GetAll() {
		name, svc := name, svc
		p.serveWG.Add(1)
		go func() {
			defer p.serveWG.Done()
			if err := svc.Serve(); err != nil && !errors.Is(err, net.ErrClosed) {
				logger.Default().Errorf("service %s serve error: %v", name, err)
			}
		}()
	}

	if p.srvMetrics != nil {
		shutdownService(p.srvMetrics)
		p.srvMetrics = nil
	}
	if cfg.Metrics != nil && cfg.Metrics.Addr != "" {
		s, err := buildMetricsService(cfg.Metrics)
		if err != nil {
			return err
		}

		p.srvMetrics = s

		xmetrics.Enable(true)

		p.serveWG.Add(1)
		go func() {
			defer p.serveWG.Done()
			defer s.Close()

			log := logger.Default().WithFields(map[string]any{"kind": "service", "service": "@metrics"})

			log.Info("listening on ", s.Addr())
			if err := s.Serve(); !errors.Is(err, http.ErrServerClosed) {
				log.Error(err)
			}
		}()
	}

	if p.srvProfiling != nil {
		shutdownHTTPServer(p.srvProfiling)
		if p.profilingListener != nil {
			p.profilingListener.Close()
			p.profilingListener = nil
		}
		p.srvProfiling = nil
	}
	if cfg.Profiling != nil {
		addr := cfg.Profiling.Addr
		if addr == "" {
			addr = "127.0.0.1:6060"
		}
		// 独立 mux:pprof 不再依赖 http.DefaultServeMux。
		mux := http.NewServeMux()
		mux.Handle("/debug/pprof/", pprof.Handler(""))
		s := &http.Server{
			Addr:    addr,
			Handler: mux,
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		p.srvProfiling = s
		p.profilingListener = ln

		p.serveWG.Add(1)
		go func() {
			defer p.serveWG.Done()
			defer s.Close() // 幂等;真正的停止由 shutdownHTTPServer 完成

			log := logger.Default().WithFields(map[string]any{"kind": "service", "service": "@profiling"})

			log.Info("listening on ", addr)
			if err := s.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				log.Error(err)
			}
		}()
	}

	return nil
}

func (p *program) Stop() error {
	if p.cancel != nil {
		p.cancel()
	}

	if p.reporter != nil {
		p.reporter.Stop()
	}
	kernel.Default().Shutdown()

	unlock := config.LockMutation()
	p.stopped = true
	p.stopRuntime()
	unlock()

	// Serve goroutine 在 Unregister/Close 之后才返回;在 mutation 锁外等待,
	// 避免慢 handler 与命令队列的 mutation 锁互相卡死,然后再做最终流量落盘。
	p.waitServes(10 * time.Second)

	xservice.GetGlobalTrafficManager().Stop()
	return nil
}

// waitServes waits (bounded by timeout) for every goroutine p.run started to
// return. It never blocks forever: on timeout it logs and returns.
func (p *program) waitServes(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.serveWG.Wait()
	}()
	select {
	case <-done:
		return
	case <-time.After(timeout):
		if l := logger.Default(); l != nil {
			l.Errorf("timed out after %v waiting for services to stop", timeout)
		}
	}
}

// shutdownHTTPServer gracefully stops an HTTP server: in-flight requests get
// up to 2s to finish before the server is force-closed.
func shutdownHTTPServer(s *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		// 未能按时排空,强制关闭所有连接。
		_ = s.Close()
	}
}

// shutdownService gracefully stops a service, preferring a
// Shutdown(context.Context) implementation (http.Server style) and falling
// back to Close.
func shutdownService(svc service.Service) {
	type gracefulShutdown interface {
		Shutdown(context.Context) error
	}
	if gs, ok := svc.(gracefulShutdown); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := gs.Shutdown(ctx); err != nil {
			_ = svc.Close()
		}
		return
	}
	_ = svc.Close()
}

func (p *program) stopRuntime() {
	for name, service := range registry.ServiceRegistry().GetAll() {
		registry.ServiceRegistry().Unregister(name)
		if flusher, ok := service.(interface{ FlushTraffic() }); ok {
			flusher.FlushTraffic()
		}
		logger.Default().Debugf("service %s shutdown", name)
	}

	if p.srvMetrics != nil {
		shutdownService(p.srvMetrics)
		p.srvMetrics = nil
		logger.Default().Debug("service @metrics shutdown")
	}
	if p.srvProfiling != nil {
		shutdownHTTPServer(p.srvProfiling)
		if p.profilingListener != nil {
			p.profilingListener.Close()
			p.profilingListener = nil
		}
		p.srvProfiling = nil
		logger.Default().Debug("service @profiling shutdown")
	}
}

func (p *program) reload(ctx context.Context, c chan os.Signal) {
	defer signal.Stop(c)

	for {
		select {
		case <-c:
			if err := p.reloadConfig(); err != nil {
				logger.Default().Error(err)
			} else {
				logger.Default().Info("config reloaded")
			}

		case <-ctx.Done():
			return
		}
	}
}

func (p *program) reloadConfig() error {
	unlock := config.LockMutation()
	defer unlock()
	if p.stopped {
		return errors.New("agent is shutting down")
	}
	cfg, err := parser.Parse()
	if err != nil {
		return err
	}
	if err := loader.Reload(cfg, p.run); err != nil {
		return err
	}
	activeServices := make(map[string]struct{}, len(cfg.Services))
	for _, svc := range cfg.Services {
		if svc != nil {
			activeServices[svc.Name] = struct{}{}
		}
	}
	xservice.GetGlobalTrafficManager().RetainServices(activeServices)

	return nil
}

func buildMetricsService(cfg *config.MetricsConfig) (service.Service, error) {
	auther := auth_parser.ParseAutherFromAuth(cfg.Auth)
	if cfg.Auther != "" {
		auther = registry.AutherRegistry().Get(cfg.Auther)
	}

	network := "tcp"
	addr := cfg.Addr
	if strings.HasPrefix(addr, "unix://") {
		network = "unix"
		addr = strings.TrimPrefix(addr, "unix://")
	}
	return metrics.NewService(
		network, addr,
		metrics.PathOption(cfg.Path),
		metrics.AutherOption(auther),
	)
}
