package socket

import (
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	crypto "github.com/go-gost/x/internal/util/crypto"

	"github.com/gorilla/websocket"

	coreservice "github.com/go-gost/core/service"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/registry"
)

type blockingCommandService struct {
	started     chan struct{}
	release     chan struct{}
	startedOnce sync.Once
}

func (s *blockingCommandService) Serve() error   { return nil }
func (s *blockingCommandService) Addr() net.Addr { return nil }
func (s *blockingCommandService) Close() error {
	s.startedOnce.Do(func() { close(s.started) })
	<-s.release
	return nil
}

func TestMutationCommandsAreSerialized(t *testing.T) {
	mutations := []string{
		"AddService", "UpdateService", "DeleteService", "PauseService", "ResumeService",
		"AddChains", "UpdateChains", "DeleteChains",
		"AddLimiters", "UpdateLimiters", "DeleteLimiters",
		"AddCLimiters", "UpdateCLimiters", "DeleteCLimiters",
		"SetProtocol", "UpgradeAgent", "RollbackAgent",
	}
	for _, command := range mutations {
		if !isMutationCommand(command) {
			t.Fatalf("expected %s to use the serialized mutation queue", command)
		}
	}
}

func TestReadOnlyCommandsRemainBoundedAsync(t *testing.T) {
	for _, command := range []string{"TcpPing", "UdpPing", "ServiceMonitorCheck"} {
		if isMutationCommand(command) {
			t.Fatalf("expected %s to remain a read-only command", command)
		}
	}
}

func TestCommandResponseTypePreservesRequestContract(t *testing.T) {
	if got := commandResponseType("UpdateService"); got != "UpdateServiceResponse" {
		t.Fatalf("unexpected response type: %s", got)
	}
	if got := commandResponseType(""); got != "UnknownCommandResponse" {
		t.Fatalf("unexpected empty command response type: %s", got)
	}
}

func TestMutationQueueExecutesCommandsInArrivalOrder(t *testing.T) {
	originalConfig := config.Global()
	t.Cleanup(func() { config.Set(originalConfig) })

	firstName := "mutation_queue_first_tdd"
	secondName := "mutation_queue_second_tdd"
	first := &blockingCommandService{started: make(chan struct{}), release: make(chan struct{})}
	second := &blockingCommandService{started: make(chan struct{}), release: make(chan struct{})}
	for _, name := range []string{firstName, secondName} {
		registry.ServiceRegistry().Unregister(name)
	}
	t.Cleanup(func() {
		select {
		case <-first.release:
		default:
			close(first.release)
		}
		select {
		case <-second.release:
		default:
			close(second.release)
		}
		registry.ServiceRegistry().Unregister(firstName)
		registry.ServiceRegistry().Unregister(secondName)
	})
	if err := registry.ServiceRegistry().Register(firstName, coreservice.Service(first)); err != nil {
		t.Fatalf("register first service: %v", err)
	}
	if err := registry.ServiceRegistry().Register(secondName, coreservice.Service(second)); err != nil {
		t.Fatalf("register second service: %v", err)
	}
	config.Set(&config.Config{Services: []*config.ServiceConfig{{Name: firstName}, {Name: secondName}}})

	reporter := NewWebSocketReporter("", "mutation-queue-test-secret")
	go reporter.runMutationCommands()
	t.Cleanup(reporter.Stop)
	reporter.dispatchCommand(CommandMessage{Type: "DeleteService", Data: map[string]any{"services": []string{firstName}}})
	reporter.dispatchCommand(CommandMessage{Type: "DeleteService", Data: map[string]any{"services": []string{secondName}}})

	select {
	case <-first.started:
	case <-time.After(time.Second):
		t.Fatal("first mutation did not start")
	}
	select {
	case <-second.started:
		t.Fatal("second mutation started before first mutation completed")
	case <-time.After(100 * time.Millisecond):
	}

	close(first.release)
	select {
	case <-second.started:
	case <-time.After(time.Second):
		t.Fatal("second mutation did not start after first mutation completed")
	}
	close(second.release)
}

func TestMutationCommandWaitsForRuntimeTransaction(t *testing.T) {
	original := config.Global()
	defer config.Set(original)
	name := "reload_transaction_service"
	svc := &blockingCommandService{started: make(chan struct{}), release: make(chan struct{})}
	close(svc.release)
	if err := registry.ServiceRegistry().Register(name, svc); err != nil {
		t.Fatal(err)
	}
	defer registry.ServiceRegistry().Unregister(name)
	config.Set(&config.Config{Services: []*config.ServiceConfig{{Name: name}}})
	reporter := NewWebSocketReporter("", "transaction-test-secret")
	defer reporter.Stop()
	unlock := config.LockMutation()
	done := make(chan struct{})
	go func() {
		defer close(done)
		reporter.routeCommand(reporter.ctx, CommandMessage{Type: "DeleteService", Data: map[string]any{"services": []string{name}}})
	}()
	select {
	case <-svc.started:
		unlock()
		t.Fatal("command interleaved with runtime transaction")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("command did not resume after transaction")
	}
	if registry.ServiceRegistry().Get(name) != nil {
		t.Fatal("service was not removed")
	}
}

// TestEncryptedCommandDispatch guards CROSS-009: the encrypted-envelope path
// decrypts and dispatches real commands (the same code path every panel
// command travels), and a wrong-key envelope is rejected without dispatch.
func TestEncryptedCommandDispatch(t *testing.T) {
	original := config.Global()
	defer config.Set(original)
	name := "encrypted_dispatch_service"
	svc := &blockingCommandService{started: make(chan struct{}), release: make(chan struct{})}
	close(svc.release)
	if err := registry.ServiceRegistry().Register(name, svc); err != nil {
		t.Fatal(err)
	}
	defer registry.ServiceRegistry().Unregister(name)
	config.Set(&config.Config{Services: []*config.ServiceConfig{{Name: name}}})

	reporter := NewWebSocketReporter("", "dispatch-test-secret")
	defer reporter.Stop()
	// 仅启动命令消费协程(不拨号),等价于生产消息路径的调度环节。
	reporter.workers.Add(1)
	go func() {
		defer reporter.workers.Done()
		reporter.runMutationCommands()
	}()

	// 与面板一致的加密信封。
	cmd, err := json.Marshal(map[string]any{"type": "DeleteService", "data": map[string]any{"services": []string{name}}, "requestId": "enc_1"})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := reporter.aesCrypto.Encrypt(cmd)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]any{"encrypted": true, "data": encrypted, "timestamp": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		reporter.handleReceivedMessage(websocket.TextMessage, envelope)
	}()
	select {
	case <-svc.started:
	case <-time.After(3 * time.Second):
		t.Fatal("encrypted DeleteService was not dispatched")
	}
	<-done
}

// TestEncryptedCommandWrongKeyRejected guards the failure half of CROSS-009:
// a ciphertext produced under a different secret must not dispatch anything.
func TestEncryptedCommandWrongKeyRejected(t *testing.T) {
	original := config.Global()
	defer config.Set(original)
	name := "wrong_key_service"
	svc := &blockingCommandService{started: make(chan struct{}), release: make(chan struct{})}
	close(svc.release)
	if err := registry.ServiceRegistry().Register(name, svc); err != nil {
		t.Fatal(err)
	}
	defer registry.ServiceRegistry().Unregister(name)
	config.Set(&config.Config{Services: []*config.ServiceConfig{{Name: name}}})

	reporter := NewWebSocketReporter("", "panel-secret")
	defer reporter.Stop()
	other, err := crypto.NewAESCrypto("attacker-secret")
	if err != nil {
		t.Fatal(err)
	}
	cmd, _ := json.Marshal(map[string]any{"type": "DeleteService", "data": map[string]any{"services": []string{name}}, "requestId": "bad_1"})
	encrypted, err := other.Encrypt(cmd)
	if err != nil {
		t.Fatal(err)
	}
	envelope, _ := json.Marshal(map[string]any{"encrypted": true, "data": encrypted, "timestamp": time.Now().Unix()})

	reporter.handleReceivedMessage(websocket.TextMessage, envelope)
	select {
	case <-svc.started:
		t.Fatal("wrong-key ciphertext must not dispatch a command")
	case <-time.After(200 * time.Millisecond):
	}
}
