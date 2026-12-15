package main

import (
	"testing"
	"time"
)

func TestWaitServesReturnsWhenAllDone(t *testing.T) {
	p := &program{}
	p.serveWG.Add(2)
	go func() {
		defer p.serveWG.Done()
		time.Sleep(10 * time.Millisecond)
	}()
	go func() {
		defer p.serveWG.Done()
		time.Sleep(20 * time.Millisecond)
	}()
	start := time.Now()
	p.waitServes(2 * time.Second)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitServes took %v", elapsed)
	}
}

func TestWaitServesTimesOutOnStuckServe(t *testing.T) {
	p := &program{}
	p.serveWG.Add(1) // 永不 Done,模拟卡死的 Serve
	start := time.Now()
	p.waitServes(50 * time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("waitServes returned after %v, want roughly 50ms", elapsed)
	}
	// 释放计数器,让内部 Wait goroutine 退出。
	p.serveWG.Done()
}
