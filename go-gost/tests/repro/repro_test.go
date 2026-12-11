package repro

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestProductionUploadRepro(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "e2e.bin")
	cmd := exec.Command("go", "build", "-o", bin, "./e2e")
	cmd.Dir = "../.." // go-gost 根目录
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build e2e: %v\n%s", err, out)
	}

	discard, err := net.Listen("tcp", "127.0.0.1:15201")
	if err != nil {
		t.Fatal(err)
	}
	defer discard.Close()
	go func() {
		for {
			c, err := discard.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64*1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	abs, _ := filepath.Abs(".")
	relay := exec.Command(bin, "-C", filepath.Join(abs, "relay.json"))
	relay.Stdout = os.Stderr
	relay.Stderr = os.Stderr
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Process.Kill()
	time.Sleep(1200 * time.Millisecond)

	entry := exec.Command(bin, "-C", filepath.Join(abs, "entry.json"))
	entry.Stdout = os.Stderr
	entry.Stderr = os.Stderr
	if err := entry.Start(); err != nil {
		t.Fatal(err)
	}
	defer entry.Process.Kill()
	time.Sleep(1200 * time.Millisecond)

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", "127.0.0.1:48174", 5*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("conn %d dial: %w", n, err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(15 * time.Second))
			chunk := bytes.Repeat([]byte("u"), 32*1024)
			for i := 0; i < 64; i++ {
				if _, err := c.Write(chunk); err != nil {
					errCh <- fmt.Errorf("conn %d write %d: %w", n, i, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
