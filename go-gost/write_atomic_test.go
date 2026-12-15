package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWriteFileAtomicWritesContentAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := []byte("{\"addr\":\"panel.example.com:6365\",\"secret\":\"s\"}\n")
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatalf("content = %q, want %q", got, data)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 600", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cfg-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestWriteFileAtomicCreatesMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := writeFileAtomic(path, []byte("fresh"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "fresh" {
		t.Fatalf("content = %q", got)
	}
}

func TestWriteFileAtomicReplacesLongerContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "short" {
		t.Fatalf("content = %q, want %q (no trailing garbage)", got, "short")
	}
}

func TestWriteFileAtomicConcurrentWritersLeaveWholeContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	payloads := make([][]byte, 16)
	for i := range payloads {
		payloads[i] = []byte(strings.Repeat(fmt.Sprintf("writer-%02d:", i), 64))
	}
	var wg sync.WaitGroup
	for i := range payloads {
		wg.Add(1)
		go func(p []byte) {
			defer wg.Done()
			for j := 0; j < 16; j++ {
				_ = writeFileAtomic(path, p, 0o600)
			}
		}(payloads[i])
	}
	wg.Wait()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range payloads {
		if string(got) == string(p) {
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("perm = %o, want 600", fi.Mode().Perm())
			}
			return // 完整落盘,无撕裂
		}
	}
	t.Fatalf("final content is torn: %q", got)
}
