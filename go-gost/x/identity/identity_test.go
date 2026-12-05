package identity

import "testing"

func TestEnvironmentVariables(t *testing.T) {
	t.Setenv("ELYRA_AGENT_CONTAINER", "1")
	if got := Env("ELYRA_AGENT_CONTAINER"); got != "1" {
		t.Fatalf("value = %q", got)
	}
	t.Setenv("ELYRA_AGENT_CONTAINER", "")
	if got := Env("ELYRA_AGENT_CONTAINER"); got != "" {
		t.Fatalf("empty value = %q", got)
	}
}

func TestInstallationFollowsRunningBinary(t *testing.T) {
	for _, tc := range []struct{ executable, dir, binary, service string }{
		{"/etc/elyra-agent/elyra-agent", "/etc/elyra-agent", "/etc/elyra-agent/elyra-agent", "elyra-agent"},
		// 旧安装/自定义路径:就地升级
		{"/tmp/test-agent", "/tmp", "/tmp/test-agent", "test-agent"},
		{"/etc/flyx-agent/flyx-agent", "/etc/flyx-agent", "/etc/flyx-agent/flyx-agent", "flyx-agent"},
	} {
		t.Run(tc.executable, func(t *testing.T) {
			dir, binary, service := installation(tc.executable)
			if dir != tc.dir || binary != tc.binary || service != tc.service {
				t.Fatalf("installation = %q %q %q", dir, binary, service)
			}
		})
	}
}
