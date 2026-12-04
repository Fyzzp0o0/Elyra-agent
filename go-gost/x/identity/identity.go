// Package identity holds the agent's installation names.
package identity

import (
	"os"
	"path/filepath"
)

const AgentName = "elyra-agent"

func Env(name string) string {
	return os.Getenv(name)
}

func installation(executable string) (dir, binary, service string) {
	if filepath.Base(executable) == AgentName {
		return filepath.Dir(executable), executable, AgentName
	}
	return "/etc/elyra-agent", "/etc/elyra-agent/elyra-agent", AgentName
}

func DataDir() string {
	executable, _ := os.Executable()
	dir, _, _ := installation(executable)
	return dir
}

func BinaryPath() string {
	executable, _ := os.Executable()
	_, binary, _ := installation(executable)
	return binary
}
