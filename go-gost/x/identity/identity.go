// Package identity holds the agent's installation names.
package identity

import (
	"os"
	"path/filepath"
)

const AgentName = "Elyra-Agent"

func Env(name string) string {
	return os.Getenv(name)
}

func installation(executable string) (dir, binary, service string) {
	// 就地升级原则:升级运行中的二进制本身。默认路径只用于无法
	// 定位运行文件的情况(如测试环境)。
	if filepath.IsAbs(executable) && filepath.Base(executable) != "" {
		return filepath.Dir(executable), executable, filepath.Base(executable)
	}
	return "/etc/Elyra-Agent", "/etc/Elyra-Agent/Elyra-Agent", AgentName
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
