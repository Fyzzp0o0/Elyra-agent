package elyrax

import (
	"encoding/binary"

	codec "github.com/go-gost/x/internal/elyrax"
)

// codecBuildPayload 复用内部 64B 定长载荷布局。
func codecBuildPayload(route string, token []byte) []byte {
	return codec.BuildPayload(route, token)
}

var _ = binary.BigEndian
