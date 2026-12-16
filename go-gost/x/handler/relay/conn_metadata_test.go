package relay

import (
	"bytes"
	"net"
	"testing"
	"time"

	xmetadata "github.com/go-gost/x/metadata"
	mdutil "github.com/go-gost/x/metadata/util"
)

type fakeConn struct {
	net.Conn
	writes [][]byte
}

func (f *fakeConn) Write(b []byte) (int, error) {
	f.writes = append(f.writes, append([]byte(nil), b...))
	return len(b), nil
}
func (f *fakeConn) Read(b []byte) (int, error)  { return 0, nil }
func (f *fakeConn) Close() error                { return nil }
func (f *fakeConn) LocalAddr() net.Addr         { return nil }
func (f *fakeConn) RemoteAddr() net.Addr        { return nil }
func (f *fakeConn) SetDeadline(time.Time) error { return nil }

// TestRelayMetadataDefaults guards AGENT-014 (handler/relay 0 测试包):
// 面板下发的关键 metadata(nodelay/readTimeout/observer 周期下限)解析正确。
func TestRelayMetadataDefaults(t *testing.T) {
	md := xmetadata.NewMetadata(map[string]interface{}{
		"nodelay": "true",
	})
	h := &relayHandler{}
	if err := h.parseMetadata(md); err != nil {
		t.Fatal(err)
	}
	if !h.md.noDelay {
		t.Fatal("nodelay must parse true")
	}
	if h.md.readTimeout != 15*time.Second {
		t.Fatalf("default readTimeout = %v", h.md.readTimeout)
	}
	if h.md.observerPeriod != 5*time.Second {
		t.Fatalf("default observerPeriod = %v", h.md.observerPeriod)
	}
	md2 := xmetadata.NewMetadata(map[string]interface{}{})
	_ = mdutil.GetBool(md2, "unused") // 仅覆盖 util 无副作用
}

// TestTCPConnBufferedWrite guards the relay conn wrapper: a buffered header
// is flushed together with the first data write (single TCP segment).
func TestTCPConnBufferedWrite(t *testing.T) {
	inner := &fakeConn{}
	c := &tcpConn{Conn: inner}
	c.wbuf.Write([]byte("HEADER"))
	n, err := c.Write([]byte("DATA"))
	if err != nil || n != 4 {
		t.Fatalf("write = %d, %v", n, err)
	}
	if len(inner.writes) != 1 || !bytes.Equal(inner.writes[0], []byte("HEADERDATA")) {
		t.Fatalf("writes = %q, want single HEADERDATA segment", inner.writes)
	}
}
