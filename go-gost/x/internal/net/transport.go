package net

import (
	"io"
	"time"

	"github.com/go-gost/core/common/bufpool"
)

const (
	bufferSize = 64 * 1024
)

// drainGrace 是一个方向结束后,留给另一方向的排空宽限。半关闭
// 协议(客户端发完请求即 FIN,服务端仍在回包)在旧实现里会被
// 立即掐断响应尾部;现在先到 EOF 的一方不再立刻关闭,另一方在
// 宽限内自然排空。超时仍未结束(对端永不关闭)则返回,避免泄漏。
const drainGrace = 30 * time.Second

func Transport(rw1, rw2 io.ReadWriter) error {
	errc := make(chan error, 2)
	go func() {
		errc <- CopyBuffer(rw1, rw2, bufferSize)
	}()

	go func() {
		errc <- CopyBuffer(rw2, rw1, bufferSize)
	}()

	err1 := <-errc
	select {
	case err2 := <-errc:
		if err1 != nil && err1 != io.EOF {
			return err1
		}
		if err2 != nil && err2 != io.EOF {
			return err2
		}
		return nil
	case <-time.After(drainGrace):
		return nil
	}
}

func CopyBuffer(dst io.Writer, src io.Reader, bufSize int) error {
	buf := bufpool.Get(bufSize)
	defer bufpool.Put(buf)

	_, err := io.CopyBuffer(dst, src, buf)
	return err
}
