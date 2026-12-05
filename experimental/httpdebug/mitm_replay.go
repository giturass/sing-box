package httpdebug

import (
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
)

// Retain sing's cache, unwrapping and half-close contracts after inspecting a
// ClientHello. Close may race a copier, but cannot release its detached bytes.
type replayConn struct {
	net.Conn
	mu     sync.Mutex
	data   []byte
	closed bool
}

func (c *replayConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.data) > 0 {
		n := copy(p, c.data)
		c.data = c.data[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *replayConn) ReadCached() *buf.Buffer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.data) == 0 {
		return nil
	}
	data := c.data
	c.data = nil
	return buf.As(data)
}

func (c *replayConn) WriteTo(w io.Writer) (int64, error) {
	cached := c.ReadCached()
	if cached == nil {
		return bufio.Copy(w, c.Conn)
	}
	data := cached.Bytes()
	n, err := w.Write(data)
	if n < 0 || n > len(data) {
		n = 0
		err = io.ErrShortWrite
	}
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.mu.Lock()
		if !c.closed {
			c.data = append(data[n:], c.data...)
		}
		c.mu.Unlock()
		return int64(n), err
	}
	copied, err := bufio.Copy(w, c.Conn)
	return int64(n) + copied, err
}

func (c *replayConn) ReadFrom(r io.Reader) (int64, error) { return bufio.Copy(c.Conn, r) }
func (c *replayConn) Upstream() any                       { return c.Conn }
func (c *replayConn) ReaderReplaceable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.data) == 0
}
func (c *replayConn) WriterReplaceable() bool { return true }
func (c *replayConn) CloseWrite() error {
	if half, ok := streamCloseWriter(c.Conn); ok {
		return half.CloseWrite()
	}
	return c.Close()
}
func (c *replayConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.data = nil
	c.mu.Unlock()
	return c.Conn.Close()
}
