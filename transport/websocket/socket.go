package websocket

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	wire "github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/stream"
)

// A socket serializes server writes across event frames and peer control
// replies. The reader drains only bounded peer frames and notices idle EOF.
type socket struct {
	conn                   net.Conn
	input                  io.Reader
	writer                 chan struct{}
	done                   chan struct{}
	monitorOnce, closeOnce sync.Once
	started                bool
	peer                   context.Context
	closeErr               error
}

var _ stream.EventSocket = (*socket)(nil)

func newSocket(conn net.Conn, input io.Reader) (*socket, error) {
	if conn == nil {
		return nil, core.ErrInvalid
	}
	if input == nil {
		input = conn
	}
	s := &socket{conn: conn, input: input, writer: make(chan struct{}, 1), done: make(chan struct{})}
	s.writer <- struct{}{}
	return s, nil
}
func (s *socket) closeConn() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.conn.Close()
		if errors.Is(s.closeErr, net.ErrClosed) {
			s.closeErr = nil
		}
	})
	return s.closeErr
}
func (s *socket) Abort() error {
	// Wake a reader blocked on a peer that sent no frames before closing.
	if s.conn != nil {
		_ = s.conn.SetReadDeadline(time.Now())
	}
	err := s.closeConn()
	if s.started {
		<-s.done
	}
	return err
}
func (s *socket) PeerContext(parent context.Context) context.Context {
	s.monitorOnce.Do(func() {
		ctx, cancel := context.WithCancel(parent)
		s.peer = ctx
		s.started = true
		stop := context.AfterFunc(ctx, func() { _ = s.closeConn() })
		go func() {
			defer close(s.done)
			defer cancel()
			defer stop()
			// Abort waits for this reader and returns the stored close error.
			defer func() { _ = s.closeConn() }()
			reader := wsutil.Reader{Source: s.input, State: wire.StateServerSide, CheckUTF8: true}
			reader.OnIntermediate = func(header wire.Header, body io.Reader) error { return s.control(ctx, header, body) }
			var discard [1024]byte
			for {
				header, err := reader.NextFrame()
				if err != nil || header.Length > 65536 {
					return
				}
				if header.OpCode.IsControl() {
					if err = s.control(ctx, header, &reader); err != nil || header.OpCode == wire.OpClose {
						return
					}
					continue
				}
				for {
					_, err = reader.Read(discard[:])
					if err != nil {
						break
					}
				}
				if err != io.EOF {
					return
				}
			}
		}()
	})
	return s.peer
}
func (s *socket) control(parent context.Context, header wire.Header, body io.Reader) error {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	return s.write(ctx, func(w io.Writer) error { return wsutil.ControlFrameHandler(w, wire.StateServerSide)(header, body) })
}
func (s *socket) write(ctx context.Context, fn func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return core.ErrInvalid
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.writer:
	}
	defer func() { s.writer <- struct{}{} }()
	stop := context.AfterFunc(ctx, func() { _ = s.closeConn() })
	defer stop()
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	err := fn(s.conn)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
func (s *socket) WriteBinary(ctx context.Context, data []byte) error {
	return s.write(ctx, func(w io.Writer) error { return wsutil.WriteServerBinary(w, data) })
}
func (s *socket) Close(ctx context.Context, code int) error {
	return s.write(ctx, func(w io.Writer) error {
		return wsutil.WriteServerMessage(w, wire.OpClose, wire.NewCloseFrameBody(wire.StatusCode(code), ""))
	})
}
