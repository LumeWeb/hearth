// Package websocket adapts a host-mounted HTTP upgrade to Hearth's bounded
// event stream. The host chooses listener, TLS, origin policy, and logger.
package websocket

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	wire "github.com/gobwas/ws"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/stream"
	"go.uber.org/zap"
)

// Authenticator resolves the request principal. Its error text is logged at
// warn when authentication fails, so implementations must not include
// credentials in returned errors.
type Authenticator func(*http.Request) (core.Principal, error)
type OriginPolicy func(*http.Request) bool
type Handler struct {
	transport *stream.EventTransport
	auth      Authenticator
	origin    OriginPolicy
	logger    *zap.Logger
	shutdown  context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closing   bool
	active    sync.WaitGroup
	once      sync.Once
	done      chan struct{}
}

func NewHandler(transport *stream.EventTransport, auth Authenticator, origin OriginPolicy) (*Handler, error) {
	return NewHandlerWithLogger(nil, transport, auth, origin)
}

// NewHandlerWithLogger is NewHandler with a parent-configured logger. A nil
// logger disables output without changing protocol behavior. Authentication
// error text is logged, so authenticators must not include credentials.
func NewHandlerWithLogger(logger *zap.Logger, transport *stream.EventTransport, auth Authenticator, origin OriginPolicy) (*Handler, error) {
	if transport == nil || auth == nil || origin == nil {
		return nil, core.ErrInvalid
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Handler{transport: transport, auth: auth, origin: origin, logger: logger, shutdown: ctx, cancel: cancel, done: make(chan struct{})}, nil
}
func (h *Handler) Close(ctx context.Context) error {
	if h == nil {
		return core.ErrInvalid
	}
	h.once.Do(func() {
		h.mu.Lock()
		h.closing = true
		h.cancel()
		h.mu.Unlock()
		go func() { h.active.Wait(); close(h.done) }()
	})
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	h.active.Add(1)
	h.mu.Unlock()
	defer h.active.Done()
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(h.shutdown, cancel)
	defer func() { stop(); cancel() }()
	if r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) > 1 || len(q) > 0 && len(q["cursor"]) != 1 {
		http.Error(w, "invalid cursor", http.StatusBadRequest)
		return
	}
	var cursor *int64
	if values, ok := q["cursor"]; ok {
		raw := values[0]
		if raw == "" {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		for _, digit := range raw {
			if digit < '0' || digit > '9' {
				http.Error(w, "invalid cursor", http.StatusBadRequest)
				return
			}
		}
		value, e := strconv.ParseInt(raw, 10, 64)
		if e != nil || value > 9007199254740991 {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		cursor = &value
	}
	if !h.origin(r) {
		h.logger.Warn("subscription origin denied", zap.String("path", r.URL.Path))
		http.Error(w, "origin denied", http.StatusForbidden)
		return
	}
	p, err := h.auth(r)
	if err != nil {
		h.logger.Warn("subscription authentication denied", zap.Error(err), zap.String("path", r.URL.Path))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, buffer, _, err := (wire.HTTPUpgrader{Timeout: time.Second}).Upgrade(r, w)
	if err != nil {
		h.logger.Warn("websocket upgrade failed", zap.Error(err), zap.String("path", r.URL.Path))
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	var input io.Reader = conn
	if buffer != nil && buffer.Reader != nil {
		input = buffer.Reader
	}
	socket, err := newSocket(conn, input)
	if err != nil {
		_ = conn.Close()
		return
	}
	if _, err = h.transport.Serve(ctx, p, cursor, socket); err != nil {
		switch {
		case errors.Is(err, core.ErrDenied):
			h.logger.Warn("subscription denied", zap.Error(err), zap.String("subject", p.Subject.String()), zap.String("path", r.URL.Path))
		case errors.Is(err, stream.ErrConsumerTooSlow), errors.Is(err, context.DeadlineExceeded):
			h.logger.Warn("subscription stalled", zap.Error(err), zap.String("subject", p.Subject.String()), zap.String("path", r.URL.Path))
		case errors.Is(err, context.Canceled):
			h.logger.Debug("subscription closed", zap.String("path", r.URL.Path))
		default:
			h.logger.Warn("subscription ended", zap.Error(err), zap.String("subject", p.Subject.String()), zap.String("path", r.URL.Path))
		}
	}
}
