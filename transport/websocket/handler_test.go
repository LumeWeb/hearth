package websocket

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wire "github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/stream"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

type fixtureLog struct{ frame []byte }

func (s fixtureLog) Range(context.Context) (stream.EventRange, error) {
	return stream.EventRange{Floor: 0, HighWater: 1}, nil
}
func (s fixtureLog) ReadAfter(_ context.Context, seq int64, max int) ([]stream.StreamFrame, error) {
	if seq != 0 || max != 1 {
		return nil, core.ErrInvalid
	}
	return []stream.StreamFrame{{Sequence: 1, Bytes: bytes.Clone(s.frame)}}, nil
}

type allowSubscription struct{}

func (allowSubscription) AuthorizeSubscribe(context.Context, core.Principal) error { return nil }

type policyError struct{ err error }

func (p policyError) AuthorizeSubscribe(context.Context, core.Principal) error { return p.err }

func testTransport(t *testing.T, policy stream.SubscribePolicy) *stream.EventTransport {
	t.Helper()
	sub, err := stream.NewSubscriber(fixtureLog{frame: []byte{1, 2, 3}}, policy, stream.PollingEventWaiter{Interval: time.Millisecond * 10}, 5)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := stream.NewEventTransport(sub, time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return transport
}

func TestPreUpgradeDenialIsLogged(t *testing.T) {
	transport := testTransport(t, allowSubscription{})
	for _, test := range []struct {
		name    string
		auth    func(*http.Request) (core.Principal, error)
		origin  func(*http.Request) bool
		code    int
		message string
	}{
		{"authentication", func(*http.Request) (core.Principal, error) { return core.Principal{}, core.ErrDenied }, func(*http.Request) bool { return true }, http.StatusUnauthorized, "subscription authentication denied"},
		{"origin", func(*http.Request) (core.Principal, error) { return core.Principal{}, nil }, func(*http.Request) bool { return false }, http.StatusForbidden, "subscription origin denied"},
	} {
		t.Run(test.name, func(t *testing.T) {
			coreLogger, records := observer.New(zap.WarnLevel)
			handler, err := NewHandlerWithLogger(zap.New(coreLogger), transport, test.auth, test.origin)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.sync.subscribeRepos", nil))
			if response.Code != test.code {
				t.Fatalf("status %d, want %d", response.Code, test.code)
			}
			entries := records.FilterMessage(test.message).All()
			fields := entries[0].ContextMap()
			if len(entries) != 1 || entries[0].Level != zap.WarnLevel || fields["path"] != "/xrpc/com.atproto.sync.subscribeRepos" {
				t.Fatalf("record: %+v", entries)
			}
			if _, ok := fields["origin"]; ok {
				t.Fatalf("origin header logged: %+v", fields)
			}
		})
	}
}

func TestNilLoggerDenialDoesNotPanic(t *testing.T) {
	handler, err := NewHandlerWithLogger(nil, testTransport(t, allowSubscription{}), func(*http.Request) (core.Principal, error) {
		return core.Principal{}, core.ErrDenied
	}, func(*http.Request) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.sync.subscribeRepos", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", response.Code)
	}
}

func TestUpgradeFailureIsLogged(t *testing.T) {
	coreLogger, records := observer.New(zap.WarnLevel)
	handler, err := NewHandlerWithLogger(zap.New(coreLogger), testTransport(t, allowSubscription{}), func(*http.Request) (core.Principal, error) { return core.Principal{}, nil }, func(*http.Request) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	response, err := http.Get(server.URL + "/xrpc/com.atproto.sync.subscribeRepos")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", response.StatusCode)
	}
	deadline := time.Now().Add(2 * time.Second)
	for records.FilterMessage("websocket upgrade failed").Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	entries := records.FilterMessage("websocket upgrade failed").All()
	if len(entries) != 1 || entries[0].Level != zap.WarnLevel {
		t.Fatalf("upgrade failure records: %+v", entries)
	}
}

func TestTransportErrorIsLogged(t *testing.T) {
	for _, test := range []struct {
		name    string
		err     error
		message string
		level   zapcore.Level
	}{
		{"denied", core.ErrDenied, "subscription denied", zap.WarnLevel},
		{"stalled", stream.ErrConsumerTooSlow, "subscription stalled", zap.WarnLevel},
		{"deadline", context.DeadlineExceeded, "subscription stalled", zap.WarnLevel},
		{"canceled", context.Canceled, "subscription closed", zap.DebugLevel},
		{"invalid", core.ErrInvalid, "subscription ended", zap.WarnLevel},
	} {
		t.Run(test.name, func(t *testing.T) {
			coreLogger, records := observer.New(zap.DebugLevel)
			handler, err := NewHandlerWithLogger(zap.New(coreLogger), testTransport(t, policyError{err: test.err}), func(*http.Request) (core.Principal, error) {
				return core.Principal{Subject: "did:web:alice.example.com"}, nil
			}, func(*http.Request) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(handler)
			defer server.Close()
			wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/xrpc/com.atproto.sync.subscribeRepos"
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, _, _, err := wire.Dial(ctx, wsURL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			deadline := time.Now().Add(2 * time.Second)
			for records.FilterMessage(test.message).Len() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			entries := records.FilterMessage(test.message).All()
			if len(entries) != 1 || entries[0].Level != test.level {
				t.Fatalf("record: %+v all=%+v", entries, records.All())
			}
			if test.name == "denied" {
				fields := entries[0].ContextMap()
				if fields["subject"] != "did:web:alice.example.com" || fields["error"] == nil {
					t.Fatalf("denied fields: %+v", fields)
				}
			}
		})
	}
}

func TestNetworkReplayAndBoundedShutdown(t *testing.T) {
	sub, err := stream.NewSubscriber(fixtureLog{frame: []byte{1, 2, 3}}, allowSubscription{}, stream.PollingEventWaiter{Interval: time.Millisecond * 10}, 5)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := stream.NewEventTransport(sub, time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(transport, func(*http.Request) (core.Principal, error) { return core.Principal{}, nil }, func(*http.Request) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	response, err := http.Get(server.URL + "/?cursor=broken")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatalf("invalid cursor: %d", response.StatusCode)
	}
	url := "ws" + strings.TrimPrefix(server.URL, "http") + "/?cursor=0"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, buffer, _, err := wire.Dial(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close websocket: %v", err)
		}
	}()
	if err = conn.SetReadDeadline(time.Now().Add(time.Second * 2)); err != nil {
		t.Fatal(err)
	}
	input := io.Reader(conn)
	if buffer != nil {
		input = buffer
	}
	rwc := struct {
		io.Reader
		io.Writer
	}{input, conn}
	frame, err := wsutil.ReadServerBinary(rwc)
	if err != nil || !bytes.Equal(frame, []byte{1, 2, 3}) {
		t.Fatalf("network frame %x: %v", frame, err)
	}
	closeCtx, done := context.WithTimeout(context.Background(), time.Second*3)
	defer done()
	if err = handler.Close(closeCtx); err != nil {
		t.Fatalf("idle peer prevented shutdown: %v", err)
	}
	if err = handler.Close(closeCtx); err != nil {
		t.Fatalf("repeated shutdown: %v", err)
	}
	if _, err = wsutil.ReadServerBinary(rwc); err == nil {
		t.Fatal("peer remained open after shutdown")
	}
	response, err = http.Get(server.URL + "/?cursor=0")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 503 {
		t.Fatalf("closed handler admitted request: %d", response.StatusCode)
	}
	if closeCtx.Err() != nil {
		t.Fatal(closeCtx.Err())
	}
}
