package stream

import (
	"bytes"
	"context"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
)

// EventSocket is already upgraded; its peer context must notice disconnects
// even when no events are being written. Abort unblocks any pending I/O.
type EventSocket interface {
	PeerContext(context.Context) context.Context
	WriteBinary(context.Context, []byte) error
	Close(context.Context, int) error
	Abort() error
}
type TransportResult struct {
	Messages     int
	LastSequence int64
}
type EventTransport struct {
	subscriber                 *Subscriber
	writeTimeout, closeTimeout time.Duration
}

func NewEventTransport(subscriber *Subscriber, writeTimeout, closeTimeout time.Duration) (*EventTransport, error) {
	if subscriber == nil || writeTimeout <= 0 || closeTimeout <= 0 {
		return nil, hearth.ErrInvalid
	}
	return &EventTransport{subscriber, writeTimeout, closeTimeout}, nil
}
func eventControl(ctx context.Context, cause error) ([]byte, bool) {
	name := ""
	informational := false
	switch {
	case errors.Is(cause, ErrFutureCursor):
		name = "FutureCursor"
	case errors.Is(cause, ErrConsumerTooSlow):
		name = "ConsumerTooSlow"
	case errors.Is(cause, ErrCursorExpired):
		name = "OutdatedCursor"
		informational = true
	default:
		return nil, false
	}
	if ctx.Err() != nil {
		return nil, false
	}
	var header, body []byte
	var err error
	if informational {
		header, err = atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": "#info"})
		if err == nil {
			var buffer bytes.Buffer
			err = (&comatproto.SyncSubscribeRepos_Info{Name: name}).MarshalCBOR(&buffer)
			body = buffer.Bytes()
		}
	} else {
		header, err = atdata.MarshalCBOR(map[string]any{"op": int64(-1)})
		if err == nil {
			body, err = atdata.MarshalCBOR(map[string]any{"error": name})
		}
	}
	if err != nil {
		return nil, false
	}
	return append(header, body...), true
}
func (t *EventTransport) Serve(ctx context.Context, p hearth.Principal, cursor *int64, socket EventSocket) (result TransportResult, err error) {
	if socket == nil {
		return result, hearth.ErrInvalid
	}
	defer func() { err = errors.Join(err, socket.Abort()) }()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if t == nil || t.subscriber == nil {
		return result, hearth.ErrInvalid
	}
	peer := socket.PeerContext(ctx)
	if peer == nil {
		return result, hearth.ErrInvalid
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(peer, cancel)
	defer func() { stop(); cancel() }()
	if peer.Err() != nil {
		cancel()
	}
	stream, cause := t.subscriber.Open(work, p, cursor)
	if stream != nil {
		// Close releases the subscription; the transport reports its own result and socket errors.
		defer func() { _ = stream.Close() }()
	}
	for cause == nil {
		if e := work.Err(); e != nil {
			return result, e
		}
		var frame StreamFrame
		frame, cause = stream.Next()
		if cause != nil {
			break
		}
		if frame.Sequence <= result.LastSequence || len(frame.Bytes) == 0 || len(frame.Bytes)+14 > hearth.MaxEventFrameBytes {
			cause = hearth.ErrInvalid
			break
		}
		writeCtx, release := context.WithTimeout(work, t.writeTimeout)
		e := socket.WriteBinary(writeCtx, frame.Bytes)
		if writeCtx.Err() != nil {
			e = writeCtx.Err()
		}
		release()
		if e != nil {
			return result, e
		}
		result.Messages++
		result.LastSequence = frame.Sequence
		if peer.Err() != nil {
			return result, peer.Err()
		}
	}
	if e := work.Err(); e != nil {
		return result, e
	}
	if control, ok := eventControl(work, cause); ok {
		writeCtx, release := context.WithTimeout(work, t.writeTimeout)
		e := socket.WriteBinary(writeCtx, control)
		release()
		if e != nil {
			return result, errors.Join(cause, e)
		}
		closeCtx, done := context.WithTimeout(ctx, t.closeTimeout)
		e = socket.Close(closeCtx, 1000)
		done()
		return result, errors.Join(cause, e)
	}
	return result, cause
}
