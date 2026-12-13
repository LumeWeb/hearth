package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
)

type testPublishedFrame struct {
	Sequence int64
	Bytes    []byte
}

type localEventLog struct {
	mu        sync.Mutex
	encoder   EventFrameEncoder
	frames    []testPublishedFrame
	payloads  map[int64][]byte
	receipts  map[int64]string
	loseReply bool
}

func (l *localEventLog) Append(ctx context.Context, event QueuedIntent) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !event.ValidKind() {
		return "", ErrInvalid
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	if prior, ok := l.payloads[event.Sequence]; ok {
		if !bytes.Equal(prior, encoded) {
			return "", ErrConflict
		}
		if l.loseReply {
			return l.receipts[event.Sequence], errors.New("event reply lost")
		}
		return l.receipts[event.Sequence], nil
	}
	if event.Sequence != int64(len(l.frames)+1) {
		return "", ErrConflict
	}
	frame, err := l.encoder.Encode(ctx, event, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		return "", err
	}
	if l.payloads == nil {
		l.payloads = map[int64][]byte{}
		l.receipts = map[int64]string{}
	}
	sum := sha256.Sum256(frame)
	receipt := hex.EncodeToString(sum[:])
	l.frames = append(l.frames, testPublishedFrame{Sequence: event.Sequence, Bytes: bytes.Clone(frame)})
	l.payloads[event.Sequence] = bytes.Clone(encoded)
	l.receipts[event.Sequence] = receipt
	if l.loseReply {
		return receipt, errors.New("event reply lost")
	}
	return receipt, nil
}
func TestAccountFrameUsesRetainedTransitionReceiptNotCurrentPhase(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if err := actor.Transition(ctx, AccountActive, AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	queued, found, err := actor.Next(ctx)
	if err != nil || !found {
		t.Fatalf("accepted genesis missing from outbox: %v", err)
	}
	if err = actor.Acknowledge(ctx, queued, "prior-durable"); err != nil {
		t.Fatal(err)
	}
	queued, found, err = actor.Next(ctx)
	if err != nil || !found || queued.Account == nil || queued.Account.Phase != AccountDeactivated {
		t.Fatalf("account transition not retained: %+v %v", queued, err)
	}
	encoder, err := NewEventEncoder(r)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := encoder.Encode(ctx, queued, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	header, err := atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": "#account"})
	if err != nil || !bytes.HasPrefix(frame, header) {
		t.Fatalf("account envelope invalid: %v", err)
	}
	var account comatproto.SyncSubscribeRepos_Account
	if err = account.UnmarshalCBOR(bytes.NewReader(frame[len(header):])); err != nil || account.Active || account.Status == nil || *account.Status != "deactivated" || account.Seq != 2 {
		t.Fatalf("indigo account body invalid: %+v %v", account, err)
	}
	if err = actor.Transition(ctx, AccountDeactivated, AccountActive); err != nil {
		t.Fatal(err)
	}
	if _, err = encoder.Encode(ctx, queued, time.Now()); err != nil {
		t.Fatalf("past transition lost after later phase: %v", err)
	}
	changed := queued
	changed.Account = &AccountIntent{Phase: AccountActive}
	if _, err = encoder.Encode(ctx, changed, time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("substituted phase encoded: %v", err)
	}
	changed = queued
	changed.OperationID = "acct:unknown"
	if _, err = encoder.Encode(ctx, changed, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing account receipt encoded: %v", err)
	}
}

func TestPublisherRetriesLostEventAppendWithoutDuplicatingReplay(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	encoder, err := NewEventEncoder(r)
	if err != nil {
		t.Fatal(err)
	}
	log := &localEventLog{encoder: encoder, loseReply: true}
	publisher, err := NewPublisher(actor, log)
	if err != nil {
		t.Fatal(err)
	}
	first, err := publisher.PublishOne(ctx)
	if err == nil || first.Published || len(log.frames) != 1 || first.Receipt == "" {
		t.Fatalf("lost append reply called published: %+v %v", first, err)
	}
	log.loseReply = false
	recovered, err := publisher.PublishOne(ctx)
	if err != nil || !recovered.Published || recovered.Receipt != first.Receipt || len(log.frames) != 1 {
		t.Fatalf("event append duplicated instead of reconciled: %+v %v frames=%d", recovered, err, len(log.frames))
	}
	if _, err = r.Apply(ctx, Mutation{ID: "replayed-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("new")}}}); err != nil {
		t.Fatal(err)
	}
	if item, err := publisher.PublishOne(ctx); err != nil || !item.Published || len(log.frames) != 2 {
		t.Fatalf("commit event not appended: %+v %v", item, err)
	}
}
