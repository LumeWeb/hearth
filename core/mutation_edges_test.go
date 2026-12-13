package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

type registeredBytes struct {
	mu    sync.Mutex
	bytes map[string][]byte
}

func (b *registeredBytes) Put(_ context.Context, actor syntax.DID, id cid.Cid, raw []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bytes == nil {
		b.bytes = map[string][]byte{}
	}
	b.bytes[actor.String()+":"+id.String()] = bytes.Clone(raw)
	return nil
}
func (b *registeredBytes) Get(_ context.Context, actor syntax.DID, id cid.Cid) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.bytes[actor.String()+":"+id.String()]
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(data), nil
}

type registeredMetadata struct {
	mu             sync.Mutex
	refs           map[string]BlobRef
	generation     uint64
	generationText string
}

func (m *registeredMetadata) Register(_ context.Context, actor syntax.DID, ref BlobRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refs == nil {
		m.refs = map[string]BlobRef{}
	}
	m.refs[actor.String()+":"+ref.CID.String()] = ref
	m.generation++
	return nil
}
func (m *registeredMetadata) Lookup(_ context.Context, actor syntax.DID, id cid.Cid) (BlobRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref, ok := m.refs[actor.String()+":"+id.String()]
	if !ok {
		return BlobRef{}, ErrNotFound
	}
	return ref, nil
}

func TestMutationBlobAdmissionRequiresSeparateMatchingBytesAndRegistration(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	objects, metadata := &registeredBytes{}, &registeredMetadata{}
	r, err := NewBlobRepository("did:example:alice", blocks, actor, signer, schemaFunc(func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error { return nil }), objects, metadata)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("pixels")
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum(payload)
	if err != nil {
		t.Fatal(err)
	}
	ref := BlobRef{CID: id, Size: int64(len(payload)), MIMEType: "image/png"}
	input := Mutation{ID: "blob-ref", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: fmt.Appendf(nil, `{"$type":"app.bsky.feed.post","embed":{"image":{"$type":"blob","ref":{"$link":"%s"},"mimeType":"image/png","size":%d}}}`, id, len(payload))}}}
	if _, err = r.Apply(ctx, input); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("unregistered blob accepted: %v", err)
	}
	if err = metadata.Register(ctx, "did:example:alice", ref); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Apply(ctx, input); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("metadata without bytes accepted: %v", err)
	}
	if err = objects.Put(ctx, "did:example:alice", id, []byte("notpix")); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Apply(ctx, input); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("mismatched bytes accepted: %v", err)
	}
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 {
		t.Fatalf("rejected blob advanced actor state: %+v %v", current, err)
	}
	if err = objects.Put(ctx, "did:example:alice", id, payload); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Apply(ctx, input); err != nil {
		t.Fatalf("registered blob rejected: %v", err)
	}
}

func TestMutationRecordSwapsDistinguishAbsentAndCurrentCID(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	absent := cid.Undef
	created, err := r.Apply(ctx, Mutation{ID: "swap-create", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("first"), SwapRecord: &absent}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Apply(ctx, Mutation{ID: "swap-update-stale", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: UpdateRecord, Path: path, Record: postRecord("wrong"), SwapRecord: &absent}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("absent swap over present record accepted: %v", err)
	}
	previous := created.Results[0].CID
	if _, err = r.Apply(ctx, Mutation{ID: "swap-delete", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: DeleteRecord, Path: path, SwapRecord: &previous}}}); err != nil {
		t.Fatal(err)
	}
	if len(actor.intents) != 3 || !actor.intents[2].Operations[0].Before.Equals(previous) || actor.intents[2].Operations[0].After.Defined() {
		t.Fatalf("wrong delete event: %+v", actor.intents)
	}
}

func TestSimultaneousWritesCannotBothPassActorCAS(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	const n = 2
	result := make(chan error, n)
	for i := range n {
		go func(i int) {
			_, err := r.Apply(ctx, Mutation{ID: fmt.Sprintf("racer-%d", i), Rev: "3jqfcqzm3fo2k", SwapCommit: initial.Head.Commit, Writes: []Write{{Action: CreateRecord, Path: fmt.Sprintf("app.bsky.feed.post/3jqfcqzm3fo2%c", 'l'+i), Record: postRecord("race")}}})
			result <- err
		}(i)
	}
	ok, denied := 0, 0
	for range n {
		err := <-result
		if err == nil {
			ok++
		} else if errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalid) {
			denied++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 1 || denied != 1 || len(actor.intents) != 2 {
		t.Fatalf("actor CAS allowed multiple winners: %d accepted %d denied %d intents", ok, denied, len(actor.intents))
	}
	if _, err = r.Export(ctx); err != nil {
		t.Fatalf("winning signed head unservable: %v", err)
	}
}

func TestCancellationDuringMutationStagingLeavesOriginalHead(t *testing.T) {
	base := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(base, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	r, err = NewRepository("did:example:alice", cancelingBlocks{blocks, cancel}, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Apply(ctx, Mutation{ID: "cancel-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("first")}}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled write result: %v", err)
	}
	current, err := actor.Current(base)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 {
		t.Fatalf("canceled write accepted: %+v %v", current, err)
	}
}

func (b *registeredBytes) Delete(_ context.Context, actor syntax.DID, id cid.Cid) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := actor.String() + ":" + id.String()
	if _, ok := b.bytes[key]; !ok {
		return ErrNotFound
	}
	delete(b.bytes, key)
	return nil
}

func (m *registeredMetadata) Unregister(_ context.Context, actor syntax.DID, id cid.Cid) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := actor.String() + ":" + id.String()
	if _, ok := m.refs[key]; !ok {
		return ErrNotFound
	}
	delete(m.refs, key)
	m.generation++
	return nil
}

func (m *registeredMetadata) BlobGeneration(context.Context, syntax.DID) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generationText != "" {
		return m.generationText, nil
	}
	return strconv.FormatUint(m.generation, 10), nil
}

func (m *registeredMetadata) List(_ context.Context, actor syntax.DID) ([]BlobRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := actor.String() + ":"
	out := make([]BlobRef, 0, len(m.refs))
	for key, ref := range m.refs {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			out = append(out, ref)
		}
	}
	return out, nil
}

func (m *registeredMetadata) Usage(_ context.Context, actor syntax.DID) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := actor.String() + ":"
	var count, bytes int64
	for key, ref := range m.refs {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			count++
			bytes += ref.Size
		}
	}
	return count, bytes, nil
}
