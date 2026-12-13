package core

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// A write above 16 MiB must succeed under the configurable defaults; the
// per-record and aggregate limits, not a historical constant, decide refusal.
func TestWriteAndImportPastLegacy16MiB(t *testing.T) {
	if testing.Short() {
		t.Skip("17 MiB record")
	}
	ctx := context.Background()
	source, _, _, sourceSigner := newSignedFixture(t)
	if _, err := source.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("a", 900_000)
	writes := make([]Write, 0, 20)
	for i := range 20 {
		writes = append(writes, Write{Action: CreateRecord, Path: fmt.Sprintf("app.bsky.feed.post/3jqfcqzm3fp%02d", i), Record: postRecord(text + fmt.Sprint(i))})
	}
	if _, err := source.Apply(ctx, Mutation{ID: "large-posts", Rev: "3jqfcqzm3fo2k", Writes: writes}); err != nil {
		t.Fatalf("write past 16 MiB aggregate: %v", err)
	}
	archive, err := source.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(archive) <= 16<<20 {
		t.Fatalf("export %d bytes is not past the old ceiling", len(archive))
	}

	destKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	blocks, actor, signer := &testBlocks{}, &importFixtureActor{testActor: &testActor{}}, testSigner{key: destKey}
	dest, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	first, err := dest.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	actor.phase = AccountPrepared
	actor.mu.Unlock()
	service, err := NewImportService(dest, &importGrant{allow: true}, &trustedSource{signer: sourceSigner, allow: true})
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Subject: "did:example:alice", Proof: "owner"}
	accepted, err := service.Import(ctx, principal, ImportInput{ID: "large-transfer", ExpectedHead: first.Head.Commit, ContentLength: int64(len(archive)), CAR: bytes.NewReader(archive)})
	if err != nil {
		t.Fatalf("import past 16 MiB: %v", err)
	}
	if len(accepted.Snapshot.Records) != 20 {
		t.Fatalf("imported records = %d", len(accepted.Snapshot.Records))
	}
	if _, err = dest.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fp19"); err != nil {
		t.Fatalf("large imported record: %v", err)
	}
}
