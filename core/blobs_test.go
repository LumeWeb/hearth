package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multibase"
)

type blobGrant struct {
	read, upload, inventory                   bool
	uploadChecks, readChecks, inventoryChecks int
}

func (p *blobGrant) AuthorizeBlobUpload(_ context.Context, principal Principal, actor syntax.DID, _ string) error {
	p.uploadChecks++
	if !p.upload || principal.Subject != actor || principal.Proof != "live-owner" {
		return ErrDenied
	}
	return nil
}
func (p *blobGrant) AuthorizeBlobRead(context.Context, syntax.DID) error {
	p.readChecks++
	if !p.read {
		return ErrDenied
	}
	return nil
}
func (p *blobGrant) AuthorizeBlobInventory(_ context.Context, principal Principal, actor syntax.DID, missing bool) error {
	p.inventoryChecks++
	if missing && (!p.inventory || principal.Subject != actor || principal.Proof != "live-owner") {
		return ErrDenied
	}
	return nil
}

func newBlobServiceFixture(t *testing.T) (*Repository, *Blobs, *testActor, *registeredBytes, *registeredMetadata, *blobGrant) {
	t.Helper()
	_, blocks, actor, signer := newSignedFixture(t)
	objects, registry, grant := &registeredBytes{}, &registeredMetadata{}, &blobGrant{read: true, upload: true, inventory: true}
	repo, err := NewBlobRepository("did:example:alice", blocks, actor, signer, schemaFunc(func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error { return nil }), objects, registry)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewBlobs("did:example:alice", repo, grant)
	if err != nil {
		t.Fatal(err)
	}
	return repo, service, actor, objects, registry, grant
}
func blobRecord(ref BlobRef) []byte {
	return fmt.Appendf(nil, `{"$type":"app.bsky.feed.post","embed":{"$type":"blob","ref":{"$link":%q},"mimeType":%q,"size":%d}}`, ref.CID.String(), ref.MIMEType, ref.Size)
}

func TestBlobUploadIsPrivateUntilSignedCurrentAssociation(t *testing.T) {
	ctx := context.Background()
	repo, service, actor, _, _, grant := newBlobServiceFixture(t)
	initial, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	if _, err = service.Upload(ctx, Principal{Subject: "did:example:alice"}, "image/png", bytes.NewReader(png)); !errors.Is(err, ErrDenied) {
		t.Fatalf("upload without live owner grant: %v", err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/jpeg", bytes.NewReader(png))
	if err != nil || ref.MIMEType != "image/png" || ref.Size != int64(len(png)) {
		t.Fatalf("incorrect sniffed upload: %+v %v", ref, err)
	}
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 {
		t.Fatalf("upload changed accepted repository: %+v %v", current, err)
	}
	if _, err = service.Get(ctx, ref.CID); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("unreferenced staged blob exposed: %v", err)
	}
	inventory, err := service.List(ctx, Principal{}, false, 10, "")
	if err != nil || len(inventory.Items) != 0 {
		t.Fatalf("unreferenced staged blob listed: %+v %v", inventory, err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "wrong-ref", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(BlobRef{CID: ref.CID, Size: ref.Size + 1, MIMEType: ref.MIMEType})}}}); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("mismatched signed reference accepted: %v", err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	if _, err = repo.Apply(ctx, Mutation{ID: "right-ref", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	got, err := service.Get(ctx, ref.CID)
	if err != nil || got.Ref != ref || !bytes.Equal(got.Bytes, png) {
		t.Fatalf("associated blob unreadable: %+v %v", got, err)
	}
	got.Bytes[0] = '!'
	again, err := service.Get(ctx, ref.CID)
	if err != nil || !bytes.Equal(again.Bytes, png) {
		t.Fatalf("blob read aliases stored bytes: %+v %v", again, err)
	}
	grant.read = false
	if _, err = service.Get(ctx, ref.CID); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked public read still active: %v", err)
	}
	grant.read = true
	if _, err = repo.Apply(ctx, Mutation{ID: "unlink", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: DeleteRecord, Path: path}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Get(ctx, ref.CID); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("unlinked blob remains visible: %v", err)
	}
	if grant.uploadChecks < 3 || grant.readChecks < 4 {
		t.Fatalf("policy not renewed: uploads=%d reads=%d", grant.uploadChecks, grant.readChecks)
	}
}

func TestBlobRecoveryInventoryIsOwnerOnlyAndCursorExpiresOnChange(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, grant := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	refs := make([]BlobRef, 0, 2)
	for i, key := range []string{"3jqfcqzm3fo2k", "3jqfcqzm3fo2l"} {
		ref, err := service.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{0, byte(i), 0}))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
		if _, err = repo.Apply(ctx, Mutation{ID: key, Rev: syntax.TID(key), Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + key, Record: blobRecord(ref)}}}); err != nil {
			t.Fatal(err)
		}
	}
	page, err := service.List(ctx, Principal{}, false, 1, "")
	if err != nil || len(page.Items) != 1 || page.Cursor == "" {
		t.Fatalf("public current first page: %+v %v", page, err)
	}
	next, err := service.List(ctx, Principal{}, false, 1, page.Cursor)
	if err != nil || len(next.Items) != 1 || next.Items[0].CID == page.Items[0].CID || next.Cursor != "" {
		t.Fatalf("public current second page: %+v %v", next, err)
	}
	if _, err = service.List(ctx, Principal{}, true, 10, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("anonymous missing inventory exposed: %v", err)
	}
	if err = registry.Unregister(ctx, "did:example:alice", refs[0].CID); err != nil {
		t.Fatal(err)
	}
	if _, err = service.List(ctx, Principal{}, false, 1, page.Cursor); !errors.Is(err, ErrConflict) {
		t.Fatalf("cursor survived metadata change: %v", err)
	}
	missing, err := service.List(ctx, owner, true, 10, "")
	if err != nil || len(missing.Items) != 1 || !missing.Items[0].CID.Equals(refs[0].CID) {
		t.Fatalf("owner recovery inventory wrong: %+v %v", missing, err)
	}
	count, err := service.ExpectedCount(ctx, owner)
	if err != nil || count != 2 {
		t.Fatalf("current expected blob count: %d %v", count, err)
	}
	grant.read = false
	if _, err = service.List(ctx, Principal{}, false, 10, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("inactive public inventory exposed: %v", err)
	}
	if _, err = service.List(ctx, owner, true, 10, ""); err != nil {
		t.Fatalf("owner inactive recovery denied: %v", err)
	}
	grant.inventory = false
	if _, err = service.List(ctx, owner, true, 10, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked owner inventory exposed: %v", err)
	}
}

func TestBlobInventoryKeepsPrintableCIDOrderAndCanonicalCursor(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	var refs []BlobRef
	for _, item := range []struct {
		value byte
		key   string
	}{{2, "3jqfcqzm3fo2k"}, {7, "3jqfcqzm3fo2l"}} {
		ref, err := service.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{0, item.value, 0}))
		if err != nil {
			t.Fatal(err)
		}
		record := blobRecord(ref)
		if item.value == 7 {
			alternate, err := ref.CID.StringOfBase(multibase.Base58BTC)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := cid.Decode(alternate)
			if err != nil || !parsed.Equals(ref.CID) || alternate == ref.CID.String() {
				t.Fatalf("alternative CID representation: %s %v", alternate, err)
			}
			record = bytes.Replace(record, []byte(ref.CID.String()), []byte(alternate), 1)
		}
		if _, err := repo.Apply(ctx, Mutation{ID: item.key, Rev: syntax.TID(item.key), Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + item.key, Record: record}}}); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	if refs[0].CID.String() >= refs[1].CID.String() || refs[0].CID.KeyString() <= refs[1].CID.KeyString() {
		t.Fatalf("expected opposite printable and binary CID orders: %s %s", refs[0].CID, refs[1].CID)
	}
	first, err := service.List(ctx, Principal{}, false, 1, "")
	if err != nil || len(first.Items) != 1 || !first.Items[0].CID.Equals(refs[0].CID) || first.Cursor == "" {
		t.Fatalf("first printable-CID page: %+v %v", first, err)
	}
	second, err := service.List(ctx, Principal{}, false, 1, first.Cursor)
	if err != nil || len(second.Items) != 1 || !second.Items[0].CID.Equals(refs[1].CID) || second.Cursor != "" {
		t.Fatalf("second printable-CID page: %+v %v", second, err)
	}
	encoded, err := base64.RawURLEncoding.DecodeString(first.Cursor)
	var position blobCursor
	if err != nil || json.Unmarshal(encoded, &position) != nil || position.After != refs[0].CID.String() {
		t.Fatalf("noncanonical CID cursor: %+v %v", position, err)
	}
	position.After, err = refs[0].CID.StringOfBase(multibase.Base58BTC)
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := json.Marshal(position)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.List(ctx, Principal{}, false, 1, base64.RawURLEncoding.EncodeToString(tampered)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("alternative CID cursor accepted: %v", err)
	}
}
