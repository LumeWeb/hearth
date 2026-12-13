package core

import (
	"errors"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func TestBlobIndexRemovalKeepsRemainingReference(t *testing.T) {
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("shared"))
	if err != nil {
		t.Fatal(err)
	}
	ref := BlobRef{CID: id, Size: 6, MIMEType: "image/png"}
	index := newBlobIndex()
	if err = index.add("app.bsky.feed.post/a", []BlobRef{ref}); err != nil {
		t.Fatal(err)
	}
	if err = index.add("app.bsky.feed.post/b", []BlobRef{ref}); err != nil {
		t.Fatal(err)
	}
	index.remove("app.bsky.feed.post/a")
	entry, found := index.byCID[id.KeyString()]
	if !found || entry.Path != "app.bsky.feed.post/b" {
		t.Fatalf("remaining reference lost: entry=%+v found=%v", entry, found)
	}
	index.remove("app.bsky.feed.post/b")
	if _, found = index.byCID[id.KeyString()]; found {
		t.Fatal("stale reference survived removing its last path")
	}
}

func TestBlobIndexAddReplacesPathReferences(t *testing.T) {
	oldID, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	newID, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	index := newBlobIndex()
	if err = index.add("app.bsky.feed.post/a", []BlobRef{{CID: oldID, Size: 3, MIMEType: "image/png"}}); err != nil {
		t.Fatal(err)
	}
	if err = index.add("app.bsky.feed.post/a", []BlobRef{{CID: newID, Size: 3, MIMEType: "image/png"}}); err != nil {
		t.Fatal(err)
	}
	if _, found := index.lookup(oldID); found {
		t.Fatal("replaced path retained its old blob")
	}
	if _, found := index.lookup(newID); !found {
		t.Fatal("replacement blob missing from index")
	}
}

func TestBlobIndexFailedAddKeepsExistingPath(t *testing.T) {
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("kept"))
	if err != nil {
		t.Fatal(err)
	}
	ref := BlobRef{CID: id, Size: 4, MIMEType: "image/png"}
	index := newBlobIndex()
	if err = index.add("app.bsky.feed.post/a", []BlobRef{ref}); err != nil {
		t.Fatal(err)
	}
	conflict := BlobRef{CID: id, Size: 5, MIMEType: "image/png"}
	if err = index.add("app.bsky.feed.post/a", []BlobRef{ref, conflict}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("conflicting add: %v", err)
	}
	entry, found := index.byCID[id.KeyString()]
	if !found || entry.Path != "app.bsky.feed.post/a" || entry.Ref != ref {
		t.Fatalf("failed add changed existing path: entry=%+v found=%v", entry, found)
	}
}
