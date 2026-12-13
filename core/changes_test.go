package core

import (
	"reflect"
	"testing"

	"github.com/ipfs/go-cid"
)

func TestRecordChangesSortsNetEffectsWithoutExposingNoOps(t *testing.T) {
	first := mustCID(t, "bafyreicl5dmooksxrskomiyanofd6fmlg7wsp564fguqrwphlwosov72ey")
	second := mustCID(t, "bafyreidwltbdpxdylaaenyzxi6yu4ph6dssgsowq2efvy5364hioowy5gm")
	third := mustCID(t, "bafyreiat34grdm7da5g7mzjxuz6bv2y6hj37cmg3hy5xvfcj3gfsljzaxi")
	before := map[string]cid.Cid{
		"app.bsky.feed.post/z":         first,
		"app.bsky.feed.post/m":         second,
		"app.bsky.feed.post/unchanged": first,
	}
	after := map[string]cid.Cid{
		"app.bsky.feed.post/z":         third,
		"app.bsky.feed.post/a":         second,
		"app.bsky.feed.post/unchanged": first,
	}
	want := []RecordChange{
		{Path: "app.bsky.feed.post/a", After: second},
		{Path: "app.bsky.feed.post/m", Before: second},
		{Path: "app.bsky.feed.post/z", Before: first, After: third},
	}
	if got := recordChanges(before, after); !reflect.DeepEqual(got, want) {
		t.Fatalf("net effects: got %v, want %v", got, want)
	}
	if got := recordChanges(before, before); len(got) != 0 {
		t.Fatalf("unchanged snapshot emitted effects: %v", got)
	}
}

func mustCID(t *testing.T, raw string) cid.Cid {
	t.Helper()
	value, err := cid.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
