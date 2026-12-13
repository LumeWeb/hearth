package plc

import (
	"testing"

	"github.com/ipfs/go-cid"
	hearth "go.lumeweb.com/hearth/core"
)

func TestOperatorSnapshotDoesNotAliasActorRecords(t *testing.T) {
	original := hearth.Snapshot{Records: map[string]cid.Cid{"a": cid.Undef}}
	callback := cloneSnapshot(original)
	callback.Records["b"] = cid.Undef
	delete(callback.Records, "a")
	if len(original.Records) != 1 || !original.Records["a"].Equals(cid.Undef) {
		t.Fatalf("operator callback can change actor snapshot: %#v", original.Records)
	}
	if _, ok := original.Records["b"]; ok {
		t.Fatalf("operator callback can change actor snapshot: %#v", original.Records)
	}
}
