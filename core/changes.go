package core

import (
	"sort"

	"github.com/ipfs/go-cid"
)

// RecordChange describes one net index effect; an undefined CID is absence.
type RecordChange struct {
	Path   string
	Before cid.Cid
	After  cid.Cid
}

// writeChanges derives only the paths touched by a mutation. Apply already
// knows those paths, so it must not diff the full record index for every write.
func writeChanges(before, after map[string]cid.Cid, touched map[string]bool) []RecordChange {
	changes := make([]RecordChange, 0, len(touched))
	for path := range touched {
		old, hadOld := before[path]
		next, hasNext := after[path]
		switch {
		case hadOld && !hasNext:
			changes = append(changes, RecordChange{Path: path, Before: old})
		case !hadOld && hasNext:
			changes = append(changes, RecordChange{Path: path, After: next})
		case hadOld && hasNext && !old.Equals(next):
			changes = append(changes, RecordChange{Path: path, Before: old, After: next})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes
}

// recordChanges is shared by mutation preparation and actor-state validation.
// Both callers must still enforce their own trust and transaction boundaries.
func recordChanges(before, after map[string]cid.Cid) []RecordChange {
	var changes []RecordChange
	for path, old := range before {
		if next, present := after[path]; !present {
			changes = append(changes, RecordChange{Path: path, Before: old})
		} else if !old.Equals(next) {
			changes = append(changes, RecordChange{Path: path, Before: old, After: next})
		}
	}
	for path, next := range after {
		if _, present := before[path]; !present {
			changes = append(changes, RecordChange{Path: path, After: next})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes
}
