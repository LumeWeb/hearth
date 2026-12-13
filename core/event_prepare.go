package core

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// prepareEventFrom selects a deliverable #commit frame or a bounded #sync hint
// before the actor accepts the intent. Worst-case sequence and timestamp
// reserve frame overhead before the event log assigns either value.
func (r *Repository) prepareEventFrom(ctx context.Context, snapshot Snapshot, intent Intent, staged *staging) (Intent, error) {
	worstTime := time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC)
	check := func(candidate Intent) error {
		_, err := encodeEventFrame(ctx, QueuedIntent{DID: snapshot.DID, Sequence: 9007199254740991, Intent: candidate}, snapshot, worstTime)
		return err
	}
	var err error
	intent.CAR, _, err = r.eventCARFrom(ctx, snapshot, intent, staged)
	if err == nil {
		err = check(intent)
	}
	if err != nil {
		err = fmt.Errorf("event frame: %w", err)
	}
	if err == nil {
		return intent, nil
	}
	if !errors.Is(err, ErrTooLarge) {
		return Intent{}, err
	}
	intent.Sync = true
	intent.CAR, _, err = r.eventCARFrom(ctx, snapshot, intent, staged)
	if err != nil {
		return Intent{}, err
	}
	if err = check(intent); err != nil {
		return Intent{}, err
	}
	return intent, nil
}
