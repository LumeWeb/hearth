package lexicon

import (
	"context"
	"errors"
	"testing"

	hearth "go.lumeweb.com/hearth/core"
)

func TestNilValidatorReturnsInvalid(t *testing.T) {
	var validator *Validator
	err := validator.ValidateRecord(context.Background(), "app.bsky.feed.post", "3jzfcijpj2z2a", nil)
	if !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("nil validator returned %v, want ErrInvalid", err)
	}
}
