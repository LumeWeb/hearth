package websocket

import (
	"errors"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestNewSocketRejectsNilConnection(t *testing.T) {
	socket, err := newSocket(nil, nil)
	if socket != nil || !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("nil connection: socket=%v err=%v", socket, err)
	}
}
