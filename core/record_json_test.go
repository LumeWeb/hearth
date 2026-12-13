package core

import "testing"

func TestCheckObjectJSONPreservesStrictInputBoundary(t *testing.T) {
	for _, tt := range []struct {
		name  string
		raw   []byte
		depth int
		valid bool
	}{
		{"object", []byte(`{"n":9007199254740991}`), 2, true},
		{"nested", []byte(`{"value":{"ok":true}}`), 2, true},
		{"invalid utf8", []byte{'{', '"', 0xff, '"', ':', '1', '}'}, 2, false},
		{"duplicate nested key", []byte(`{"value":{"ok":true,"ok":false}}`), 3, false},
		{"unsafe integer", []byte(`{"n":9007199254740992}`), 2, false},
		{"fractional number", []byte(`{"n":1.2}`), 2, false},
		{"prototype key", []byte(`{"__proto__":1}`), 2, false},
		{"depth exceeded", []byte(`{"value":{"ok":true}}`), 1, false},
		{"multiple objects", []byte(`{"a":1}{"b":2}`), 2, false},
		{"array root", []byte(`[1]`), 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckObjectJSON(tt.raw, tt.depth)
			if tt.valid && err != nil || !tt.valid && err != ErrInvalid {
				t.Fatalf("CheckObjectJSON(%q, %d) = %v; valid=%v", tt.raw, tt.depth, err, tt.valid)
			}
		})
	}
}
