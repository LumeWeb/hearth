package oauth

import "testing"

func TestRequestedScopeRequiresExactAllowedMembers(t *testing.T) {
	for _, test := range []struct {
		name, requested, available, want string
		invalid                          bool
	}{
		{"basic", "atproto", "atproto", "atproto", false},
		{"transition-order", "transition:generic atproto", "atproto transition:generic", "atproto transition:generic", false},
		{"missing-atproto", "transition:generic", "atproto transition:generic", "", true},
		{"not-advertised", "atproto transition:generic", "atproto", "", true},
		{"prefix-not-member", "atproto-extra", "atproto atproto-extra", "", true},
		{"case-sensitive", "Atproto", "atproto Atproto", "", true},
		{"repeated-scope", "atproto atproto", "atproto", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := requestedScope(test.requested, test.available)
			if (err != nil) != test.invalid || got != test.want {
				t.Fatalf("requestedScope(%q, %q) = %q, %v; want %q, invalid=%v", test.requested, test.available, got, err, test.want, test.invalid)
			}
		})
	}
}
