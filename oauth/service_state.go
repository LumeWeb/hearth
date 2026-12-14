package oauth

const (
	maxPending    = 32
	maxCodes      = 32
	maxFamilies   = 32
	maxBrowsers   = 16
	maxAssertions = 256
	maxChallenges = 256
)

type requestBinding struct {
	Client, Redirect, Scope, Challenge, JKT, KeyID, KeyJKT, Method, State, Application, ResponseMode string
	Refresh                                                                                          bool
}
type pendingRecord struct {
	Hash    string
	Binding requestBinding
	Until   int64
}
type codeRecord struct {
	Hash    string
	Binding requestBinding
	Until   int64
}
type redemptionReceipt struct{ CodeHash, Redirect, Challenge, Application string }
type familyRecord struct {
	ID, Client, Scope, JKT, KeyID, KeyJKT, Method, Key, AccessHash, RefreshHash string
	Until, AccessUntil                                                          int64
	Generation                                                                  uint64
	Refresh, Revoked                                                            bool
	Receipt                                                                     redemptionReceipt
}
type browserRecord struct {
	Hash, CSRF string
	Until      int64
	Owner      bool
}
type serviceState struct {
	Version                int
	Pending                []pendingRecord
	Codes                  []codeRecord
	Families               []familyRecord
	Browsers               []browserRecord
	Assertions, Challenges []replayRecord
}

func validateService(s *serviceState, now int64) error {
	if s.Version != 1 || len(s.Pending) > maxPending || len(s.Codes) > maxCodes || len(s.Families) > maxFamilies || len(s.Browsers) > maxBrowsers || len(s.Assertions) > maxAssertions || len(s.Challenges) > maxChallenges {
		return ErrCorrupt
	}
	seen := map[string]bool{}
	add := func(prefix, hash string) bool {
		if !validDigest(hash) || seen[prefix+hash] {
			return false
		}
		seen[prefix+hash] = true
		return true
	}
	for _, r := range s.Pending {
		if !add("p", r.Hash) || r.Until <= 0 || r.Until > now+300 || !validBinding(r.Binding) {
			return ErrCorrupt
		}
	}
	for _, r := range s.Codes {
		if !add("c", r.Hash) || r.Until <= 0 || r.Until > now+60 || !validBinding(r.Binding) {
			return ErrCorrupt
		}
	}
	for _, f := range s.Families {
		if !add("f", f.ID) || !add("receipt", f.Receipt.CodeHash) || !validDigest(f.Receipt.Challenge) || !storedRedirect(requestBinding{Client: f.Client, Redirect: f.Receipt.Redirect, Application: f.Receipt.Application}) || !validDigest(f.AccessHash) || f.AccessUntil <= 0 || f.AccessUntil > f.Until || f.AccessUntil > now+300 || f.Until <= 0 || f.Until > now+30*86400 || !validDigest(f.JKT) || !validScope(f.Scope) || f.Method != "none" && f.Method != "private_key_jwt" || f.Method == "none" && (f.KeyID != "" || f.KeyJKT != "") || f.Method == "private_key_jwt" && (f.KeyID == "" || len(f.KeyID) > 128 || !validDigest(f.KeyJKT) || f.JKT == f.KeyJKT) || f.Refresh && (!validDigest(f.Key) || !validDigest(f.RefreshHash)) || !f.Refresh && (f.Key != "" || f.RefreshHash != "" || f.Generation != 0) {
			return ErrCorrupt
		}
	}
	for _, r := range s.Browsers {
		if !add("b", r.Hash) || !validDigest(r.CSRF) || r.Until <= 0 || r.Until > now+900 {
			return ErrCorrupt
		}
	}
	for _, set := range [][]replayRecord{s.Assertions, s.Challenges} {
		for _, r := range set {
			if !add("r", r.Hash) || r.Until <= 0 || r.Until > now+86400 {
				return ErrCorrupt
			}
		}
	}
	return nil
}
func validScope(scope string) bool {
	return scope == "atproto" || scope == "atproto transition:generic"
}
func validBinding(b requestBinding) bool {
	if !validClientID(b.Client) || !storedRedirect(b) || !validScope(b.Scope) || !validResponseMode(b.ResponseMode) || !validDigest(b.Challenge) || !validDigest(b.JKT) || len(b.State) == 0 || len(b.State) > 256 {
		return false
	}
	if b.Method == "none" {
		return b.KeyID == "" && b.KeyJKT == ""
	}
	return b.Method == "private_key_jwt" && b.KeyID != "" && len(b.KeyID) <= 128 && validDigest(b.KeyJKT) && b.KeyJKT != b.JKT
}
func pruneService(s *serviceState, now int64) {
	s.Pending = removeExpired(s.Pending, func(v pendingRecord) int64 { return v.Until }, now)
	s.Codes = removeExpired(s.Codes, func(v codeRecord) int64 { return v.Until }, now)
	s.Browsers = removeExpired(s.Browsers, func(v browserRecord) int64 { return v.Until }, now)
	s.Assertions = removeExpired(s.Assertions, func(v replayRecord) int64 { return v.Until }, now)
	s.Challenges = removeExpired(s.Challenges, func(v replayRecord) int64 { return v.Until }, now)
	s.Families = removeExpired(s.Families, func(v familyRecord) int64 { return v.Until }, now)
}
func removeExpired[T any](values []T, until func(T) int64, now int64) []T {
	kept := values[:0:0]
	for _, v := range values {
		if until(v) > now {
			kept = append(kept, v)
		}
	}
	return kept
}
