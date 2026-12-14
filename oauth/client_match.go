package oauth

func (c clientMetadata) matchesRedirect(raw string) bool {
	for _, r := range c.Redirects {
		if c.Virtual && loopbackMatch(r, raw) || !c.Virtual && r == raw {
			return true
		}
	}
	return false
}
