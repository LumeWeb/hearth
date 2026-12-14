package oauth

import "net/url"

func codeCallbackURL(b requestBinding, issuer, code string, denied bool) (string, error) {
	if !validResponseMode(b.ResponseMode) || !storedRedirect(b) {
		return "", ErrCorrupt
	}
	redirect, ok := redirectURL(b.Redirect)
	if !ok {
		return "", ErrCorrupt
	}
	params := url.Values{}
	if b.ResponseMode != "fragment" {
		params = redirect.Query()
	}
	params.Set("state", b.State)
	params.Set("iss", issuer)
	if denied {
		params.Del("code")
		params.Set("error", "access_denied")
	} else {
		params.Del("error")
		params.Set("code", code)
	}
	if b.ResponseMode == "fragment" {
		redirect.RawFragment = params.Encode()
		redirect.Fragment, _ = url.PathUnescape(redirect.RawFragment)
	} else {
		redirect.RawQuery = params.Encode()
	}
	return redirect.String(), nil
}
