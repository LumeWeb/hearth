package oauth

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

func requestedScope(requested, available string) (string, error) {
	fields := strings.Fields(requested)
	if len(fields) == 0 || len(fields) > 2 || !slices.Contains(fields, "atproto") {
		return "", invalidScope
	}
	allowed := strings.Fields(available)
	for _, part := range fields {
		if part != "atproto" && part != "transition:generic" || !slices.Contains(allowed, part) {
			return "", invalidScope
		}
	}
	if len(fields) == 2 && fields[0] == fields[1] {
		return "", invalidScope
	}
	if slices.Contains(fields, "transition:generic") {
		return "atproto transition:generic", nil
	}
	return "atproto", nil
}
func requestHandle(uri string) (string, bool) {
	const prefix = "urn:ietf:params:oauth:request_uri:"
	if !strings.HasPrefix(uri, prefix) {
		return "", false
	}
	handle := strings.TrimPrefix(uri, prefix)
	return handle, validDigest(handle)
}
func (s *Server) push(ctx context.Context, form url.Values, client authenticatedClient, p checkedProof) (string, string, error) {
	if s == nil || s.proof == nil || len(form) > 24 {
		return "", "", invalidRequest
	}
	for _, values := range form {
		if len(values) != 1 || len(values[0]) > 8192 || !utf8.ValidString(values[0]) {
			return "", "", invalidRequest
		}
	}
	issuer := s.proof.config.Issuer
	if form.Get("resource") != "" && form.Get("resource") != issuer || form.Get("request") != "" || form.Get("request_uri") != "" || !validResponseMode(form.Get("response_mode")) {
		return "", "", invalidRequest
	}
	scope, err := requestedScope(form.Get("scope"), client.Metadata.Scope)
	if err != nil {
		return "", "", err
	}
	challenge, redirect, stateParam, hint := form.Get("code_challenge"), form.Get("redirect_uri"), form.Get("state"), form.Get("login_hint")
	if form.Get("response_type") != "code" || form.Get("code_challenge_method") != "S256" || !validDigest(challenge) || !client.Metadata.matchesRedirect(redirect) || len(stateParam) == 0 || len(stateParam) > 256 || hint != "" && hint != s.proof.config.Actor.String() && hint != s.handle || form.Get("dpop_jkt") != "" && form.Get("dpop_jkt") != p.JKT {
		return "", "", invalidRequest
	}
	handle, err := randomDigest()
	if err != nil {
		return "", "", err
	}
	binding := requestBinding{Client: client.Metadata.ID, Redirect: redirect, Scope: scope, Challenge: challenge, JKT: p.JKT, KeyID: client.Key.ID, KeyJKT: client.Key.JKT, Method: client.Metadata.Method, State: stateParam, Application: client.Metadata.Application, Refresh: client.Metadata.Refresh, ResponseMode: form.Get("response_mode")}
	err = s.proof.transitionProof(ctx, AuthorizationServer, p, func(v *state, now int64) error {
		if v.Service == nil {
			v.Service = &serviceState{Version: 1}
		}
		pruneService(v.Service, now)
		for _, used := range v.Service.Challenges {
			if used.Hash == challenge && used.Until > now {
				return invalidRequest
			}
		}
		if len(v.Service.Pending) >= maxPending || len(v.Service.Challenges) >= maxChallenges {
			return ErrCapacity
		}
		v.Service.Pending = append(v.Service.Pending, pendingRecord{Hash: digest([]byte(handle)), Binding: binding, Until: now + 300})
		v.Service.Challenges = append(v.Service.Challenges, replayRecord{Hash: challenge, Until: now + 86400})
		return nil
	})
	if err != nil {
		return "", "", err
	}
	nonce, err := s.CurrentNonce(ctx, AuthorizationServer)
	if err != nil {
		return "", "", err
	}
	return "urn:ietf:params:oauth:request_uri:" + handle, nonce, nil
}
