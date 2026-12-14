package http

import (
	"net/http"
	"strings"
)

// CORS adds the public-XRPC cross-origin headers and answers browser preflight
// requests. It is a transport wrapper, not an authorization decision: handlers
// still authenticate every protected call. The wildcard origin is deliberately
// paired with no credentials, so browsers cannot attach ambient cookies.
func CORS(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if applyCORS(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// applyCORS writes preflight responses and attaches the response headers every
// handler needs. It reports whether the request was fully handled.
func applyCORS(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		// A wildcard without credentials is the safe public-XRPC default.
		// Protected calls still carry their own bearer proof.
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	w.Header().Add("Vary", "Access-Control-Request-Method")
	w.Header().Add("Vary", "Access-Control-Request-Headers")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	headers := r.Header.Get("Access-Control-Request-Headers")
	if headers == "" || strings.ContainsAny(headers, "\r\n") {
		headers = "Authorization, Content-Type, DPoP"
	}
	w.Header().Set("Access-Control-Allow-Headers", headers)
	w.Header().Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
	return true
}
