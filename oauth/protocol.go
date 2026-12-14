package oauth

type protocolError string

func (e protocolError) Error() string { return string(e) }

const (
	invalidRequest protocolError = "invalid_request"
	invalidGrant   protocolError = "invalid_grant"
	invalidScope   protocolError = "invalid_scope"
	invalidClient  protocolError = "invalid_client"
)
