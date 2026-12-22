package server

import (
	"net/http"

	"github.com/nuomiiiii/lite-agent/requestheaders"
)

func agentAuthorizationHeader(token string) http.Header {
	headers := make(http.Header)
	requestheaders.ApplyAgentAuthentication(headers, token, flags.CFAccessClientID, flags.CFAccessClientSecret)
	return headers
}

func authorizeAgentRequest(request *http.Request, token string) {
	requestheaders.ApplyAgentAuthentication(request.Header, token, flags.CFAccessClientID, flags.CFAccessClientSecret)
}
