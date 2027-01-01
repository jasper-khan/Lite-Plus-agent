package server

import (
	"log"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"github.com/nuomiiiii/lite-agent/reverseproxy"
	"github.com/nuomiiiii/lite-agent/ws"
)

var reverseProxyCmdCh = make(chan func(), 16)

func init() {
	go func() {
		for fn := range reverseProxyCmdCh {
			fn()
		}
	}()
}

func enqueueReverseProxyCommand(fn func()) bool {
	select {
	case reverseProxyCmdCh <- fn:
		return true
	default:
		return false
	}
}

func reverseProxyMethodKind(method string) (string, bool) {
	switch method {
	case v2.MethodAgentReverseProxyPrecheck:
		return v2.ReverseProxyKindPrecheck, true
	case v2.MethodAgentReverseProxyInstall:
		return v2.ReverseProxyKindInstall, true
	case v2.MethodAgentReverseProxyApply:
		return v2.ReverseProxyKindApply, true
	default:
		return "", false
	}
}

func processReverseProxyEvent(conn *ws.SafeConn, method string, params interface{}) bool {
	kind, ok := reverseProxyMethodKind(method)
	if !ok {
		return false
	}
	switch method {
	case v2.MethodAgentReverseProxyPrecheck:
		var p v2.ReverseProxyRequest
		if err := v2.BindParams(params, &p); err != nil {
			reportReverseProxyParamError(conn, params, kind, err)
			return true
		}
		return enqueueReverseProxyOrReject(conn, p.RequestID, kind, func() {
			reportReverseProxyResult(conn, withReverseProxyRequest(reverseproxy.Precheck(), p.RequestID, kind))
		})
	case v2.MethodAgentReverseProxyInstall:
		var p v2.ReverseProxyInstallParams
		if err := v2.BindParams(params, &p); err != nil {
			reportReverseProxyParamError(conn, params, kind, err)
			return true
		}
		go func() {
			reportReverseProxyResult(conn, withReverseProxyRequest(reverseproxy.Install(p.Engine), p.RequestID, kind))
		}()
		return true
	case v2.MethodAgentReverseProxyApply:
		var p v2.ReverseProxyApplyParams
		if err := v2.BindParams(params, &p); err != nil {
			reportReverseProxyParamError(conn, params, kind, err)
			return true
		}
		return enqueueReverseProxyOrReject(conn, p.RequestID, kind, func() {
			reportReverseProxyResult(conn, withReverseProxyRequest(reverseproxy.Apply(p.Config), p.RequestID, kind))
		})
	default:
		return false
	}
}

func HandleReverseProxyCertUpdated(domain string) {
	enqueueReverseProxyCommand(func() {
		if result, ok := reverseproxy.OnCertUpdated(domain); ok {
			reportReverseProxyResult(nil, result)
		}
	})
}

func enqueueReverseProxyOrReject(conn *ws.SafeConn, requestID, kind string, fn func()) bool {
	if enqueueReverseProxyCommand(fn) {
		return true
	}
	reportReverseProxyResult(conn, v2.ReverseProxyResultParams{
		RequestID: requestID,
		Kind:      kind,
		Status:    v2.ReverseProxyStatusError,
		Error:     "reverse proxy command queue full",
	})
	return true
}

func reverseProxyParamsRequestID(params interface{}) string {
	var p v2.ReverseProxyRequest
	if v2.BindParams(params, &p) == nil {
		return p.RequestID
	}
	if raw, ok := params.(map[string]interface{}); ok {
		if id, ok := raw["request_id"].(string); ok {
			return id
		}
	}
	return ""
}

func reportReverseProxyParamError(conn *ws.SafeConn, params interface{}, kind string, err error) {
	log.Printf("bad reverse proxy %s params: %v", kind, err)
	reportReverseProxyResult(conn, v2.ReverseProxyResultParams{
		RequestID: reverseProxyParamsRequestID(params),
		Kind:      kind,
		Status:    v2.ReverseProxyStatusError,
		Error:     "invalid params",
	})
}

func withReverseProxyRequest(result v2.ReverseProxyResultParams, requestID, kind string) v2.ReverseProxyResultParams {
	result.RequestID = requestID
	if result.Kind == "" {
		result.Kind = kind
	}
	return result
}

func reportReverseProxyResult(conn *ws.SafeConn, result v2.ReverseProxyResultParams) {
	payload := v2.Request{JSONRPC: v2.Version, Method: v2.MethodAgentReverseProxyResult, Params: result}
	reportV2Result(conn, payload, "failed to upload reverse proxy result")
}
