package server

import (
	"slices"
	"testing"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func TestCurrentV2PullCapabilitiesIncludesReverseProxy(t *testing.T) {
	caps, versions := currentV2PullCapabilities()
	if !slices.Contains(caps, v2.CapabilityReverseProxy) {
		t.Fatalf("missing capability %s in %v", v2.CapabilityReverseProxy, caps)
	}
	if versions[v2.CapabilityReverseProxy] != v2.ReverseProxyVersion {
		t.Fatalf("capability version = %d, want %d", versions[v2.CapabilityReverseProxy], v2.ReverseProxyVersion)
	}
}

func TestProcessV2EventDispatchesReverseProxy(t *testing.T) {
	for _, method := range []string{
		v2.MethodAgentReverseProxyPrecheck,
		v2.MethodAgentReverseProxyInstall,
		v2.MethodAgentReverseProxyApply,
	} {
		if _, ok := reverseProxyMethodKind(method); !ok {
			t.Fatalf("reverseProxyMethodKind missing %s", method)
		}
		if !processV2Event(nil, method, "bad-params", "") {
			t.Fatalf("processV2Event did not handle %s", method)
		}
	}
}
