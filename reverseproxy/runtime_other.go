//go:build !linux

package reverseproxy

import (
	"runtime"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

func unsupportedResult(kind string) v2.ReverseProxyResultParams {
	return v2.ReverseProxyResultParams{
		Kind:   kind,
		Status: v2.ReverseProxyStatusUnsupported,
		Error:  "反向代理仅支持 Linux 节点",
		Capability: &v2.ReverseProxyCapability{
			Platform: runtime.GOOS,
			Linux:    false,
		},
	}
}

func (m *Manager) Precheck() v2.ReverseProxyResultParams {
	return unsupportedResult(v2.ReverseProxyKindPrecheck)
}

func (m *Manager) Install(_ string) v2.ReverseProxyResultParams {
	return unsupportedResult(v2.ReverseProxyKindInstall)
}

func (m *Manager) Apply(_ v2.ReverseProxyConfig) v2.ReverseProxyResultParams {
	return unsupportedResult(v2.ReverseProxyKindApply)
}

func (m *Manager) OnCertUpdated(_ string) (v2.ReverseProxyResultParams, bool) {
	return v2.ReverseProxyResultParams{}, false
}
