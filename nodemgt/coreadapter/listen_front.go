package coreadapter

import (
	"net"
)

func listenNetwork(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = unwrapListenHost(host)
	ip := net.ParseIP(host)
	if ip == nil {
		return "tcp"
	}
	if ip.To4() != nil {
		return "tcp4"
	}
	// "tcp" keeps [::] dual-stack so a collapsed wildcard front still
	// accepts IPv4; "tcp6" would refuse IPv4 connections.
	return "tcp"
}

func listenFrontSpec(addr string, dualStack bool) (net.Listener, error) {
	if dualStack {
		return net.Listen("tcp", addr)
	}
	return listenFront(addr)
}

func listenFront(addr string) (net.Listener, error) {
	return net.Listen(listenNetwork(addr), addr)
}
