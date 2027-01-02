//go:build !unix && !windows

package coreadapter

func isPlatformAddrInUse(error) bool { return false }
