//go:build unix

package coreadapter

func isPlatformAddrInUse(error) bool { return false }
