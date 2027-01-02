//go:build windows

package coreadapter

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isPlatformAddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}
