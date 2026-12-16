//go:build !linux

package sudoconfirm

import (
	"errors"
	"net"
)

// errLinux: the program confirms sudo on Linux hosts only.
var errLinux = errors.New("sudo confirmation runs on Linux only")

func peerUID(net.Conn) (int, error) { return 0, errLinux }

func dropTo(int, int) error { return errLinux }
