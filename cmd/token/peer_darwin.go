//go:build darwin

package token

import (
	"net"
	"syscall"
)

// peerPID is the process at the other end of a unix socket connection (LOCAL_PEERPID), 0 if
// unknown.
func peerPID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	_ = raw.Control(func(fd uintptr) {
		const solLocal, localPeerPID = 0, 0x002
		pid, _ = syscall.GetsockoptInt(int(fd), solLocal, localPeerPID)
	})
	return pid
}
