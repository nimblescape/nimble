//go:build !darwin && !linux

package token

import "net"

func peerPID(net.Conn) int { return 0 }
