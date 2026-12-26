//go:build linux

package main

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

func getOriginalDst(c net.Conn) (string, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", errors.New("not a TCP connection")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var raw [16]byte
	var sockErr error
	err = rc.Control(func(fd uintptr) {
		var addrLen uint32 = 16
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.SOL_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
		if addrLen < 8 {
			sockErr = errors.New("truncated SO_ORIGINAL_DST sockaddr")
			return
		}
	})
	if err != nil {
		return "", err
	}
	if sockErr != nil {
		return "", sockErr
	}
	if raw[0] != syscall.AF_INET || raw[1] != 0 {
		return "", errors.New("unsupported original destination address family (IPv4 only)")
	}
	port := int(raw[2])<<8 | int(raw[3])
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7])
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}
