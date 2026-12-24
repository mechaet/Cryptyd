//go:build windows

package main

import (
	"fmt"
	"net"
	"time"
)

func dialLocal(port int) (net.Conn, error) {
	return net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
}
