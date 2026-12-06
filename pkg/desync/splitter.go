package desync

import (
	"net"
	"time"
)

// WriteSplit performs cooperative application-level TCP record splitting (Zapret 2.0 multisplit spirit).
// Setting TCP_NODELAY ensures each split piece is flushed into a distinct TCP segment before the
// optional Zapret 2.0 kernel/WinDivert hook applies L3/L4 fake/autottl/hostfakesplit.
func WriteSplit(conn net.Conn, data []byte, splitPoints []int, interSegmentDelay time.Duration) (int, error) {
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	if len(splitPoints) == 0 || len(data) < 8 {
		return conn.Write(data)
	}

	written := 0
	prev := 0
	for _, pos := range splitPoints {
		if pos <= prev || pos >= len(data) {
			continue
		}
		n, err := conn.Write(data[prev:pos])
		written += n
		if err != nil {
			return written, err
		}
		prev = pos
		if interSegmentDelay > 0 {
			time.Sleep(interSegmentDelay)
		}
	}
	if prev < len(data) {
		n, err := conn.Write(data[prev:])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
