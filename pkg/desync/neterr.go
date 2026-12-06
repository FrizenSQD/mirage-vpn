package desync

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
)

// NetErrorKind classifies transport errors strictly by typed Go/OS error semantics
// (never via fragile string matching on err.Error()).
type NetErrorKind uint8

const (
	ErrKindUnknown NetErrorKind = iota
	ErrKindTimeout
	ErrKindReset
	ErrKindRefused
)

const (
	// Windows Winsock error codes (avoid OS-specific build tags while supporting Windows & POSIX uniformly).
	wsaEConnAborted syscall.Errno = 10053
	wsaEConnReset   syscall.Errno = 10054
	wsaETimedOut    syscall.Errno = 10060
	wsaEConnRefused syscall.Errno = 10061
)

// ClassifyNetError inspects typed errors (net.Error, syscall.Errno, io.EOF, context.DeadlineExceeded).
func ClassifyNetError(err error) NetErrorKind {
	if err == nil {
		return ErrKindUnknown
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrKindTimeout
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrKindReset
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
		return ErrKindReset
	}
	if errors.Is(err, syscall.ETIMEDOUT) {
		return ErrKindTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return ErrKindRefused
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case wsaEConnReset, wsaEConnAborted:
			return ErrKindReset
		case wsaETimedOut:
			return ErrKindTimeout
		case wsaEConnRefused:
			return ErrKindRefused
		}
	}
	return ErrKindUnknown
}
