package main

import (
	"net"
	"sync"
	"time"
)

const maxHelloPieces = 8

type fragmentConn struct {
	net.Conn
	pieceBytes int
	delay      time.Duration
	once       sync.Once
}

func newFragmentConn(conn net.Conn, pieceBytes int, delay time.Duration) net.Conn {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	return &fragmentConn{Conn: conn, pieceBytes: pieceBytes, delay: delay}
}

func (c *fragmentConn) Write(p []byte) (int, error) {
	first := false
	c.once.Do(func() { first = true })
	if !first || !looksLikeClientHello(p) {
		return c.Conn.Write(p)
	}
	written := 0
	for _, piece := range helloPieces(p, c.pieceBytes) {
		n, err := c.Conn.Write(piece)
		written += n
		if err != nil {
			return written, err
		}
		if c.delay > 0 {
			time.Sleep(c.delay)
		}
	}
	return written, nil
}

func looksLikeClientHello(p []byte) bool {
	return len(p) > 9 && p[0] == 0x16 && p[5] == 0x01
}

func helloPieces(p []byte, pieceBytes int) [][]byte {
	if pieceBytes < 1 {
		pieceBytes = 1
	}
	count := (len(p) + pieceBytes - 1) / pieceBytes
	if count < 2 {
		count = 2
	}
	if count > maxHelloPieces {
		count = maxHelloPieces
	}
	cuts := make([]int, 0, count)
	for i := 1; i < count; i++ {
		cuts = append(cuts, len(p)*i/count)
	}
	if start, end := serverNameRange(p); end > start+1 {
		inside := false
		for _, cut := range cuts {
			if cut > start && cut < end {
				inside = true
				break
			}
		}
		if !inside {
			middle := start + (end-start)/2
			nearest := 0
			for i, cut := range cuts {
				if abs(cut-middle) < abs(cuts[nearest]-middle) {
					nearest = i
				}
			}
			cuts[nearest] = middle
			sortInts(cuts)
		}
	}
	pieces := make([][]byte, 0, len(cuts)+1)
	previous := 0
	for _, cut := range cuts {
		if cut <= previous || cut >= len(p) {
			continue
		}
		pieces = append(pieces, p[previous:cut])
		previous = cut
	}
	return append(pieces, p[previous:])
}

func serverNameRange(p []byte) (int, int) {
	pos := 5 + 4 + 2 + 32
	if len(p) < pos+1 {
		return 0, 0
	}
	pos += 1 + int(p[pos])
	if len(p) < pos+2 {
		return 0, 0
	}
	pos += 2 + int(p[pos])<<8 + int(p[pos+1])
	if len(p) < pos+1 {
		return 0, 0
	}
	pos += 1 + int(p[pos])
	if len(p) < pos+2 {
		return 0, 0
	}
	end := pos + 2 + int(p[pos])<<8 + int(p[pos+1])
	pos += 2
	if end > len(p) {
		end = len(p)
	}
	for pos+4 <= end {
		kind := int(p[pos])<<8 + int(p[pos+1])
		size := int(p[pos+2])<<8 + int(p[pos+3])
		body := pos + 4
		if body+size > end {
			return 0, 0
		}
		if kind == 0 && size > 5 {
			nameLen := int(p[body+3])<<8 + int(p[body+4])
			start := body + 5
			if start+nameLen <= body+size {
				return start, start + nameLen
			}
			return 0, 0
		}
		pos = body + size
	}
	return 0, 0
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func sortInts(values []int) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
