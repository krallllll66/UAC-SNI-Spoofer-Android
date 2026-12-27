package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	resolveTimeout    = 8 * time.Second
	connectTimeout    = 8 * time.Second
	nameServerTimeout = 5 * time.Second
)

func dialPublic(network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := publicAddresses(host, port)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range addresses {
		conn, err := dialDirect("tcp", candidate)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("can't connect to %s: %v", host, lastErr)
}

func publicAddresses(host, port string) ([]string, error) {
	var ips []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		ips = internetOnly([]netip.Addr{literal})
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
		defer cancel()
		if ips, err = names.lookup(ctx, host); err != nil {
			return nil, fmt.Errorf("lookup error for host %s: %v", host, err)
		}
	}
	var v4, v6 []string
	for _, ip := range ips {
		joined := net.JoinHostPort(ip.String(), port)
		if ip.Is4() {
			v4 = append(v4, joined)
		} else {
			v6 = append(v6, joined)
		}
	}
	addresses := append(v4, v6...)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("could not find any valid IP for %s", host)
	}
	return addresses, nil
}

func dialDirect(network, address string) (net.Conn, error) {
	return net.DialTimeout(network, address, connectTimeout)
}

func dialNameServer(_ context.Context, server string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", server, nameServerTimeout)
	if err == nil {
		err = conn.SetDeadline(time.Now().Add(nameServerTimeout))
	}
	return conn, err
}
