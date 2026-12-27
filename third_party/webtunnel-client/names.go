package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	resolveHeadStart = 1500 * time.Millisecond
	shortestMemory   = time.Minute
	longestMemory    = 24 * time.Hour
)

type bridgeNames struct {
	system func(ctx context.Context, host string) ([]netip.Addr, error)
	dial   func(ctx context.Context, server string) (net.Conn, error)
	public []string

	lock   sync.Mutex
	memory map[string]knownName
}

type knownName struct {
	addresses []netip.Addr
	until     time.Time
}

var names = &bridgeNames{
	system: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	},
	dial:   dialNameServer,
	public: []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"},
}

func (b *bridgeNames) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	b.lock.Lock()
	known, ok := b.memory[key]
	b.lock.Unlock()
	if ok && time.Now().Before(known.until) {
		return known.addresses, nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		addresses []netip.Addr
		doubtful  bool
		lifetime  time.Duration
		public    bool
		err       error
	}
	results := make(chan result, 1+len(b.public))
	go func() {
		found, err := b.system(ctx, host)
		real := internetOnly(found)
		results <- result{addresses: real, doubtful: len(real) < len(found), err: err}
	}()
	headStart := time.NewTimer(resolveHeadStart)
	defer headStart.Stop()
	pending, asked := 1, false
	askPublic := func() {
		if asked {
			return
		}
		asked = true
		for _, server := range b.public {
			pending++
			go func() {
				found, lifetime, err := b.ask(ctx, server, key)
				results <- result{addresses: internetOnly(found), lifetime: lifetime, public: true, err: err}
			}()
		}
	}
	var second []netip.Addr
	var failure error
	for pending > 0 {
		select {
		case <-ctx.Done():
			if len(second) > 0 {
				return second, nil
			}
			return nil, ctx.Err()
		case <-headStart.C:
			askPublic()
		case got := <-results:
			pending--
			if len(got.addresses) > 0 && !got.doubtful {
				if got.public {
					b.remember(key, got.addresses, got.lifetime)
				}
				return got.addresses, nil
			}
			if !got.public {
				second, failure = got.addresses, got.err
				askPublic()
			}
		}
	}
	if len(second) > 0 {
		return second, nil
	}
	if failure == nil {
		failure = errors.New("no address of the internet")
	}
	return nil, failure
}

func (b *bridgeNames) remember(key string, addresses []netip.Addr, lifetime time.Duration) {
	b.lock.Lock()
	defer b.lock.Unlock()
	if b.memory == nil {
		b.memory = map[string]knownName{}
	}
	b.memory[key] = knownName{addresses, time.Now().Add(min(max(lifetime, shortestMemory), longestMemory))}
}

func (b *bridgeNames) ask(ctx context.Context, server, host string) ([]netip.Addr, time.Duration, error) {
	conn, err := b.dial(ctx, server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		var found []netip.Addr
		var lifetime time.Duration
		if found, lifetime, err = askOver(conn, name, kind); err != nil || len(found) > 0 {
			return found, lifetime, err
		}
	}
	return nil, 0, nil
}

func askOver(conn net.Conn, name dnsmessage.Name, kind dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	packed, err := query.Pack()
	if err != nil {
		return nil, 0, err
	}
	if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)); err != nil {
		return nil, 0, err
	}
	var size [2]byte
	if _, err = io.ReadFull(conn, size[:]); err != nil {
		return nil, 0, err
	}
	data := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err = io.ReadFull(conn, data); err != nil {
		return nil, 0, err
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(data); err != nil {
		return nil, 0, err
	}
	if reply.ID != query.ID || !reply.Response || len(reply.Questions) != 1 || reply.Questions[0].Type != kind ||
		!strings.EqualFold(reply.Questions[0].Name.String(), name.String()) {
		return nil, 0, errors.New("not the answer to this question")
	}
	if reply.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, errors.New("DNS answer " + reply.RCode.String())
	}
	var found []netip.Addr
	lifetime := longestMemory
	for _, record := range reply.Answers {
		lifetime = min(lifetime, time.Duration(record.Header.TTL)*time.Second)
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			found = append(found, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			found = append(found, netip.AddrFrom16(body.AAAA))
		}
	}
	return found, lifetime, nil
}

var notInternet = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("2001:4188:2:600::/64"),
}

var internetIPv6 = []netip.Prefix{netip.MustParsePrefix("2000::/3"), netip.MustParsePrefix("64:ff9b::/96")}

func isInternet(address netip.Addr) bool {
	address = address.Unmap()
	for _, prefix := range notInternet {
		if prefix.Contains(address) {
			return false
		}
	}
	return address.Is4() || internetIPv6[0].Contains(address) || internetIPv6[1].Contains(address)
}

func internetOnly(all []netip.Addr) []netip.Addr {
	var kept []netip.Addr
	for _, address := range all {
		if isInternet(address) {
			kept = append(kept, address.Unmap())
		}
	}
	return kept
}
